#!/usr/bin/env python3
"""UMBRA OSINT Collector v1.1 (BlindSpot-Hardened, Stdlib-Only)

Designed for DESKTOP-LPJV09S (UMBRA_GEMINI_BRIDGE / multi_runner.py)
with zero third-party pip dependencies and minimal RAM footprint (<15 MB).

v1.1 BlindSpot Fixes:
  - Delta-only storage by default (prevents SQLite bloat on scheduled polls;
    tracks last_seen_at & seen_count on unchanged snapshots).
  - SQLite FTS5 index (snapshots_fts) for instant keyword search.
  - Full SHA-256 chain auditor (--verify-chain) with tamper detection.
  - GitHub X-RateLimit-Remaining / X-RateLimit-Reset telemetry & clean 403/429 handling.
  - Lightweight HTTP HEAD probe (status, redirect, Server, HSTS/CSP) inside domain_tls.
  - Compact read-only digest export (--export-digest) for Drive/MCP visibility.
  - Auto-loads osint_targets.json when run without CLI flags (multi_runner friendly).

Usage:
  python umbra_osint_collector_v1.py --self-test
  python umbra_osint_collector_v1.py --verify-chain
  python umbra_osint_collector_v1.py --repo owner/name --domain example.com --export-digest digest.json
  python umbra_osint_collector_v1.py  # auto-loads default osint_targets.json
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import mimetypes
import os
import pathlib
import socket
import sqlite3
import ssl
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

SCHEMA_VERSION = "umbra.osint.result.v1.1"
USER_AGENT = "UMBRA-OSINT-Collector/1.1 (Adiguna.Sopyan.RootKey; public-api-only)"
DEFAULT_DB_WIN = r"C:\UMBRA_CORE\UMBRA-gemini\state\umbra_osint_vault.db"
DEFAULT_TARGETS_WIN = r"C:\UMBRA_CORE\UMBRA-gemini\state\osint_targets.json"
DEFAULT_DIGEST_WIN = r"G:\My Drive\UMBRA_CORE\UMBRA_GEMINI_BRIDGE\osint_latest_digest.json"


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def sha256_json(obj: Any) -> str:
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class OsintVault:
    """SQLite WAL vault with FTS5 search, delta-only dedup, and SHA-256 chain."""

    def __init__(self, db_path: pathlib.Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA synchronous=NORMAL;")
        self.fts_enabled = False
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                collected_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                seen_count INTEGER NOT NULL DEFAULT 1,
                target_type TEXT NOT NULL,
                target_id TEXT NOT NULL,
                confidence TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                prev_chain_hash TEXT NOT NULL,
                chain_hash TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_snapshots_target
                ON snapshots(target_type, target_id, id DESC);
            """
        )
        # Lightweight migration if upgrading from v1.0 table without last_seen_at / seen_count
        cols = {row[1] for row in self.conn.execute("PRAGMA table_info(snapshots)").fetchall()}
        if "last_seen_at" not in cols:
            self.conn.execute("ALTER TABLE snapshots ADD COLUMN last_seen_at TEXT NOT NULL DEFAULT ''")
            self.conn.execute("UPDATE snapshots SET last_seen_at = collected_at WHERE last_seen_at = ''")
        if "seen_count" not in cols:
            self.conn.execute("ALTER TABLE snapshots ADD COLUMN seen_count INTEGER NOT NULL DEFAULT 1")

        try:
            self.conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS snapshots_fts
                USING fts5(target_type, target_id, payload_json, content='snapshots', content_rowid='id');
                """
            )
            self.fts_enabled = True
        except sqlite3.OperationalError:
            self.fts_enabled = False
        self.conn.commit()

    def _latest_for(self, target_type: str, target_id: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute(
            """
            SELECT id, payload_json, payload_sha256, collected_at, seen_count
            FROM snapshots
            WHERE target_type = ? AND target_id = ?
            ORDER BY id DESC LIMIT 1
            """,
            (target_type, target_id),
        ).fetchone()
        if not row:
            return None
        return {
            "id": row[0],
            "payload": json.loads(row[1]),
            "payload_sha256": row[2],
            "collected_at": row[3],
            "seen_count": row[4],
        }

    def _last_chain_hash(self) -> str:
        row = self.conn.execute(
            "SELECT chain_hash FROM snapshots ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return row[0] if row else "0" * 64

    def record(
        self,
        target_type: str,
        target_id: str,
        payload: Dict[str, Any],
        confidence: str = "C1",
        store_unchanged: bool = False,
    ) -> Dict[str, Any]:
        previous = self._latest_for(target_type, target_id)
        payload_hash = sha256_json(payload)
        changed = previous is None or previous["payload_sha256"] != payload_hash
        diff_keys: List[str] = []
        if previous is not None and changed:
            old_p = previous["payload"]
            all_keys = sorted(set(old_p.keys()) | set(payload.keys()))
            diff_keys = [k for k in all_keys if old_p.get(k) != payload.get(k)]

        now_iso = utc_now_iso()
        if previous is not None and not changed and not store_unchanged:
            new_count = int(previous["seen_count"]) + 1
            self.conn.execute(
                "UPDATE snapshots SET last_seen_at = ?, seen_count = ? WHERE id = ?",
                (now_iso, new_count, previous["id"]),
            )
            self.conn.commit()
            return {
                "target_type": target_type,
                "target_id": target_id,
                "confidence": confidence,
                "is_first_seen": False,
                "changed": False,
                "stored_new_row": False,
                "seen_count": new_count,
                "diff_keys": [],
                "payload_sha256": payload_hash,
                "chain_hash": self._last_chain_hash(),
                "collected_at": now_iso,
                "data": payload,
            }

        prev_hash = self._last_chain_hash()
        chain_material = {
            "prev_chain_hash": prev_hash,
            "collected_at": now_iso,
            "target_type": target_type,
            "target_id": target_id,
            "payload_sha256": payload_hash,
        }
        chain_hash = sha256_json(chain_material)
        payload_text = json.dumps(payload, sort_keys=True, ensure_ascii=False)

        cur = self.conn.execute(
            """
            INSERT INTO snapshots (
                collected_at, last_seen_at, seen_count, target_type, target_id,
                confidence, payload_json, payload_sha256, prev_chain_hash, chain_hash
            ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now_iso,
                now_iso,
                target_type,
                target_id,
                confidence,
                payload_text,
                payload_hash,
                prev_hash,
                chain_hash,
            ),
        )
        if self.fts_enabled and cur.lastrowid is not None:
            self.conn.execute(
                "INSERT INTO snapshots_fts(rowid, target_type, target_id, payload_json) VALUES (?, ?, ?, ?)",
                (cur.lastrowid, target_type, target_id, payload_text),
            )
        self.conn.commit()
        return {
            "target_type": target_type,
            "target_id": target_id,
            "confidence": confidence,
            "is_first_seen": previous is None,
            "changed": changed,
            "stored_new_row": True,
            "seen_count": 1,
            "diff_keys": diff_keys,
            "payload_sha256": payload_hash,
            "chain_hash": chain_hash,
            "collected_at": now_iso,
            "data": payload,
        }

    def verify_chain(self) -> Dict[str, Any]:
        rows = self.conn.execute(
            """
            SELECT id, collected_at, target_type, target_id,
                   payload_json, payload_sha256, prev_chain_hash, chain_hash
            FROM snapshots ORDER BY id ASC
            """
        ).fetchall()
        expected_prev = "0" * 64
        for row in rows:
            rid, collected_at, ttype, tid, pjson, phash, prev_hash, chash = row
            recomputed_phash = sha256_json(json.loads(pjson))
            if recomputed_phash != phash:
                return {"valid": False, "rows_checked": len(rows), "broken_at_id": rid, "reason": "payload_hash_mismatch"}
            if prev_hash != expected_prev:
                return {"valid": False, "rows_checked": len(rows), "broken_at_id": rid, "reason": "prev_chain_mismatch"}
            recomputed_chash = sha256_json(
                {
                    "prev_chain_hash": prev_hash,
                    "collected_at": collected_at,
                    "target_type": ttype,
                    "target_id": tid,
                    "payload_sha256": phash,
                }
            )
            if recomputed_chash != chash:
                return {"valid": False, "rows_checked": len(rows), "broken_at_id": rid, "reason": "chain_hash_mismatch"}
            expected_prev = chash
        return {"valid": True, "rows_checked": len(rows), "chain_tip": expected_prev}

    def search_fts(self, query: str, limit: int = 10) -> List[Dict[str, Any]]:
        if not self.fts_enabled:
            return []
        rows = self.conn.execute(
            """
            SELECT s.id, s.target_type, s.target_id, s.confidence, s.last_seen_at
            FROM snapshots_fts f
            JOIN snapshots s ON s.id = f.rowid
            WHERE snapshots_fts MATCH ?
            ORDER BY s.id DESC LIMIT ?
            """,
            ('"' + query.replace('"', '""') + '"', limit),
        ).fetchall()
        return [
            {"id": r[0], "target_type": r[1], "target_id": r[2], "confidence": r[3], "last_seen_at": r[4]}
            for r in rows
        ]

    def build_digest(self, limit: int = 25) -> Dict[str, Any]:
        total = self.conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
        latest_rows = self.conn.execute(
            """
            SELECT s.target_type, s.target_id, s.confidence, s.collected_at,
                   s.last_seen_at, s.seen_count, s.payload_sha256
            FROM snapshots s
            INNER JOIN (
                SELECT target_type, target_id, MAX(id) AS max_id
                FROM snapshots GROUP BY target_type, target_id
            ) m ON s.id = m.max_id
            ORDER BY s.last_seen_at DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return {
            "schema": "umbra.osint.digest.v1.1",
            "generated_at": utc_now_iso(),
            "total_delta_rows": total,
            "chain": self.verify_chain(),
            "targets": [
                {
                    "target_type": r[0],
                    "target_id": r[1],
                    "confidence": r[2],
                    "first_seen_delta_at": r[3],
                    "last_seen_at": r[4],
                    "seen_count": r[5],
                    "payload_sha256": r[6],
                }
                for r in latest_rows
            ],
        }

    def close(self) -> None:
        self.conn.close()


def _http_get_json_with_meta(
    url: str, timeout: int = 12, token: Optional[str] = None
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.github+json",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        rate_meta = {
            "status": resp.status,
            "ratelimit_remaining": resp.headers.get("X-RateLimit-Remaining"),
            "ratelimit_reset": resp.headers.get("X-RateLimit-Reset"),
        }
        return json.loads(resp.read().decode("utf-8")), rate_meta


def collect_github_repo(repo: str, timeout: int = 12) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("UMBRA_GITHUB_TOKEN")
    base = f"https://api.github.com/repos/{repo.strip()}"
    meta, rate_meta = _http_get_json_with_meta(base, timeout=timeout, token=token)
    latest_release: Optional[Dict[str, Any]] = None
    try:
        rel, rel_rate = _http_get_json_with_meta(f"{base}/releases/latest", timeout=timeout, token=token)
        rate_meta = rel_rate
        latest_release = {
            "tag_name": rel.get("tag_name"),
            "published_at": rel.get("published_at"),
            "html_url": rel.get("html_url"),
        }
    except urllib.error.HTTPError as e:
        if e.code != 404:
            latest_release = {"error": f"HTTP {e.code}"}

    payload = {
        "full_name": meta.get("full_name"),
        "default_branch": meta.get("default_branch"),
        "stars": meta.get("stargazers_count"),
        "forks": meta.get("forks_count"),
        "open_issues": meta.get("open_issues_count"),
        "pushed_at": meta.get("pushed_at"),
        "language": meta.get("language"),
        "license": (meta.get("license") or {}).get("spdx_id"),
        "archived": meta.get("archived"),
        "latest_release": latest_release,
    }
    return payload, rate_meta


def _probe_http_head(host: str, timeout: int = 8) -> Dict[str, Any]:
    req = urllib.request.Request(
        f"https://{host}/",
        headers={"User-Agent": USER_AGENT},
        method="HEAD",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {
                "http_status": resp.status,
                "final_url": resp.geturl(),
                "server": resp.headers.get("Server"),
                "hsts_present": bool(resp.headers.get("Strict-Transport-Security")),
                "csp_present": bool(resp.headers.get("Content-Security-Policy")),
            }
    except urllib.error.HTTPError as e:
        return {
            "http_status": e.code,
            "final_url": e.geturl(),
            "server": e.headers.get("Server") if e.headers else None,
            "hsts_present": bool(e.headers.get("Strict-Transport-Security")) if e.headers else False,
            "csp_present": bool(e.headers.get("Content-Security-Policy")) if e.headers else False,
        }
    except Exception as e:
        return {"error": str(e)}


def collect_domain_tls(domain: str, timeout: int = 10) -> Dict[str, Any]:
    host = domain.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    ips = sorted({info[4][0] for info in socket.getaddrinfo(host, 443)})
    ctx = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
            tls_version = ssock.version()

    not_after_raw = cert.get("notAfter")
    days_left: Optional[int] = None
    if not_after_raw:
        expires = dt.datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=dt.timezone.utc
        )
        days_left = (expires - dt.datetime.now(dt.timezone.utc)).days

    issuer = dict(item[0] for item in cert.get("issuer", ()))
    subject = dict(item[0] for item in cert.get("subject", ()))
    sans = [val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"][:15]
    return {
        "host": host,
        "resolved_ips": ips[:10],
        "tls_version": tls_version,
        "subject_cn": subject.get("commonName"),
        "issuer_org": issuer.get("organizationName") or issuer.get("commonName"),
        "not_after": not_after_raw,
        "days_until_expiry": days_left,
        "san_count": len(cert.get("subjectAltName", ())),
        "san_sample": sans,
        "http_head": _probe_http_head(host, timeout=min(timeout, 8)),
    }


def collect_file_meta(file_path: str) -> Dict[str, Any]:
    p = pathlib.Path(file_path).expanduser().resolve()
    st = p.stat()
    mime, _ = mimetypes.guess_type(str(p))
    return {
        "name": p.name,
        "size_bytes": st.st_size,
        "mime_type": mime or "application/octet-stream",
        "modified_utc": dt.datetime.fromtimestamp(st.st_mtime, tz=dt.timezone.utc).isoformat(),
        "sha256": sha256_file(p),
    }


def default_db_path() -> pathlib.Path:
    if os.name == "nt":
        return pathlib.Path(DEFAULT_DB_WIN)
    return pathlib.Path("/tmp/umbra_osint_vault_test.db")


def discover_default_config() -> Optional[pathlib.Path]:
    candidates = [
        pathlib.Path(__file__).resolve().parent / "osint_targets.json",
    ]
    if os.name == "nt":
        candidates.append(pathlib.Path(DEFAULT_TARGETS_WIN))
    for c in candidates:
        if c.exists():
            return c
    return None


def run_self_test() -> int:
    test_db = pathlib.Path("/tmp/umbra_osint_selftest_v11.db")
    if test_db.exists():
        test_db.unlink()

    vault = OsintVault(test_db)
    try:
        r1 = vault.record("github_repo", "example/repo", {"stars": 100, "pushed_at": "2026-12-27T00:00:00Z"}, "C1")
        r2 = vault.record("github_repo", "example/repo", {"stars": 100, "pushed_at": "2026-12-27T00:00:00Z"}, "C1")
        r3 = vault.record("github_repo", "example/repo", {"stars": 105, "pushed_at": "2026-12-28T00:00:00Z"}, "C1")
        meta = collect_file_meta(__file__)
        r4 = vault.record("file_meta", meta["name"], meta, "C1")

        # Verify chain & FTS5 & digest
        chain_ok = vault.verify_chain()
        fts_hits = vault.search_fts("example/repo") if vault.fts_enabled else []
        digest = vault.build_digest()

        assert r1["is_first_seen"] is True and r1["stored_new_row"] is True
        assert r2["changed"] is False and r2["stored_new_row"] is False and r2["seen_count"] == 2
        assert r3["changed"] is True and r3["diff_keys"] == ["pushed_at", "stars"]
        assert chain_ok["valid"] is True and chain_ok["rows_checked"] == 3
        assert digest["total_delta_rows"] == 3

        # Tamper detection check
        vault.conn.execute("UPDATE snapshots SET payload_json = '{\"stars\":999}' WHERE id = 1")
        vault.conn.commit()
        chain_tampered = vault.verify_chain()
        assert chain_tampered["valid"] is False and chain_tampered["broken_at_id"] == 1

        output = {
            "schema": SCHEMA_VERSION,
            "mode": "self_test",
            "status": "SUCCESS",
            "checks": {
                "first_seen_detected": r1["is_first_seen"],
                "dedup_unchanged_no_bloat": (not r2["stored_new_row"]) and (r2["seen_count"] == 2),
                "delta_detected": r3["changed"],
                "diff_keys": r3["diff_keys"],
                "fts5_enabled": vault.fts_enabled,
                "fts5_hits": len(fts_hits),
                "chain_valid_before_tamper": chain_ok["valid"],
                "chain_caught_tamper": not chain_tampered["valid"],
                "digest_rows": digest["total_delta_rows"],
                "self_sha256": meta["sha256"],
            },
        }
        print(json.dumps(output, indent=2))
        return 0
    finally:
        vault.close()
        if test_db.exists():
            test_db.unlink()


def main() -> int:
    parser = argparse.ArgumentParser(description="UMBRA OSINT Collector v1.1")
    parser.add_argument("--self-test", action="store_true", help="Run offline test incl. tamper check")
    parser.add_argument("--verify-chain", action="store_true", help="Verify vault SHA-256 chain")
    parser.add_argument("--search", type=str, default=None, help="FTS5 keyword search in vault")
    parser.add_argument("--repo", action="append", default=[], help="GitHub repo (owner/name)")
    parser.add_argument("--domain", action="append", default=[], help="Public domain for DNS/TLS/HEAD")
    parser.add_argument("--file", action="append", default=[], help="Local file path for metadata")
    parser.add_argument("--config", type=str, default=None, help="JSON file with targets")
    parser.add_argument("--db", type=str, default=None, help="Override SQLite vault path")
    parser.add_argument("--export-digest", type=str, default=None, help="Write read-only digest JSON")
    parser.add_argument("--store-unchanged", action="store_true", help="Disable delta-only dedup")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    db_path = pathlib.Path(args.db) if args.db else default_db_path()
    vault = OsintVault(db_path)
    try:
        if args.verify_chain:
            res = {"schema": SCHEMA_VERSION, "mode": "verify_chain", "db_path": str(db_path), "chain": vault.verify_chain()}
            print(json.dumps(res, indent=2))
            return 0 if res["chain"]["valid"] else 1

        if args.search:
            res = {"schema": SCHEMA_VERSION, "mode": "search", "query": args.search, "hits": vault.search_fts(args.search)}
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0

        repos = list(args.repo)
        domains = list(args.domain)
        files = list(args.file)
        cfg_path = pathlib.Path(args.config) if args.config else None
        if not (repos or domains or files or cfg_path):
            cfg_path = discover_default_config()

        if cfg_path:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            repos.extend(cfg.get("repos", []))
            domains.extend(cfg.get("domains", []))
            files.extend(cfg.get("files", []))

        if not (repos or domains or files):
            report = {
                "schema": SCHEMA_VERSION,
                "mode": "status_no_targets",
                "db_path": str(db_path),
                "status": "IDLE",
                "hint": "Provide --repo/--domain/--file/--config or place osint_targets.json in state/.",
                "digest": vault.build_digest(),
            }
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 0

        results: List[Dict[str, Any]] = []
        errors: List[Dict[str, str]] = []
        rate_limits: Dict[str, Any] = {}

        for repo in repos:
            try:
                data, rmeta = collect_github_repo(repo)
                rate_limits[repo] = rmeta
                results.append(vault.record("github_repo", repo, data, "C1", store_unchanged=args.store_unchanged))
            except Exception as exc:
                errors.append({"target_type": "github_repo", "target_id": repo, "error": str(exc)})

        for domain in domains:
            try:
                data = collect_domain_tls(domain)
                results.append(vault.record("domain_tls", domain, data, "C1", store_unchanged=args.store_unchanged))
            except Exception as exc:
                errors.append({"target_type": "domain_tls", "target_id": domain, "error": str(exc)})

        for fp in files:
            try:
                data = collect_file_meta(fp)
                results.append(vault.record("file_meta", fp, data, "C1", store_unchanged=args.store_unchanged))
            except Exception as exc:
                errors.append({"target_type": "file_meta", "target_id": fp, "error": str(exc)})

        digest_path: Optional[pathlib.Path] = None
        if args.export_digest:
            digest_path = pathlib.Path(args.export_digest)
        elif os.name == "nt" and pathlib.Path(DEFAULT_DIGEST_WIN).parent.exists():
            digest_path = pathlib.Path(DEFAULT_DIGEST_WIN)

        if digest_path:
            digest_path.parent.mkdir(parents=True, exist_ok=True)
            digest_path.write_text(json.dumps(vault.build_digest(), indent=2, ensure_ascii=False), encoding="utf-8")

        report = {
            "schema": SCHEMA_VERSION,
            "node": socket.gethostname(),
            "collected_at": utc_now_iso(),
            "db_path": str(db_path),
            "digest_exported_to": str(digest_path) if digest_path else None,
            "status": "SUCCESS" if not errors else ("PARTIAL" if results else "ERROR"),
            "summary": {
                "collected": len(results),
                "changed": sum(1 for r in results if r["changed"]),
                "new_delta_rows": sum(1 for r in results if r["stored_new_row"]),
                "errors": len(errors),
            },
            "github_rate_limits": rate_limits,
            "results": results,
            "errors": errors,
        }
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["status"] in ("SUCCESS", "PARTIAL") else 1
    finally:
        vault.close()


if __name__ == "__main__":
    sys.exit(main())