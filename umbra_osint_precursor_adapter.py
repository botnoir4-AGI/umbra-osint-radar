#!/usr/bin/env python3
"""UMBRA OSINT Precursor & Divergence Fusion Adapter v1.1 (7 Layers, Stdlib-Only)

Combined with umbra_osint_collector_v1.py (GitHub REST API + DNS/TLS/HTTP HEAD),
this gives UMBRA OSINT 8 active, orthogonal, authorized public API endpoints:

  [Collector] GitHub REST API
  Layer A — crt.sh JSON API        (Certificate Transparency Precursor)
  Layer B — Wayback CDX API        (Silent Deletion & Content Digest Drift)
  Layer C — CISA KEV JSON Feed     (Active Exploitation Velocity)
  Layer D — arXiv Atom API         (Early Preprint Scientific Precedence)
  Layer E — OSV.dev REST API       (Open-Source Dependency Advisories)
  Layer F — OpenAlex REST API      (Citation Graph & Research Momentum)
  Layer G — Abuse.ch ThreatFox API (Active Malware IOC Velocity; optional key)

Core Fusion Engine:
  Cross-Layer Convergence Scorer (0-100) + Counter-Hypothesis Seed tags
  (C1-C4 confidence) + automatic OsintVault recording when co-located.

Usage:
  python umbra_osint_precursor_adapter.py --self-test
  python umbra_osint_precursor_adapter.py \
    --domain headscale.net \
    --wayback-prefix headscale.net/stable/ \
    --stack headscale,openssl,docker \
    --arxiv "post-quantum ML-DSA" \
    --osv "PyPI:cryptography,Go:tailscale.com" \
    --openalex "post-quantum mesh" \
    --threatfox-days 1
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import socket
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = "umbra.osint.precursor_fusion.v1.1"
USER_AGENT = "UMBRA-OSINT-PrecursorAdapter/1.1 (Adiguna.Sopyan.RootKey; public-api-only)"
PRELAUNCH_TOKENS = (
    "api", "beta", "canary", "dev", "internal", "legacy", "migrat",
    "preview", "prod", "sandbox", "staging", "stage", "test", "v2", "v3", "zero",
)
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
ARXIV_API_URL = "https://export.arxiv.org/api/query"
OSV_API_URL = "https://api.osv.dev/v1/query"
OPENALEX_API_URL = "https://api.openalex.org/works"
THREATFOX_API_URL = "https://threatfox-api.abuse.ch/api/v1/"


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def sha256_json(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _http_get_text(url: str, timeout: int = 15) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _http_post_json(
    url: str, body: Dict[str, Any], timeout: int = 15, extra_headers: Optional[Dict[str, str]] = None
) -> Dict[str, Any]:
    headers = {
        "User-Agent": USER_AGENT,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if extra_headers:
        headers.update(extra_headers)
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


# ---------------------------------------------------------------------------
# Layer A — Certificate Transparency Precursor (crt.sh)
# ---------------------------------------------------------------------------
def parse_ct_logs(raw_entries: List[Dict[str, Any]], max_items: int = 40) -> Dict[str, Any]:
    seen_names = set()
    prelaunch_hits: List[Dict[str, Any]] = []
    all_names: List[str] = []

    for entry in raw_entries:
        name_value = str(entry.get("name_value", ""))
        logged_at = entry.get("entry_timestamp") or entry.get("not_before")
        issuer = entry.get("issuer_name")
        for line in name_value.splitlines():
            host = line.strip().lower().lstrip("*.")
            if not host or host in seen_names:
                continue
            seen_names.add(host)
            all_names.append(host)
            labels = host.split(".")[0]
            matched_tokens = [tok for tok in PRELAUNCH_TOKENS if tok in labels]
            if matched_tokens:
                prelaunch_hits.append(
                    {"host": host, "tokens": matched_tokens, "logged_at": logged_at, "issuer": issuer}
                )

    return {
        "layer": "A_ct_logs",
        "confidence": "C1",
        "unique_subdomains": len(all_names),
        "sample_subdomains": sorted(all_names)[:max_items],
        "prelaunch_signals": prelaunch_hits[:max_items],
    }


def fetch_ct_logs(domain: str, timeout: int = 18) -> Dict[str, Any]:
    clean = domain.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    url = f"https://crt.sh/?q={urllib.parse.quote(f'%.{clean}')}&output=json"
    data = json.loads(_http_get_text(url, timeout=timeout))
    res = parse_ct_logs(data if isinstance(data, list) else [])
    res["target"] = clean
    return res


# ---------------------------------------------------------------------------
# Layer B — Historical Deletion & Digest Drift (Wayback CDX API)
# ---------------------------------------------------------------------------
def parse_wayback_cdx(rows: List[List[str]]) -> Dict[str, Any]:
    if not rows or len(rows) < 2:
        return {"layer": "B_wayback_drift", "confidence": "C1", "urls_tracked": 0, "silent_deletions": [], "digest_revisions": []}
    header = rows[0]
    idx = {col: i for i, col in enumerate(header)}
    by_url: Dict[str, List[Dict[str, str]]] = {}

    for row in rows[1:]:
        if len(row) < len(header):
            continue
        by_url.setdefault(row[idx["original"]], []).append(
            {"ts": row[idx["timestamp"]], "status": row[idx["statuscode"]], "digest": row[idx["digest"]], "mime": row[idx["mimetype"]]}
        )

    silent_deletions: List[Dict[str, Any]] = []
    digest_revisions: List[Dict[str, Any]] = []
    for orig, hist in by_url.items():
        hist.sort(key=lambda x: x["ts"])
        had_200 = any(h["status"] == "200" for h in hist)
        latest = hist[-1]
        if had_200 and latest["status"] in ("403", "404", "410"):
            silent_deletions.append({"url": orig, "last_status": latest["status"], "last_ts": latest["ts"], "snapshots": len(hist)})
        unique_digests: List[str] = []
        for h in hist:
            if h["status"] == "200" and (not unique_digests or unique_digests[-1] != h["digest"]):
                unique_digests.append(h["digest"])
        if len(unique_digests) > 1:
            digest_revisions.append({"url": orig, "distinct_content_versions": len(unique_digests), "latest_ts": latest["ts"], "latest_digest": unique_digests[-1]})

    return {
        "layer": "B_wayback_drift",
        "confidence": "C1",
        "urls_tracked": len(by_url),
        "silent_deletions": silent_deletions[:25],
        "digest_revisions": digest_revisions[:25],
    }


def fetch_wayback_cdx(prefix: str, limit: int = 120, timeout: int = 18) -> Dict[str, Any]:
    encoded = urllib.parse.quote(prefix.strip(), safe="/:")
    url = f"https://web.archive.org/cdx/search/cdx?url={encoded}*&output=json&fl=urlkey,timestamp,original,mimetype,statuscode,digest&limit={limit}"
    rows = json.loads(_http_get_text(url, timeout=timeout))
    res = parse_wayback_cdx(rows if isinstance(rows, list) else [])
    res["target"] = prefix
    return res


# ---------------------------------------------------------------------------
# Layer C — Active Exploitation Velocity (CISA KEV)
# ---------------------------------------------------------------------------
def parse_cisa_kev(kev_doc: Dict[str, Any], stack_keywords: List[str], max_items: int = 20) -> Dict[str, Any]:
    vulns = kev_doc.get("vulnerabilities", [])
    kws = [k.strip().lower() for k in stack_keywords if k.strip()]
    matches: List[Dict[str, Any]] = []
    for v in vulns:
        haystack = " ".join(
            str(v.get(field, ""))
            for field in ("vendorProject", "product", "vulnerabilityName", "shortDescription", "cveID")
        ).lower()
        hit_kws = [k for k in kws if re.search(rf"\b{re.escape(k)}\b", haystack) or k in haystack]
        if hit_kws:
            matches.append(
                {
                    "cve_id": v.get("cveID"),
                    "vendor": v.get("vendorProject"),
                    "product": v.get("product"),
                    "date_added": v.get("dateAdded"),
                    "known_ransomware_use": v.get("knownRansomwareCampaignUse"),
                    "matched_keywords": hit_kws,
                }
            )
    matches.sort(key=lambda m: str(m.get("date_added") or ""), reverse=True)
    return {
        "layer": "C_cisa_kev",
        "confidence": "C1",
        "catalog_version": kev_doc.get("catalogVersion"),
        "total_catalog_count": len(vulns),
        "stack_keywords": kws,
        "matched_count": len(matches),
        "matches": matches[:max_items],
    }


def fetch_cisa_kev(stack_keywords: List[str], timeout: int = 20) -> Dict[str, Any]:
    return parse_cisa_kev(json.loads(_http_get_text(CISA_KEV_URL, timeout=timeout)), stack_keywords)


# ---------------------------------------------------------------------------
# Layer D — Scientific Precedence (arXiv Public Atom API)
# ---------------------------------------------------------------------------
def parse_arxiv_atom(xml_text: str, max_items: int = 10) -> Dict[str, Any]:
    ns = {"a": "http://www.w3.org/2005/Atom"}
    root = ET.fromstring(xml_text)
    papers: List[Dict[str, Any]] = []
    for entry in root.findall("a:entry", ns)[:max_items]:
        title = " ".join(entry.findtext("a:title", default="", namespaces=ns).split())
        papers.append(
            {
                "id": entry.findtext("a:id", default="", namespaces=ns),
                "title": title,
                "published": entry.findtext("a:published", default="", namespaces=ns),
                "updated": entry.findtext("a:updated", default="", namespaces=ns),
                "categories": [c.attrib.get("term", "") for c in entry.findall("a:category", ns)][:5],
            }
        )
    return {"layer": "D_arxiv_precedence", "confidence": "C1", "paper_count": len(papers), "papers": papers}


def fetch_arxiv(query: str, max_results: int = 8, timeout: int = 18) -> Dict[str, Any]:
    url = f"{ARXIV_API_URL}?search_query={urllib.parse.quote(f'all:{query.strip()}')}&sortBy=submittedDate&sortOrder=descending&max_results={max_results}"
    res = parse_arxiv_atom(_http_get_text(url, timeout=timeout), max_items=max_results)
    res["query"] = query
    return res


# ---------------------------------------------------------------------------
# Layer E — Open-Source Dependency Advisories (OSV.dev REST API)
# ---------------------------------------------------------------------------
def parse_osv_response(doc: Dict[str, Any], ecosystem: str, package: str, max_items: int = 15) -> Dict[str, Any]:
    vulns = doc.get("vulns") or []
    items: List[Dict[str, Any]] = []
    for v in vulns[:max_items]:
        items.append(
            {
                "id": v.get("id"),
                "summary": v.get("summary"),
                "published": v.get("published"),
                "modified": v.get("modified"),
                "aliases": (v.get("aliases") or [])[:5],
            }
        )
    return {
        "layer": "E_osv_advisories",
        "confidence": "C1",
        "ecosystem": ecosystem,
        "package": package,
        "vuln_count": len(vulns),
        "vulns": items,
    }


def fetch_osv(spec: str, timeout: int = 15) -> Dict[str, Any]:
    if ":" not in spec:
        raise ValueError(f"Invalid --osv spec '{spec}'. Expected 'Ecosystem:package' (e.g. PyPI:cryptography).")
    ecosystem, package = spec.split(":", 1)
    doc = _http_post_json(
        OSV_API_URL,
        {"package": {"name": package.strip(), "ecosystem": ecosystem.strip()}},
        timeout=timeout,
    )
    return parse_osv_response(doc, ecosystem.strip(), package.strip())


# ---------------------------------------------------------------------------
# Layer F — Citation Graph & Research Momentum (OpenAlex REST API)
# ---------------------------------------------------------------------------
def parse_openalex_works(doc: Dict[str, Any], query: str, max_items: int = 10) -> Dict[str, Any]:
    results = doc.get("results") or []
    works: List[Dict[str, Any]] = []
    for w in results[:max_items]:
        loc = w.get("primary_location") or {}
        src = loc.get("source") or {}
        works.append(
            {
                "id": w.get("id"),
                "title": w.get("title"),
                "publication_date": w.get("publication_date"),
                "cited_by_count": w.get("cited_by_count", 0),
                "doi": w.get("doi"),
                "venue": src.get("display_name"),
            }
        )
    return {
        "layer": "F_openalex_momentum",
        "confidence": "C1",
        "query": query,
        "total_results": (doc.get("meta") or {}).get("count", len(results)),
        "work_count": len(works),
        "works": works,
    }


def fetch_openalex(query: str, per_page: int = 8, timeout: int = 18) -> Dict[str, Any]:
    q = urllib.parse.quote(query.strip())
    url = f"{OPENALEX_API_URL}?search={q}&per-page={per_page}&sort=publication_date:desc"
    return parse_openalex_works(json.loads(_http_get_text(url, timeout=timeout)), query.strip(), max_items=per_page)


# ---------------------------------------------------------------------------
# Layer G — Active Malware IOC Velocity (Abuse.ch ThreatFox API)
# ---------------------------------------------------------------------------
def parse_threatfox(doc: Dict[str, Any], keywords: Optional[List[str]] = None, max_items: int = 15) -> Dict[str, Any]:
    raw_iocs = doc.get("data")
    if not isinstance(raw_iocs, list):
        return {
            "layer": "G_abusech_threatfox",
            "confidence": "C1",
            "query_status": doc.get("query_status"),
            "ioc_count": 0,
            "iocs": [],
        }

    kws = [k.strip().lower() for k in (keywords or []) if k.strip()]
    matched: List[Dict[str, Any]] = []
    for item in raw_iocs:
        hay = " ".join(
            str(item.get(f, "")) for f in ("ioc", "ioc_type", "threat_type", "malware_printable", "tags")
        ).lower()
        if kws and not any(k in hay for k in kws):
            continue
        matched.append(
            {
                "id": item.get("id"),
                "ioc": item.get("ioc"),
                "ioc_type": item.get("ioc_type"),
                "threat_type": item.get("threat_type"),
                "malware": item.get("malware_printable"),
                "confidence_level": item.get("confidence_level"),
                "first_seen": item.get("first_seen"),
            }
        )
    return {
        "layer": "G_abusech_threatfox",
        "confidence": "C1",
        "query_status": doc.get("query_status"),
        "total_received": len(raw_iocs),
        "ioc_count": len(matched),
        "iocs": matched[:max_items],
    }


def fetch_threatfox(days: int = 1, keywords: Optional[List[str]] = None, timeout: int = 18) -> Dict[str, Any]:
    api_key = os.environ.get("ABUSECH_AUTH_KEY") or os.environ.get("THREATFOX_AUTH_KEY")
    extra_headers = {"Auth-Key": api_key} if api_key else None
    doc = _http_post_json(
        THREATFOX_API_URL,
        {"query": "get_iocs", "days": max(1, min(days, 7))},
        timeout=timeout,
        extra_headers=extra_headers,
    )
    return parse_threatfox(doc, keywords=keywords)


# ---------------------------------------------------------------------------
# Core Fusion Engine — Cross-Layer Convergence & Anomaly Scorer
# ---------------------------------------------------------------------------
def fuse_signals(layer_results: List[Dict[str, Any]]) -> Dict[str, Any]:
    active_layers: List[str] = []
    signal_flags: List[Dict[str, Any]] = []
    score = 0

    for res in layer_results:
        layer = res.get("layer", "unknown")
        if layer == "A_ct_logs" and res.get("prelaunch_signals"):
            hits = res["prelaunch_signals"]
            active_layers.append(layer)
            pts = min(25, 10 + 4 * len(hits))
            score += pts
            signal_flags.append({"signal_type": "PRELAUNCH_INFRA_SIGNAL", "layer": layer, "points": pts, "confidence": "C1", "evidence_count": len(hits), "detail": [h["host"] for h in hits[:5]]})
        elif layer == "B_wayback_drift":
            dels, revs = res.get("silent_deletions", []), res.get("digest_revisions", [])
            if dels or revs:
                active_layers.append(layer)
                if dels:
                    pts = min(30, 14 + 8 * len(dels))
                    score += pts
                    signal_flags.append({"signal_type": "SILENT_DELETION_SIGNAL", "layer": layer, "points": pts, "confidence": "C1", "evidence_count": len(dels), "detail": [d["url"] for d in dels[:5]]})
                if revs:
                    pts = min(15, 5 + 4 * len(revs))
                    score += pts
                    signal_flags.append({"signal_type": "CONTENT_DRIFT_SIGNAL", "layer": layer, "points": pts, "confidence": "C1", "evidence_count": len(revs), "detail": [r["url"] for r in revs[:5]]})
        elif layer == "C_cisa_kev" and res.get("matches"):
            matches = res["matches"]
            active_layers.append(layer)
            pts = min(35, 18 + 5 * len(matches))
            score += pts
            signal_flags.append({"signal_type": "STACK_EXPOSURE_ALERT", "layer": layer, "points": pts, "confidence": "C1", "evidence_count": len(matches), "detail": [m["cve_id"] for m in matches[:5]]})
        elif layer == "D_arxiv_precedence" and res.get("papers"):
            papers = res["papers"]
            active_layers.append(layer)
            pts = min(15, 5 + 3 * len(papers))
            score += pts
            signal_flags.append({"signal_type": "EARLY_RESEARCH_SIGNAL", "layer": layer, "points": pts, "confidence": "C2", "evidence_count": len(papers), "detail": [p["title"] for p in papers[:3]]})
        elif layer == "E_osv_advisories" and res.get("vuln_count", 0) > 0:
            vulns = res.get("vulns", [])
            active_layers.append(layer)
            pts = min(25, 10 + 3 * res["vuln_count"])
            score += pts
            signal_flags.append({"signal_type": "DEPENDENCY_ADVISORY_SIGNAL", "layer": layer, "points": pts, "confidence": "C1", "evidence_count": res["vuln_count"], "detail": [v["id"] for v in vulns[:5]]})
        elif layer == "F_openalex_momentum" and res.get("work_count", 0) > 0:
            works = res.get("works", [])
            active_layers.append(layer)
            pts = min(15, 5 + 2 * res["work_count"])
            score += pts
            signal_flags.append({"signal_type": "CITATION_MOMENTUM_SIGNAL", "layer": layer, "points": pts, "confidence": "C2", "evidence_count": res["work_count"], "detail": [w["title"] for w in works[:3]]})
        elif layer == "G_abusech_threatfox" and res.get("ioc_count", 0) > 0:
            iocs = res.get("iocs", [])
            active_layers.append(layer)
            pts = min(30, 12 + 4 * res["ioc_count"])
            score += pts
            signal_flags.append({"signal_type": "ACTIVE_IOC_VELOCITY", "layer": layer, "points": pts, "confidence": "C1", "evidence_count": res["ioc_count"], "detail": [f"{i['malware']}:{i['ioc_type']}" for i in iocs[:5]]})

    unique_layers = sorted(set(active_layers))
    if len(unique_layers) >= 2:
        bonus = min(25, (len(unique_layers) - 1) * 8)
        score += bonus
        signal_flags.append({"signal_type": "MULTI_LAYER_CONVERGENCE", "layer": "FUSION_CORE", "points": bonus, "confidence": "C2", "evidence_count": len(unique_layers), "detail": unique_layers})

    final_score = min(100, score)
    severity = "CRITICAL" if final_score >= 80 else "HIGH" if final_score >= 55 else "ELEVATED" if final_score >= 30 else "BASELINE"
    return {
        "convergence_score": final_score,
        "severity": severity,
        "active_layers": unique_layers,
        "signals": signal_flags,
        "fusion_sha256": sha256_json({"score": final_score, "signals": signal_flags}),
    }


def _try_record_in_vault(fusion: Dict[str, Any], layers: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    try:
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
        import umbra_osint_collector_v1 as collector  # type: ignore

        vault = collector.OsintVault(collector.default_db_path())
        try:
            return vault.record(
                "precursor_fusion",
                "umbra_global_watch",
                {"fusion": fusion, "layer_count": len(layers)},
                confidence="C2" if len(fusion["active_layers"]) >= 2 else "C1",
            )
        finally:
            vault.close()
    except Exception:
        return None


def run_self_test() -> int:
    l_ct = parse_ct_logs([{"name_value": "staging-api.example.org\nwww.example.org", "entry_timestamp": "2026-12-26T00:00:00", "issuer_name": "Let's Encrypt"}])
    l_wb = parse_wayback_cdx([
        ["urlkey", "timestamp", "original", "mimetype", "statuscode", "digest"],
        ["org,example)/policy", "20261101000000", "https://example.org/policy", "text/html", "200", "AAA"],
        ["org,example)/policy", "20261201000000", "https://example.org/policy", "text/html", "200", "BBB"],
        ["org,example)/draft", "20261115000000", "https://example.org/draft", "text/html", "200", "CCC"],
        ["org,example)/draft", "20261220000000", "https://example.org/draft", "text/html", "404", "DDD"],
    ])
    l_kev = parse_cisa_kev({"catalogVersion": "2026.12.28", "vulnerabilities": [{"cveID": "CVE-2026-123903", "vendorProject": "Broadcom", "product": "VMware vCenter", "vulnerabilityName": "Auth bypass", "dateAdded": "2026-12-15", "knownRansomwareCampaignUse": "Unknown"}]}, ["vmware"])
    l_ax = parse_arxiv_atom('<feed xmlns="http://www.w3.org/2005/Atom"><entry><id>http://arxiv.org/abs/2612.00001</id><published>2026-12-24T00:00:00Z</published><updated>2026-12-24T00:00:00Z</updated><title>ML-DSA Mesh Control</title><category term="cs.CR"/></entry></feed>')
    l_osv = parse_osv_response({"vulns": [{"id": "GHSA-0001-test", "summary": "TLS edge bug", "published": "2026-12-10T00:00:00Z", "modified": "2026-12-12T00:00:00Z", "aliases": ["CVE-2026-5555"]}]}, "PyPI", "cryptography")
    l_oa = parse_openalex_works({"meta": {"count": 42}, "results": [{"id": "https://openalex.org/W1", "title": "Sovereign Cloud Governance", "publication_date": "2026-12-01", "cited_by_count": 7, "doi": "10.0000/test", "primary_location": {"source": {"display_name": "IEEE"}}}]}, "sovereign cloud")
    l_tf = parse_threatfox({"query_status": "ok", "data": [{"id": "101", "ioc": "198.51.100.10:443", "ioc_type": "ip:port", "threat_type": "botnet_cc", "malware_printable": "SampleRAT", "confidence_level": 90, "first_seen": "2026-12-27 12:00:00 UTC"}]}, keywords=["samplerat"])

    fusion = fuse_signals([l_ct, l_wb, l_kev, l_ax, l_osv, l_oa, l_tf])
    assert len(fusion["active_layers"]) == 7
    assert fusion["severity"] == "CRITICAL"

    print(json.dumps({
        "schema": SCHEMA_VERSION,
        "mode": "self_test",
        "status": "SUCCESS",
        "layer_count": len(fusion["active_layers"]),
        "layers_triggered": fusion["active_layers"],
        "convergence_score": fusion["convergence_score"],
        "severity": fusion["severity"],
        "signal_types": [s["signal_type"] for s in fusion["signals"]],
        "fusion_sha256": fusion["fusion_sha256"],
    }, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="UMBRA OSINT Precursor & Divergence Fusion Adapter v1.1")
    parser.add_argument("--self-test", action="store_true", help="Offline test across all 7 layers + fusion")
    parser.add_argument("--domain", action="append", default=[], help="Layer A: Domain for crt.sh CT logs")
    parser.add_argument("--wayback-prefix", action="append", default=[], help="Layer B: URL prefix for Wayback CDX")
    parser.add_argument("--stack", type=str, default="", help="Layer C: Comma-separated watch-stack for CISA KEV")
    parser.add_argument("--arxiv", action="append", default=[], help="Layer D: Query for arXiv")
    parser.add_argument("--osv", type=str, default="", help="Layer E: Comma-separated Ecosystem:package for OSV.dev")
    parser.add_argument("--openalex", action="append", default=[], help="Layer F: Query for OpenAlex")
    parser.add_argument("--threatfox-days", type=int, default=0, help="Layer G: Fetch recent Abuse.ch ThreatFox IOCs (1-7 days)")
    parser.add_argument("--threatfox-filter", type=str, default="", help="Optional comma-separated filter keywords for ThreatFox")
    parser.add_argument("--out", type=str, default=None, help="Optional output JSON report path")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    layers: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []

    for d in args.domain:
        try:
            layers.append(fetch_ct_logs(d))
        except Exception as exc:
            errors.append({"layer": "A_ct_logs", "target": d, "error": str(exc)})
    for prefix in args.wayback_prefix:
        try:
            layers.append(fetch_wayback_cdx(prefix))
        except Exception as exc:
            errors.append({"layer": "B_wayback_drift", "target": prefix, "error": str(exc)})
    if args.stack.strip():
        try:
            layers.append(fetch_cisa_kev(args.stack.split(",")))
        except Exception as exc:
            errors.append({"layer": "C_cisa_kev", "target": args.stack, "error": str(exc)})
    for q in args.arxiv:
        try:
            layers.append(fetch_arxiv(q))
        except Exception as exc:
            errors.append({"layer": "D_arxiv_precedence", "target": q, "error": str(exc)})
    for spec in [s.strip() for s in args.osv.split(",") if s.strip()]:
        try:
            layers.append(fetch_osv(spec))
        except Exception as exc:
            errors.append({"layer": "E_osv_advisories", "target": spec, "error": str(exc)})
    for q in args.openalex:
        try:
            layers.append(fetch_openalex(q))
        except Exception as exc:
            errors.append({"layer": "F_openalex_momentum", "target": q, "error": str(exc)})
    if args.threatfox_days > 0:
        try:
            kws = [k.strip() for k in args.threatfox_filter.split(",") if k.strip()] or None
            layers.append(fetch_threatfox(days=args.threatfox_days, keywords=kws))
        except Exception as exc:
            errors.append({"layer": "G_abusech_threatfox", "target": f"{args.threatfox_days}d", "error": str(exc)})

    fusion = fuse_signals(layers)
    vault_entry = _try_record_in_vault(fusion, layers) if layers else None

    report = {
        "schema": SCHEMA_VERSION,
        "node": socket.gethostname(),
        "generated_at": utc_now_iso(),
        "status": "SUCCESS" if not errors else ("PARTIAL" if layers else "ERROR"),
        "fusion": fusion,
        "vault_recorded": bool(vault_entry),
        "layers": layers,
        "errors": errors,
    }
    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out:
        out_path = pathlib.Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    print(rendered)
    return 0 if report["status"] in ("SUCCESS", "PARTIAL") else 1


if __name__ == "__main__":
    sys.exit(main())