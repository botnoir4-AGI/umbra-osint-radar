#!/usr/bin/env python3
"""UMBRA OSINT Layer Health Ledger & Active Alert Dispatcher v1.0 (Stdlib-Only)

Closes BlindSpot gaps:
  1. Eliminates silent degradation by consolidating all 22 endpoints (Layers A-U + GitHub)
     into state/osint_layer_health.json with explicit OK / DEGRADED / NO_KEY / FALLBACK / ERROR counts.
  2. Sends active push alerts when master_score >= threshold (default 55) or >= 2 layers ERROR:
       - Channel 1 (zero extra secrets): GitHub Issue Alert via built-in GITHUB_TOKEN.
       - Channel 2 (optional): Telegram Bot push (TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID).
       - Channel 3 (optional): Generic / Discord webhook (ALERT_WEBHOOK_URL).

Usage:
  python3 umbra_osint_alert_dispatcher.py --self-test
  python3 umbra_osint_alert_dispatcher.py --dispatch --state-dir state --threshold 55
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = "umbra.osint.health_alert.v1.0"
USER_AGENT = "UMBRA-OSINT-Alert/1.0 (Adiguna.Sopyan.RootKey)"

ALL_CYBER_LAYERS = [
    "A_crt_sh",
    "B_wayback_cdx",
    "C_cisa_kev",
    "D_arxiv_precedence",
    "E_osv_dev",
    "F_openalex",
    "G_threatfox",
]
ALL_GEOINT_LAYERS = [
    "H_bmkg_seismic",
    "I_usgs_seismic",
    "J_open_meteo",
    "K_osm_overpass",
    "L_opensky",
]


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _http_post_json(url: str, payload: Dict[str, Any], headers: Optional[Dict[str, str]] = None, timeout: int = 12) -> int:
    hdrs = {"User-Agent": USER_AGENT, "Content-Type": "application/json", "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=hdrs, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status


def _http_get_json(url: str, headers: Optional[Dict[str, str]] = None, timeout: int = 12) -> Any:
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def build_health_ledger(digest: Dict[str, Any], expansion: Dict[str, Any]) -> Dict[str, Any]:
    fusion = digest.get("fusion") or {}
    cyber_active = set(fusion.get("cyber_layers") or [])
    geoint_active = set(fusion.get("geoint_layers") or [])
    errors = digest.get("errors") or []
    err_blob = " ".join(f"{e.get('stage','')} {e.get('target','')} {e.get('error','')}" for e in errors).lower()

    entries: List[Dict[str, Any]] = []

    # 1. GitHub REST API collector
    gh_err = any("github" in str(e.get("stage", "")).lower() or "collector" in str(e.get("stage", "")).lower() for e in errors)
    entries.append(
        {
            "layer": "GH_collector",
            "group": "cyber",
            "health": "ERROR" if gh_err else "OK",
            "reason": "collector error" if gh_err else "",
        }
    )

    # 2. Layers A-G (cyber precursor)
    for lid in ALL_CYBER_LAYERS:
        if lid in cyber_active:
            entries.append({"layer": lid, "group": "cyber", "health": "OK", "reason": ""})
        elif lid == "G_threatfox" and not os.environ.get("ABUSECH_AUTH_KEY", "").strip():
            entries.append({"layer": lid, "group": "cyber", "health": "NO_KEY", "reason": "ABUSECH_AUTH_KEY belum diisi"})
        elif any(tok in err_blob for tok in (lid.lower(), lid.split("_")[1].lower())):
            entries.append({"layer": lid, "group": "cyber", "health": "DEGRADED", "reason": "HTTP/timeout di siklus ini"})
        else:
            entries.append({"layer": lid, "group": "cyber", "health": "DEGRADED", "reason": "tidak aktif di output"})

    # 3. Layers H-L (GEOINT)
    for lid in ALL_GEOINT_LAYERS:
        if lid in geoint_active:
            entries.append({"layer": lid, "group": "geoint", "health": "OK", "reason": ""})
        elif any(tok in err_blob for tok in (lid.lower(), lid.split("_")[1].lower())):
            entries.append({"layer": lid, "group": "geoint", "health": "DEGRADED", "reason": "HTTP/timeout di siklus ini"})
        else:
            entries.append({"layer": lid, "group": "geoint", "health": "DEGRADED", "reason": "tidak aktif di output"})

    # 4. Layers M-U (expansion v2.0)
    exp_layers = (expansion.get("fusion") or {}).get("layers") or []
    for item in exp_layers:
        lid = str(item.get("layer") or "unknown")
        health = str(item.get("health") or ("OK" if item.get("status") == "ok" else "ERROR")).upper()
        reason = str(item.get("reason") or item.get("error") or "")[:160]
        if lid == "P_nvd_cve" and item.get("auth_mode") == "public_rate_limited" and health == "OK":
            reason = "tanpa NVD_API_KEY (rate-limited)"
        entries.append(
            {
                "layer": lid,
                "group": "expansion",
                "health": health,
                "reason": reason,
                "latency_ms": item.get("latency_ms"),
            }
        )

    counts = {"OK": 0, "DEGRADED": 0, "NO_KEY": 0, "FALLBACK": 0, "ERROR": 0}
    for e in entries:
        h = e["health"]
        counts[h] = counts.get(h, 0) + 1
    total = len(entries) or 1
    usable = counts["OK"] + counts["FALLBACK"]
    return {
        "schema": SCHEMA_VERSION,
        "generated_at": utc_now_iso(),
        "total_endpoints": len(entries),
        "usable_endpoints": usable,
        "coverage_pct": round((usable / total) * 100, 1),
        "counts": counts,
        "layers": entries,
    }


def _should_alert(digest: Dict[str, Any], health: Dict[str, Any], threshold: int) -> tuple[bool, List[str]]:
    reasons: List[str] = []
    fusion = digest.get("fusion") or {}
    score = int(fusion.get("master_score") or 0)
    if score >= threshold:
        reasons.append(f"master_score {score} >= threshold {threshold} ({fusion.get('severity', 'UNKNOWN')})")
    err_cnt = int((health.get("counts") or {}).get("ERROR") or 0)
    if err_cnt >= 2:
        reasons.append(f"{err_cnt} layer ERROR terdeteksi")
    return bool(reasons), reasons


def _send_github_issue(title: str, body: str) -> Dict[str, Any]:
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not token or not repo:
        return {"channel": "github_issue", "sent": False, "reason": "missing GITHUB_TOKEN/GITHUB_REPOSITORY"}
    hdrs = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    try:
        open_url = f"https://api.github.com/repos/{repo}/issues?state=open&labels=osint-alert&per_page=1"
        existing = _http_get_json(open_url, headers=hdrs)
        if isinstance(existing, list) and existing:
            issue_num = existing[0]["number"]
            c_url = f"https://api.github.com/repos/{repo}/issues/{issue_num}/comments"
            st = _http_post_json(c_url, {"body": body}, headers=hdrs)
            return {"channel": "github_issue", "sent": True, "mode": "comment", "issue": issue_num, "http_status": st}
    except Exception:
        pass
    try:
        url = f"https://api.github.com/repos/{repo}/issues"
        st = _http_post_json(url, {"title": title, "body": body, "labels": ["osint-alert"]}, headers=hdrs)
        return {"channel": "github_issue", "sent": True, "mode": "create", "http_status": st}
    except urllib.error.HTTPError as exc:
        # Retry once without label in case label does not exist and repo forbids auto-create
        if exc.code == 422:
            try:
                url = f"https://api.github.com/repos/{repo}/issues"
                st = _http_post_json(url, {"title": title, "body": body}, headers=hdrs)
                return {"channel": "github_issue", "sent": True, "mode": "create_no_label", "http_status": st}
            except Exception as exc2:
                return {"channel": "github_issue", "sent": False, "reason": str(exc2)[:160]}
        return {"channel": "github_issue", "sent": False, "reason": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"channel": "github_issue", "sent": False, "reason": str(exc)[:160]}


def _send_telegram(text: str) -> Dict[str, Any]:
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if not token or not chat_id:
        return {"channel": "telegram", "sent": False, "reason": "skipped_missing_secret"}
    try:
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        st = _http_post_json(url, {"chat_id": chat_id, "text": text[:3900], "disable_web_page_preview": True})
        return {"channel": "telegram", "sent": True, "http_status": st}
    except Exception as exc:
        return {"channel": "telegram", "sent": False, "reason": str(exc)[:160]}


def _send_webhook(text: str, summary: Dict[str, Any]) -> Dict[str, Any]:
    url = os.environ.get("ALERT_WEBHOOK_URL", "").strip()
    if not url:
        return {"channel": "webhook", "sent": False, "reason": "skipped_missing_secret"}
    try:
        st = _http_post_json(url, {"content": text[:1900], "text": text[:1900], "summary": summary})
        return {"channel": "webhook", "sent": True, "http_status": st}
    except Exception as exc:
        return {"channel": "webhook", "sent": False, "reason": str(exc)[:160]}


def run_self_test() -> int:
    mock_digest = {
        "fusion": {
            "master_score": 82,
            "severity": "HIGH",
            "cyber_layers": ["C_cisa_kev", "D_arxiv_precedence"],
            "geoint_layers": ["H_bmkg_seismic", "I_usgs_seismic"],
        },
        "errors": [{"stage": "precursor", "target": "crt.sh", "error": "HTTP 502"}],
    }
    mock_exp = {
        "fusion": {
            "layers": [
                {"layer": "M_nasa_firms", "health": "NO_KEY", "reason": "missing key"},
                {"layer": "Q_jdih_regulation", "health": "OK", "latency_ms": 210.5},
                {"layer": "R_bgp_ripestat", "health": "OK", "latency_ms": 340.2},
            ]
        }
    }
    health = build_health_ledger(mock_digest, mock_exp)
    triggered, reasons = _should_alert(mock_digest, health, threshold=55)
    print(json.dumps({"status": "SUCCESS", "triggered": triggered, "reasons": reasons, "health": health}, indent=2))
    return 0


def run_dispatch(state_dir: pathlib.Path, threshold: int) -> int:
    digest = json.loads((state_dir / "osint_master_digest.json").read_text(encoding="utf-8"))
    expansion = json.loads((state_dir / "osint_expansion_latest.json").read_text(encoding="utf-8"))
    health = build_health_ledger(digest, expansion)
    (state_dir / "osint_layer_health.json").write_text(json.dumps(health, indent=2, ensure_ascii=False), encoding="utf-8")

    triggered, reasons = _should_alert(digest, health, threshold)
    deliveries: List[Dict[str, Any]] = []
    if triggered:
        fusion = digest.get("fusion") or {}
        score = fusion.get("master_score", 0)
        sev = fusion.get("severity", "UNKNOWN")
        title = f"[OSINT ALERT] Score {score}/100 ({sev}) — Coverage {health['coverage_pct']}%"
        body_lines = [
            f"### {title}",
            f"- **Waktu:** `{utc_now_iso()}`",
            f"- **Pemicu:** {'; '.join(reasons)}",
            f"- **Coverage Endpoint:** `{health['usable_endpoints']}/{health['total_endpoints']}` (`{health['coverage_pct']}%`)",
            f"- **Health Breakdown:** `{json.dumps(health['counts'])}`",
            "",
            "Cek ringkasan lengkap di `state/OSINT_DAILY_BRIEF.md` dan `state/osint_layer_health.json`.",
        ]
        msg = "\n".join(body_lines)
        deliveries.append(_send_github_issue(title, msg))
        deliveries.append(_send_telegram(msg))
        deliveries.append(_send_webhook(msg, {"score": score, "severity": sev, "counts": health["counts"]}))

    print(
        json.dumps(
            {
                "status": "SUCCESS",
                "alert_triggered": triggered,
                "reasons": reasons,
                "coverage_pct": health["coverage_pct"],
                "counts": health["counts"],
                "deliveries": deliveries,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="UMBRA OSINT Layer Health Ledger & Alert Dispatcher v1.0")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--dispatch", action="store_true")
    parser.add_argument("--state-dir", default="state")
    parser.add_argument("--threshold", type=int, default=55)
    args = parser.parse_args()
    if args.self_test or not args.dispatch:
        return run_self_test()
    return run_dispatch(pathlib.Path(args.state_dir), args.threshold)


if __name__ == "__main__":
    sys.exit(main())
