#!/usr/bin/env python3
"""UMBRA OSINT Orchestrator v1.0 (Cross-Domain Cyber-Physical Fusion)

Single entry-point nervous system connecting all 3 UMBRA OSINT modules:
  1. umbra_osint_collector_v1.py       (GitHub REST, DNS/TLS/HEAD, OsintVault)
  2. umbra_osint_precursor_adapter.py  (Layers A-G: crt.sh, Wayback, KEV, arXiv, OSV, OpenAlex, ThreatFox)
  3. umbra_geoint_sensor_adapter.py    (Layers H-L: BMKG, USGS, Open-Meteo, OSM Overpass, OpenSky)

Key Capabilities (Closing BlindSpot Audit Gaps #1, #3, #5):
  - Cross-Domain Master Score (0-100) fusing Cyber + Policy + Physical layers.
  - Adiguna Signal Profile relevance calibration (suppresses generic noise).
  - Automatic Counter-Hypothesis Ledger seed generation (H1 / H2 / missing evidence / falsification check).
  - Threshold Alert Sink (osint_alerts.jsonl) when severity >= HIGH.
  - Unified Master Digest export (osint_master_digest.json) for MCP/Drive visibility.
  - Safe --self-test mode (zero egress) and --live mode (Colab/NUC ready).

Usage:
  python umbra_osint_orchestrator.py --self-test
  python umbra_osint_orchestrator.py --live --config osint_targets.json --out-dir ./out
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import socket
import sys
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = "umbra.osint.orchestrator.v1.0"
DEFAULT_TARGETS_WIN = r"C:\UMBRA_CORE\UMBRA-gemini\state\osint_targets.json"
DEFAULT_ALERTS_NAME = "osint_alerts.jsonl"
DEFAULT_DIGEST_NAME = "osint_master_digest.json"

# Adiguna Signal Profile — boosts signals aligned to Operator finality & core domains
ADIGUNA_SIGNAL_WEIGHTS: Dict[str, int] = {
    "pdn": 8,
    "rperpres": 8,
    "bssn": 6,
    "komdigi": 6,
    "sovereign": 6,
    "ml-dsa": 8,
    "post-quantum": 8,
    "aetharshield": 8,
    "headscale": 7,
    "tailscale": 5,
    "atcs": 7,
    "prabumulih": 7,
    "agricarbon": 7,
    "carbon": 5,
    "ransomware": 6,
    "indonesia": 5,
    "bandung": 4,
    "java": 3,
}


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def sha256_json(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _import_sibling(module_name: str):
    here = str(pathlib.Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    return __import__(module_name)


def compute_relevance_boost(payload: Any) -> Dict[str, Any]:
    blob = json.dumps(payload, ensure_ascii=False).lower()
    matched: Dict[str, int] = {}
    for term, weight in ADIGUNA_SIGNAL_WEIGHTS.items():
        if term in blob:
            matched[term] = weight
    total_boost = min(20, sum(matched.values()))
    return {"boost_points": total_boost, "matched_terms": sorted(matched.keys())}


def build_counter_hypothesis_seed(
    cyber_layers: List[str],
    geoint_layers: List[str],
    matched_terms: List[str],
    master_score: int,
) -> Dict[str, Any]:
    cross_domain = bool(cyber_layers) and bool(geoint_layers)
    return {
        "H1_primary": (
            "Cross-domain convergence indicates a real structural shift affecting monitored assets."
            if cross_domain
            else "Concentrated signals within one domain warrant targeted follow-up verification."
        ),
        "H2_counter": (
            "Coincidental timing across independent public feeds (seasonal/routine releases or benign background activity)."
        ),
        "missing_disconfirming_evidence": [
            "Primary operator/agency confirmation or timestamped changelog refuting correlation",
            "Baseline historical frequency over >=30 days from sovereign vault",
        ],
        "falsification_check": (
            "Re-poll identical targets on next scheduled cycle; downgrade if delta clears or remains single-layer."
        ),
        "focus_terms": matched_terms[:8],
        "confidence": "C2" if cross_domain and master_score >= 55 else ("C3" if cyber_layers or geoint_layers else "C4"),
    }


def fuse_cyber_physical(
    collector_summary: Dict[str, Any],
    precursor_fusion: Dict[str, Any],
    geoint_fusion: Dict[str, Any],
) -> Dict[str, Any]:
    c_score = int(precursor_fusion.get("convergence_score") or 0)
    g_score = int(geoint_fusion.get("geoint_score") or 0)
    changed_count = int(collector_summary.get("changed") or 0)
    delta_bonus = min(15, changed_count * 5)

    cyber_layers = list(precursor_fusion.get("active_layers") or [])
    geoint_layers = list(geoint_fusion.get("active_layers") or [])
    cross_domain_bonus = 12 if (cyber_layers and geoint_layers) else 0

    relevance = compute_relevance_boost(
        {
            "precursor": precursor_fusion.get("signals", []),
            "geoint": geoint_fusion.get("signals", []),
            "collector": collector_summary,
        }
    )

    weighted_base = int(round(0.6 * c_score + 0.4 * g_score)) if (c_score and g_score) else max(c_score, g_score)
    master_score = min(100, weighted_base + delta_bonus + cross_domain_bonus + relevance["boost_points"])
    severity = (
        "CRITICAL" if master_score >= 80
        else "HIGH" if master_score >= 55
        else "ELEVATED" if master_score >= 30
        else "BASELINE"
    )

    ledger_seed = build_counter_hypothesis_seed(
        cyber_layers=cyber_layers,
        geoint_layers=geoint_layers,
        matched_terms=relevance["matched_terms"],
        master_score=master_score,
    )

    result = {
        "master_score": master_score,
        "severity": severity,
        "components": {
            "precursor_score": c_score,
            "geoint_score": g_score,
            "collector_delta_bonus": delta_bonus,
            "cross_domain_bonus": cross_domain_bonus,
            "adiguna_relevance_boost": relevance["boost_points"],
        },
        "matched_profile_terms": relevance["matched_terms"],
        "cyber_layers": cyber_layers,
        "geoint_layers": geoint_layers,
        "counter_hypothesis_seed": ledger_seed,
    }
    result["orchestrator_sha256"] = sha256_json(result)
    return result


def emit_outputs(report: Dict[str, Any], out_dir: pathlib.Path, alert_threshold: int = 55) -> Dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    digest_path = out_dir / DEFAULT_DIGEST_NAME
    alerts_path = out_dir / DEFAULT_ALERTS_NAME

    digest_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    alert_emitted = False
    fusion = report.get("fusion") or {}
    if int(fusion.get("master_score") or 0) >= alert_threshold:
        alert_entry = {
            "ts_utc": report.get("generated_at"),
            "node": report.get("node"),
            "master_score": fusion.get("master_score"),
            "severity": fusion.get("severity"),
            "matched_profile_terms": fusion.get("matched_profile_terms", []),
            "confidence": (fusion.get("counter_hypothesis_seed") or {}).get("confidence"),
            "orchestrator_sha256": fusion.get("orchestrator_sha256"),
        }
        with alerts_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(alert_entry, ensure_ascii=False) + "\n")
        alert_emitted = True

    return {
        "digest_path": str(digest_path),
        "alerts_path": str(alerts_path),
        "alert_emitted": alert_emitted,
    }


def run_self_test() -> int:
    collector = _import_sibling("umbra_osint_collector_v1")
    precursor = _import_sibling("umbra_osint_precursor_adapter")
    geoint = _import_sibling("umbra_geoint_sensor_adapter")

    # Mock signals spanning Cyber + Policy + GEOINT + Adiguna Signal Profile
    l_ct = precursor.parse_ct_logs([{"name_value": "staging-api.headscale.net", "entry_timestamp": "2026-12-28T00:00:00", "issuer_name": "LE"}])
    l_kev = precursor.parse_cisa_kev({"catalogVersion": "2026.12.28", "vulnerabilities": [{"cveID": "CVE-2026-123903", "vendorProject": "Broadcom", "product": "VMware vCenter", "vulnerabilityName": "PDN-style ransomware stack flaw", "dateAdded": "2026-12-15", "knownRansomwareCampaignUse": "Known"}]}, ["vmware"])
    l_ax = precursor.parse_arxiv_atom('<feed xmlns="http://www.w3.org/2005/Atom"><entry><id>http://arxiv.org/abs/2612.1</id><published>2026-12-27T00:00:00Z</published><updated>2026-12-27T00:00:00Z</updated><title>Post-Quantum ML-DSA for Sovereign Mesh</title><category term="cs.CR"/></entry></feed>')
    p_fusion = precursor.fuse_signals([l_ct, l_kev, l_ax])

    l_bmkg = geoint.parse_bmkg_autogempa({"Infogempa": {"gempa": {"DateTime": "2026-12-28T06:00:00Z", "Tanggal": "28 Des 2026", "Jam": "13:00 WIB", "Coordinates": "-6.9,107.6", "Magnitude": "5.2", "Kedalaman": "10 km", "Wilayah": "Bandung, Indonesia", "Potensi": "Tidak berpotensi tsunami"}}})
    l_wx = geoint.parse_open_meteo({"current": {"time": "2026-12-28T08:00", "temperature_2m": 25.0, "precipitation": 12.0, "wind_speed_10m": 18.0, "weather_code": 63}}, -6.9175, 107.6191)
    g_fusion = geoint.fuse_geoint_signals([l_bmkg, l_wx])

    master = fuse_cyber_physical({"collected": 3, "changed": 2}, p_fusion, g_fusion)

    out_dir = pathlib.Path("/tmp/umbra_osint_orch_selftest")
    if out_dir.exists():
        for child in out_dir.iterdir():
            child.unlink()
    report = {
        "schema": SCHEMA_VERSION,
        "mode": "self_test",
        "node": socket.gethostname(),
        "generated_at": utc_now_iso(),
        "status": "SUCCESS",
        "fusion": master,
    }
    io_res = emit_outputs(report, out_dir, alert_threshold=55)

    # Verify vault interoperability
    test_db = out_dir / "test_vault.db"
    vault = collector.OsintVault(test_db)
    try:
        v_rec = vault.record("orchestrator_master", "umbra_sovereign_watch", master, confidence=master["counter_hypothesis_seed"]["confidence"])
        chain = vault.verify_chain()
    finally:
        vault.close()

    assert master["master_score"] >= 55
    assert master["components"]["cross_domain_bonus"] == 12
    assert master["components"]["adiguna_relevance_boost"] > 0
    assert io_res["alert_emitted"] is True
    assert v_rec["is_first_seen"] is True and chain["valid"] is True

    # Cleanup temp test directory
    for child in out_dir.iterdir():
        child.unlink()
    out_dir.rmdir()

    print(json.dumps({
        "schema": SCHEMA_VERSION,
        "mode": "self_test",
        "status": "SUCCESS",
        "master_score": master["master_score"],
        "severity": master["severity"],
        "components": master["components"],
        "matched_profile_terms": master["matched_profile_terms"],
        "confidence": master["counter_hypothesis_seed"]["confidence"],
        "alert_emitted": io_res["alert_emitted"],
        "vault_chain_valid": chain["valid"],
        "orchestrator_sha256": master["orchestrator_sha256"],
    }, indent=2))
    return 0


def run_live(config_path: pathlib.Path, out_dir: pathlib.Path) -> int:
    collector = _import_sibling("umbra_osint_collector_v1")
    precursor = _import_sibling("umbra_osint_precursor_adapter")
    geoint = _import_sibling("umbra_geoint_sensor_adapter")

    cfg = json.loads(config_path.read_text(encoding="utf-8"))
    errors: List[Dict[str, str]] = []

    # 1. Collector layer
    db_path = collector.default_db_path()
    vault = collector.OsintVault(db_path)
    collected, changed = 0, 0
    try:
        for repo in cfg.get("repos", []):
            try:
                data, _ = collector.collect_github_repo(repo)
                rec = vault.record("github_repo", repo, data, "C1")
                collected += 1
                changed += 1 if rec["changed"] else 0
            except Exception as exc:
                errors.append({"stage": "collector_repo", "target": repo, "error": str(exc)})
        for domain in cfg.get("domains", []):
            try:
                data = collector.collect_domain_tls(domain)
                rec = vault.record("domain_tls", domain, data, "C1")
                collected += 1
                changed += 1 if rec["changed"] else 0
            except Exception as exc:
                errors.append({"stage": "collector_domain", "target": domain, "error": str(exc)})

        # 2. Precursor layer (A-G)
        pw = cfg.get("precursor_watch") or {}
        p_layers: List[Dict[str, Any]] = []
        for d in pw.get("ct_domains", []):
            try:
                p_layers.append(precursor.fetch_ct_logs(d))
            except Exception as exc:
                errors.append({"stage": "A_ct_logs", "target": d, "error": str(exc)})
        for pref in pw.get("wayback_prefixes", []):
            try:
                p_layers.append(precursor.fetch_wayback_cdx(pref))
            except Exception as exc:
                errors.append({"stage": "B_wayback_drift", "target": pref, "error": str(exc)})
        if pw.get("stack_keywords"):
            try:
                p_layers.append(precursor.fetch_cisa_kev(pw["stack_keywords"]))
            except Exception as exc:
                errors.append({"stage": "C_cisa_kev", "target": "stack", "error": str(exc)})
        for q in pw.get("arxiv_queries", []):
            try:
                p_layers.append(precursor.fetch_arxiv(q))
            except Exception as exc:
                errors.append({"stage": "D_arxiv_precedence", "target": q, "error": str(exc)})
        for spec in pw.get("osv_packages", []):
            try:
                p_layers.append(precursor.fetch_osv(spec))
            except Exception as exc:
                errors.append({"stage": "E_osv_advisories", "target": spec, "error": str(exc)})
        for q in pw.get("openalex_queries", []):
            try:
                p_layers.append(precursor.fetch_openalex(q))
            except Exception as exc:
                errors.append({"stage": "F_openalex_momentum", "target": q, "error": str(exc)})

        p_fusion = precursor.fuse_signals(p_layers) if p_layers else {"convergence_score": 0, "active_layers": [], "signals": []}

        # 3. GEOINT layer (H-L)
        gw = cfg.get("geoint_watch") or {"bmkg": True, "usgs": True}
        g_layers: List[Dict[str, Any]] = []
        if gw.get("bmkg", True):
            try:
                g_layers.append(geoint.fetch_bmkg())
            except Exception as exc:
                errors.append({"stage": "H_bmkg_seismic", "target": "ID", "error": str(exc)})
        if gw.get("usgs", True):
            try:
                g_layers.append(geoint.fetch_usgs())
            except Exception as exc:
                errors.append({"stage": "I_usgs_seismic", "target": "global", "error": str(exc)})
        if gw.get("weather_latlon"):
            try:
                g_layers.append(geoint.fetch_weather(gw["weather_latlon"]))
            except Exception as exc:
                errors.append({"stage": "J_open_meteo_weather", "target": gw["weather_latlon"], "error": str(exc)})
        for spec in gw.get("overpass_specs", []):
            try:
                g_layers.append(geoint.fetch_overpass(spec))
            except Exception as exc:
                errors.append({"stage": "K_osm_overpass", "target": spec, "error": str(exc)})
        if gw.get("opensky_bbox"):
            try:
                g_layers.append(geoint.fetch_opensky(gw["opensky_bbox"]))
            except Exception as exc:
                errors.append({"stage": "L_opensky_adsb", "target": gw["opensky_bbox"], "error": str(exc)})

        g_fusion = geoint.fuse_geoint_signals(g_layers) if g_layers else {"geoint_score": 0, "active_layers": [], "signals": []}

        # 4. Unified Master Fusion & Vault Persistence
        collector_summary = {"collected": collected, "changed": changed}
        master = fuse_cyber_physical(collector_summary, p_fusion, g_fusion)
        vault.record("orchestrator_master", "umbra_sovereign_watch", master, confidence=master["counter_hypothesis_seed"]["confidence"])
        chain = vault.verify_chain()
    finally:
        vault.close()

    report = {
        "schema": SCHEMA_VERSION,
        "mode": "live",
        "node": socket.gethostname(),
        "generated_at": utc_now_iso(),
        "status": "SUCCESS" if not errors else "PARTIAL",
        "collector_summary": collector_summary,
        "fusion": master,
        "vault_chain": chain,
        "errors": errors,
    }
    io_res = emit_outputs(report, out_dir)
    report["outputs"] = io_res
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="UMBRA OSINT Orchestrator v1.0")
    parser.add_argument("--self-test", action="store_true", help="Offline end-to-end fusion test")
    parser.add_argument("--live", action="store_true", help="Run live sweep using osint_targets.json")
    parser.add_argument("--config", type=str, default=None, help="Path to osint_targets.json")
    parser.add_argument("--out-dir", type=str, default=".", help="Output dir for digest & alerts JSONL")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    cfg_path = pathlib.Path(args.config) if args.config else pathlib.Path(__file__).resolve().parent / "osint_targets.json"
    if not cfg_path.exists() and os.name == "nt":
        cfg_path = pathlib.Path(DEFAULT_TARGETS_WIN)
    if not cfg_path.exists():
        print(json.dumps({"schema": SCHEMA_VERSION, "status": "ERROR", "error": f"Config not found: {cfg_path}"}))
        return 1

    return run_live(cfg_path, pathlib.Path(args.out_dir))


if __name__ == "__main__":
    sys.exit(main())
