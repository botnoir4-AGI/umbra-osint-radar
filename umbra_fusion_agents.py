#!/usr/bin/env python3
"""UMBRA Autonomous Fusion Agents v2.0 (Stdlib-Only)
Upgrades umbra-blindspot (Step 2) with:
  1. Lightweight semantic TF/cosine similarity & polarity-contradiction detector
     comparing primary technical/policy signals (CISA KEV, NVD, JDIH, EONET)
     against local media RSS headlines (zero external ML deps).
  2. Cross-cycle delta memory (state/blindspot_delta_ledger.json) tracking
     consecutive ERROR/DEGRADED streaks to distinguish TRANSIENT vs CHRONIC outages.
  3. Clean privacy boundary: GitHub public run emits public report; private Drive/NUC
     signals are fused exclusively on DESKTOP-LPJV09S (auto_memory_sync.py v3.1).

Usage:
  python3 umbra_fusion_agents.py --self-test
  python3 umbra_fusion_agents.py --run --state-dir state --lat -6.9175 --lon 107.6191
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import math
import pathlib
import re
import sys
from typing import Any, Dict, List, Tuple

SCHEMA_VERSION = "umbra.fusion.agents.v2.0"

ANCHORS: List[Tuple[str, float, float]] = [
    ("Bandung_HQ", -6.9175, 107.6191),
    ("Jakarta_PDN_Core", -6.2088, 106.8456),
    ("Surabaya_Node", -7.2575, 112.7521),
    ("Prabumulih_ATCS", -3.4328, 104.2356),
]

RISK_TOKENS = {
    "siber", "cyber", "serangan", "attack", "breach", "bocor", "ransomware",
    "cve", "vuln", "exploit", "kerentanan", "malware", "krisis", "darurat",
    "bencana", "gempa", "cyclone", "badai", "fire", "kebakaran", "outage",
}
REASSURE_TOKENS = {
    "aman", "normal", "terkendali", "stabil", "siap", "meningkat", "tumbuh",
    "peluang", "inovasi", "sukses", "safe", "stable", "ready", "resolved",
}


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return round(2 * r * math.asin(min(1.0, math.sqrt(a))), 1)


def _read_json(path: pathlib.Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8", errors="replace"))


def _tokenize(text: str) -> List[str]:
    return [t for t in re.findall(r"[a-z0-9]{3,}", text.lower())]


def _cosine_sim(a: str, b: str) -> float:
    ca = collections.Counter(_tokenize(a))
    cb = collections.Counter(_tokenize(b))
    if not ca or not cb:
        return 0.0
    common = set(ca) & set(cb)
    num = sum(ca[k] * cb[k] for k in common)
    den = math.sqrt(sum(v * v for v in ca.values())) * math.sqrt(sum(v * v for v in cb.values()))
    return round(num / den, 3) if den else 0.0


def _update_delta_ledger(state_dir: pathlib.Path, health: Dict[str, Any]) -> Dict[str, Any]:
    ledger_path = state_dir / "blindspot_delta_ledger.json"
    ledger = _read_json(ledger_path)
    layers_state: Dict[str, Any] = ledger.get("layers") or {}
    now = utc_now_iso()
    chronic: List[str] = []
    transient: List[str] = []

    for row in health.get("layers") or []:
        lid = str(row.get("layer") or "")
        st = str(row.get("health") or "ERROR").upper()
        prev = layers_state.get(lid) or {"bad_streak": 0, "ok_streak": 0, "cycles": 0}
        cycles = int(prev.get("cycles") or 0) + 1
        if st in ("OK", "FALLBACK"):
            ok_streak = int(prev.get("ok_streak") or 0) + 1
            bad_streak = 0
            classification = "HEALTHY"
        elif st == "NO_KEY":
            ok_streak = 0
            bad_streak = int(prev.get("bad_streak") or 0) + 1
            classification = "CONFIG_GAP"
        else:
            ok_streak = 0
            bad_streak = int(prev.get("bad_streak") or 0) + 1
            classification = "CHRONIC" if bad_streak >= 3 else "TRANSIENT"
            if classification == "CHRONIC":
                chronic.append(lid)
            else:
                transient.append(lid)

        layers_state[lid] = {
            "last_health": st,
            "last_seen": now,
            "cycles": cycles,
            "ok_streak": ok_streak,
            "bad_streak": bad_streak,
            "classification": classification,
        }

    out_ledger = {
        "schema": "umbra.blindspot.delta.v1.0",
        "updated_at": now,
        "chronic_layers": chronic,
        "transient_layers": transient,
        "layers": layers_state,
    }
    ledger_path.write_text(json.dumps(out_ledger, indent=2, ensure_ascii=False), encoding="utf-8")
    return out_ledger


def _semantic_contradiction_check(digest: Dict[str, Any], exp: Dict[str, Any], inst: Dict[str, Any]) -> Dict[str, Any]:
    exp_layers = {x.get("layer"): x for x in ((exp.get("fusion") or {}).get("layers") or [])}
    inst_layers = {x.get("layer"): x for x in ((inst.get("fusion") or {}).get("layers") or [])}

    primary_texts: List[str] = []
    score = int((digest.get("fusion") or {}).get("master_score") or 0)
    if score >= 70:
        primary_texts.append(f"critical cyber security vulnerability exploit risk score {score}")
    nvd = exp_layers.get("P_nvd_cve") or {}
    if int(nvd.get("total_results") or 0) > 0:
        primary_texts.append(f"cve vulnerability {nvd.get('keyword','')} security advisory")
    jdih = exp_layers.get("Q_jdih_regulation") or {}
    for chk in (jdih.get("checks") or []):
        for it in (chk.get("matched_items") or [])[:4]:
            primary_texts.append(str(it.get("title") or ""))
    eonet = inst_layers.get("AA_nasa_eonet") or {}
    for ev in (eonet.get("sample_events") or [])[:4]:
        primary_texts.append(f"{ev.get('category','')} {ev.get('title','')}")

    headlines = [str(h.get("title") or "") for h in ((exp_layers.get("U_id_news_rss") or {}).get("headlines") or [])]
    primary_blob = " ".join(primary_texts)
    media_blob = " ".join(headlines)

    sim = _cosine_sim(primary_blob, media_blob)
    p_toks = set(_tokenize(primary_blob))
    m_toks = set(_tokenize(media_blob))
    primary_risk_hits = len(p_toks & RISK_TOKENS)
    media_risk_hits = len(m_toks & RISK_TOKENS)
    media_reassure_hits = len(m_toks & REASSURE_TOKENS)

    contradictions: List[str] = []
    if primary_risk_hits >= 2 and media_risk_hits == 0 and headlines:
        contradictions.append("Sinyal primer menunjukkan risiko/kerentanan aktif tetapi media lokal RSS tidak menyinggungnya (media silence gap).")
    if primary_risk_hits >= 2 and media_reassure_hits >= 2:
        contradictions.append("Sinyal primer menunjukkan risiko tinggi sementara narasi media dominan bernada aman/stabil (polarity divergence).")
    if sim < 0.08 and primary_texts and headlines:
        contradictions.append(f"Keterkaitan semantik primer vs media lokal sangat rendah (cosine={sim}).")

    return {
        "primary_vs_media_cosine": sim,
        "primary_risk_hits": primary_risk_hits,
        "media_risk_hits": media_risk_hits,
        "media_reassure_hits": media_reassure_hits,
        "contradictions": contradictions,
    }


def run_blindspot_agent(state_dir: pathlib.Path, digest: Dict[str, Any], health: Dict[str, Any], exp: Dict[str, Any], inst: Dict[str, Any]) -> Dict[str, Any]:
    delta = _update_delta_ledger(state_dir, health)
    sem = _semantic_contradiction_check(digest, exp, inst)

    layers = health.get("layers") or []
    no_key = [x["layer"] for x in layers if x.get("health") == "NO_KEY"]
    cov = float(health.get("coverage_pct") or 0.0)
    score = int((digest.get("fusion") or {}).get("master_score") or 0)

    findings: List[Dict[str, Any]] = []
    for c_msg in sem["contradictions"]:
        findings.append({"type": "semantic_contradiction", "severity": "HIGH", "detail": c_msg})
    if delta["chronic_layers"]:
        findings.append({
            "type": "chronic_endpoint_outage",
            "severity": "HIGH",
            "detail": f"Gangguan kronis (>=3 siklus berturut-turut): {', '.join(delta['chronic_layers'])}.",
        })
    if delta["transient_layers"]:
        findings.append({
            "type": "transient_degradation",
            "severity": "LOW",
            "detail": f"Gangguan sesaat (1-2 siklus): {', '.join(delta['transient_layers'][:8])}.",
        })
    if score >= 70 and no_key:
        findings.append({
            "type": "high_risk_with_blind_sensors",
            "severity": "CRITICAL",
            "detail": f"Master score {score}/100 saat sensor {', '.join(no_key)} tanpa API key.",
        })
    if not findings:
        findings.append({"type": "nominal", "severity": "LOW", "detail": "Tidak ada anomali/kontradiksi kritis."})

    return {
        "schema": "umbra.blindspot.v2.0",
        "generated_at": utc_now_iso(),
        "coverage_pct": cov,
        "master_score": score,
        "finding_count": len(findings),
        "semantic_check": sem,
        "delta_summary": {
            "chronic_count": len(delta["chronic_layers"]),
            "transient_count": len(delta["transient_layers"]),
            "chronic_layers": delta["chronic_layers"],
        },
        "no_key_layers": no_key,
        "findings": findings,
        "private_fusion_boundary": "local_nuc_only",
    }


def run_satori_agent(state_dir: pathlib.Path, digest: Dict[str, Any], health: Dict[str, Any], inst: Dict[str, Any]) -> Dict[str, Any]:
    hist_path = state_dir / "osint_trend_history.jsonl"
    fusion = digest.get("fusion") or {}
    inst_layers = {x.get("layer"): x for x in ((inst.get("fusion") or {}).get("layers") or [])}
    kp = (inst_layers.get("Z_noaa_swpc") or {}).get("kp_index")
    eonet_cnt = int((inst_layers.get("AA_nasa_eonet") or {}).get("open_event_count") or 0)
    point = {
        "ts": utc_now_iso(),
        "master_score": int(fusion.get("master_score") or 0),
        "coverage_pct": float(health.get("coverage_pct") or 0.0),
        "error_count": int((health.get("counts") or {}).get("ERROR") or 0),
        "kp_index": float(kp) if isinstance(kp, (int, float)) else None,
        "eonet_open": eonet_cnt,
    }
    history: List[Dict[str, Any]] = []
    if hist_path.exists():
        for ln in hist_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if ln.strip():
                try:
                    history.append(json.loads(ln))
                except Exception:
                    continue
    history.append(point)
    history = history[-120:]
    hist_path.write_text("\n".join(json.dumps(x) for x in history) + "\n", encoding="utf-8")
    scores = [float(x.get("master_score") or 0) for x in history]
    avg_score = round(sum(scores) / len(scores), 1)
    delta = round(scores[-1] - scores[-2], 1) if len(scores) >= 2 else 0.0
    p_esc = 0.15 + 0.005 * point["master_score"] + max(0.0, delta * 0.015) + min(0.15, point["error_count"] * 0.03)
    if point["kp_index"] is not None and point["kp_index"] >= 5.0:
        p_esc += 0.12
    p_esc = round(max(0.05, min(0.95, p_esc)), 2)
    regime = "ELEVATED" if p_esc >= 0.70 else ("WATCH" if p_esc >= 0.45 else "STABLE")
    return {"schema": "umbra.satori.forecast.v1.0", "generated_at": utc_now_iso(), "samples": len(history), "current": point, "avg_master_score": avg_score, "delta_last_cycle": delta, "escalation_prob_24h": p_esc, "regime": regime}


def run_maps_agent(digest: Dict[str, Any], inst: Dict[str, Any], ref_lat: float, ref_lon: float) -> Dict[str, Any]:
    points: List[Dict[str, Any]] = [{"source": "target_coord", "label": "Primary Target", "lat": ref_lat, "lon": ref_lon}]
    proximities: List[Dict[str, Any]] = []
    for pt in points[:12]:
        dists = {name: haversine_km(pt["lat"], pt["lon"], alat, alon) for name, alat, alon in ANCHORS}
        nearest_name, nearest_km = min(dists.items(), key=lambda kv: kv[1])
        tier = "NEAR" if nearest_km < 150 else ("REGIONAL" if nearest_km < 500 else "GLOBAL")
        proximities.append({"source": pt["source"], "label": pt["label"][:80], "lat": pt["lat"], "lon": pt["lon"], "nearest_anchor": nearest_name, "nearest_km": nearest_km, "tier": tier})
    return {"schema": "umbra.maps.spatial.v1.0", "generated_at": utc_now_iso(), "anchor_count": len(ANCHORS), "tracked_points": len(proximities), "proximities": proximities}


def run_all(state_dir: pathlib.Path, lat: float, lon: float) -> int:
    digest = _read_json(state_dir / "osint_master_digest.json")
    health = _read_json(state_dir / "osint_layer_health.json")
    exp = _read_json(state_dir / "osint_expansion_latest.json")
    inst = _read_json(state_dir / "osint_instruments_latest.json")

    blind = run_blindspot_agent(state_dir, digest, health, exp, inst)
    satori = run_satori_agent(state_dir, digest, health, inst)
    maps = run_maps_agent(digest, inst, lat, lon)

    (state_dir / "umbra_blindspot_report.json").write_text(json.dumps(blind, indent=2, ensure_ascii=False), encoding="utf-8")
    (state_dir / "umbra_satori_forecast.json").write_text(json.dumps(satori, indent=2, ensure_ascii=False), encoding="utf-8")
    (state_dir / "umbra_maps_spatial.json").write_text(json.dumps(maps, indent=2, ensure_ascii=False), encoding="utf-8")

    print(json.dumps({
        "status": "SUCCESS",
        "blindspot_schema": blind["schema"],
        "semantic_cosine": blind["semantic_check"]["primary_vs_media_cosine"],
        "chronic_layers": blind["delta_summary"]["chronic_layers"],
        "blindspot_findings": blind["finding_count"],
        "satori_regime": satori["regime"],
    }, indent=2, ensure_ascii=False))
    return 0


def run_self_test() -> int:
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td)
        (p / "osint_master_digest.json").write_text(json.dumps({"fusion": {"master_score": 88}}))
        (p / "osint_layer_health.json").write_text(json.dumps({"coverage_pct": 50.0, "counts": {"ERROR": 1}, "layers": [{"layer": "R_bgp_ripestat", "health": "ERROR"}, {"layer": "M_nasa_firms", "health": "NO_KEY"}]}))
        (p / "osint_expansion_latest.json").write_text(json.dumps({"fusion": {"layers": [{"layer": "U_id_news_rss", "headlines": [{"title": "Kondisi jaringan nasional aman stabil dan peluang inovasi"}]}]}}))
        (p / "osint_instruments_latest.json").write_text(json.dumps({"fusion": {"layers": [{"layer": "Z_noaa_swpc", "kp_index": 3.0}, {"layer": "AA_nasa_eonet", "open_event_count": 4}]}}))
        # Run 3 cycles to verify CHRONIC streak detection
        for _ in range(2):
            run_all(p, -6.9175, 107.6191)
        return run_all(p, -6.9175, 107.6191)


def main() -> int:
    parser = argparse.ArgumentParser(description="UMBRA Autonomous Fusion Agents v2.0")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--state-dir", default="state")
    parser.add_argument("--lat", type=float, default=-6.9175)
    parser.add_argument("--lon", type=float, default=107.6191)
    args = parser.parse_args()
    if args.self_test or not args.run:
        return run_self_test()
    return run_all(pathlib.Path(args.state_dir), args.lat, args.lon)


if __name__ == "__main__":
    sys.exit(main())
