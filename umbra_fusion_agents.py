#!/usr/bin/env python3
"""UMBRA Autonomous Fusion Agents v1.0 (Stdlib-Only)
Implements Priorities #2, #3, and #4 as autonomous consumers of UMBRA OSINT v2.9+:

  1. umbra-blindspot : Cross-source anomaly, silent-outage cluster & asymmetry scanner
  2. umbra-satori    : Time-series trend, velocity & escalation probability forecaster
  3. umbra-maps      : Spatial Haversine proximity engine to key Indonesian anchors

Outputs:
  - state/umbra_blindspot_report.json
  - state/osint_trend_history.jsonl (append-only rolling history)
  - state/umbra_satori_forecast.json
  - state/umbra_maps_spatial.json

Usage:
  python3 umbra_fusion_agents.py --self-test
  python3 umbra_fusion_agents.py --run --state-dir state --lat -6.9175 --lon 107.6191
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import pathlib
import sys
from typing import Any, Dict, List, Tuple

SCHEMA_VERSION = "umbra.fusion.agents.v1.0"

ANCHORS: List[Tuple[str, float, float]] = [
    ("Bandung_HQ", -6.9175, 107.6191),
    ("Jakarta_PDN_Core", -6.2088, 106.8456),
    ("Surabaya_Node", -7.2575, 112.7521),
    ("Prabumulih_ATCS", -3.4328, 104.2356),
]


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return round(2 * r * math.asin(min(1.0, math.sqrt(a))), 1)


def _read_json(path: pathlib.Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8", errors="replace"))


# Priority #2: umbra-blindspot autonomous scanner
def run_blindspot_agent(digest: Dict[str, Any], health: Dict[str, Any], exp: Dict[str, Any], inst: Dict[str, Any]) -> Dict[str, Any]:
    layers = health.get("layers") or []
    degraded = [x["layer"] for x in layers if x.get("health") == "DEGRADED"]
    no_key = [x["layer"] for x in layers if x.get("health") == "NO_KEY"]
    errored = [x["layer"] for x in layers if x.get("health") == "ERROR"]
    cov = float(health.get("coverage_pct") or 0.0)
    score = int((digest.get("fusion") or {}).get("master_score") or 0)

    findings: List[Dict[str, Any]] = []
    if cov < 60.0:
        findings.append({
            "type": "coverage_gap",
            "severity": "HIGH",
            "detail": f"Hanya {cov}% endpoint aktif ({len(degraded)} degraded, {len(errored)} error, {len(no_key)} no-key).",
            "action": "Periksa timeout/IP-block dan isi GitHub Secrets opsional (ABUSECH_AUTH_KEY, NASA_FIRMS_MAP_KEY).",
        })
    if score >= 70 and no_key:
        findings.append({
            "type": "high_risk_with_blind_sensors",
            "severity": "CRITICAL",
            "detail": f"Master score {score}/100 saat sensor {', '.join(no_key)} belum memiliki API key.",
            "action": "Aktifkan key ThreatFox & NASA FIRMS untuk menutup titik buta IOC/termal saat risiko tinggi.",
        })
    if "R_bgp_ripestat" in errored or "S_lpse_tender" in errored:
        findings.append({
            "type": "geo_runner_asymmetry",
            "severity": "MEDIUM",
            "detail": "Endpoint infrastruktur/portal RI gagal dari runner AS (kemungkinan latency atau geo-filtering).",
            "action": "Rute ulang Layer R/S lewat NUC lokal Indonesia atau perpanjang timeout.",
        })
    if not findings:
        findings.append({
            "type": "nominal",
            "severity": "LOW",
            "detail": "Tidak ada celah kritis baru terdeteksi pada siklus ini.",
            "action": "Pertahankan pemantauan 6 jam.",
        })

    return {
        "schema": "umbra.blindspot.v1.0",
        "generated_at": utc_now_iso(),
        "coverage_pct": cov,
        "master_score": score,
        "finding_count": len(findings),
        "degraded_layers": degraded,
        "error_layers": errored,
        "no_key_layers": no_key,
        "findings": findings,
    }


# Priority #3: umbra-satori rolling time-series forecaster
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
    # Keep last 120 snapshots (~30 days at 6h cadence)
    history = history[-120:]
    hist_path.write_text("\n".join(json.dumps(x) for x in history) + "\n", encoding="utf-8")

    scores = [float(x.get("master_score") or 0) for x in history]
    avg_score = round(sum(scores) / len(scores), 1)
    delta = round(scores[-1] - scores[-2], 1) if len(scores) >= 2 else 0.0

    # Heuristic bounded escalation probability [0.05..0.95]
    p_esc = 0.15 + 0.005 * point["master_score"] + max(0.0, delta * 0.015) + min(0.15, point["error_count"] * 0.03)
    if point["kp_index"] is not None and point["kp_index"] >= 5.0:
        p_esc += 0.12
    p_esc = round(max(0.05, min(0.95, p_esc)), 2)

    regime = "ELEVATED" if p_esc >= 0.70 else ("WATCH" if p_esc >= 0.45 else "STABLE")
    return {
        "schema": "umbra.satori.forecast.v1.0",
        "generated_at": utc_now_iso(),
        "samples": len(history),
        "current": point,
        "avg_master_score": avg_score,
        "delta_last_cycle": delta,
        "escalation_prob_24h": p_esc,
        "regime": regime,
    }


# Priority #4: umbra-maps spatial Haversine proximity engine
def run_maps_agent(digest: Dict[str, Any], inst: Dict[str, Any], ref_lat: float, ref_lon: float) -> Dict[str, Any]:
    points: List[Dict[str, Any]] = []
    # Extract target coord anchor
    points.append({"source": "target_coord", "label": "Primary Target", "lat": ref_lat, "lon": ref_lon})

    # Extract BMKG/USGS/EONET coords if present in digest or instruments
    raw_blob = json.dumps(digest)
    # Also handle structured geo fields safely when available
    for layer in ((digest.get("geoint") or {}).get("layers") or []):
        lat, lon = layer.get("lat"), layer.get("lon")
        if isinstance(lat, (int, float)) and isinstance(lon, (int, float)):
            points.append({"source": str(layer.get("layer")), "label": str(layer.get("title") or layer.get("layer")), "lat": lat, "lon": lon})
        for ev in (layer.get("events") or layer.get("features") or [])[:5]:
            elat, elon = ev.get("lat"), ev.get("lon")
            if isinstance(elat, (int, float)) and isinstance(elon, (int, float)):
                points.append({"source": str(layer.get("layer")), "label": str(ev.get("title") or ev.get("place") or "event"), "lat": elat, "lon": elon})

    proximities: List[Dict[str, Any]] = []
    for pt in points[:12]:
        dists = {name: haversine_km(pt["lat"], pt["lon"], alat, alon) for name, alat, alon in ANCHORS}
        nearest_name, nearest_km = min(dists.items(), key=lambda kv: kv[1])
        tier = "NEAR" if nearest_km < 150 else ("REGIONAL" if nearest_km < 500 else "GLOBAL")
        proximities.append({
            "source": pt["source"],
            "label": pt["label"][:80],
            "lat": pt["lat"],
            "lon": pt["lon"],
            "nearest_anchor": nearest_name,
            "nearest_km": nearest_km,
            "tier": tier,
        })

    return {
        "schema": "umbra.maps.spatial.v1.0",
        "generated_at": utc_now_iso(),
        "anchor_count": len(ANCHORS),
        "tracked_points": len(proximities),
        "digest_bytes_scanned": len(raw_blob),
        "proximities": proximities,
    }


def run_all(state_dir: pathlib.Path, lat: float, lon: float) -> int:
    digest = _read_json(state_dir / "osint_master_digest.json")
    health = _read_json(state_dir / "osint_layer_health.json")
    exp = _read_json(state_dir / "osint_expansion_latest.json")
    inst = _read_json(state_dir / "osint_instruments_latest.json")

    blind = run_blindspot_agent(digest, health, exp, inst)
    satori = run_satori_agent(state_dir, digest, health, inst)
    maps = run_maps_agent(digest, inst, lat, lon)

    (state_dir / "umbra_blindspot_report.json").write_text(json.dumps(blind, indent=2, ensure_ascii=False), encoding="utf-8")
    (state_dir / "umbra_satori_forecast.json").write_text(json.dumps(satori, indent=2, ensure_ascii=False), encoding="utf-8")
    (state_dir / "umbra_maps_spatial.json").write_text(json.dumps(maps, indent=2, ensure_ascii=False), encoding="utf-8")

    print(json.dumps({
        "status": "SUCCESS",
        "blindspot_findings": blind["finding_count"],
        "satori_regime": satori["regime"],
        "satori_prob_24h": satori["escalation_prob_24h"],
        "maps_tracked_points": maps["tracked_points"],
    }, indent=2, ensure_ascii=False))
    return 0


def run_self_test() -> int:
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td)
        (p / "osint_master_digest.json").write_text(json.dumps({"fusion": {"master_score": 85}}))
        (p / "osint_layer_health.json").write_text(json.dumps({"coverage_pct": 50.0, "counts": {"ERROR": 2}, "layers": [{"layer": "M_nasa_firms", "health": "NO_KEY"}, {"layer": "R_bgp_ripestat", "health": "ERROR"}]}))
        (p / "osint_instruments_latest.json").write_text(json.dumps({"fusion": {"layers": [{"layer": "Z_noaa_swpc", "kp_index": 5.3}, {"layer": "AA_nasa_eonet", "open_event_count": 8}]}}))
        return run_all(p, -6.9175, 107.6191)


def main() -> int:
    parser = argparse.ArgumentParser(description="UMBRA Autonomous Fusion Agents v1.0")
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
