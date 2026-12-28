#!/usr/bin/env python3
"""UMBRA Autonomous Fusion Agents v2.1 (Stdlib-Only)
Upgrades:
  - umbra-blindspot v2.0 (preserved): TF/cosine semantic contradiction detector,
    cross-cycle delta ledger (TRANSIENT vs CHRONIC), local-only private hook boundary.
  - umbra-satori v2.0 (Step 3):
      1. Sample maturity tracking (COLD_START / WARMING / CALIBRATED) + EWMA & OLS slope.
      2. Logistic (sigmoid) escalation forecaster + walk-forward backtest (Brier score,
         online intercept calibration clamped to [-0.5, 0.5]) + QLS 3-branch superposition.
      3. Cyclic seasonality (diurnal WIB/UTC + day-of-week), cross-domain lagged Pearson
         correlation (Kp->errors, Kp->score, EONET->score at lags 1/2/4), and finite-sample
         95% confidence interval [p_low, p_high].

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
from typing import Any, Dict, List, Optional, Tuple

SCHEMA_VERSION = "umbra.fusion.agents.v2.1"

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


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def utc_now_iso() -> str:
    return utc_now().isoformat()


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


def _sigmoid(z: float) -> float:
    z = max(-12.0, min(12.0, z))
    return 1.0 / (1.0 + math.exp(-z))


def _ewma(values: List[float], alpha: float = 0.35) -> float:
    if not values:
        return 0.0
    s = values[0]
    for v in values[1:]:
        s = alpha * v + (1.0 - alpha) * s
    return round(s, 2)


def _std(values: List[float]) -> float:
    if len(values) < 2:
        return 0.0
    mu = sum(values) / len(values)
    var = sum((x - mu) ** 2 for x in values) / (len(values) - 1)
    return round(math.sqrt(var), 3)


def _ols_slope(values: List[float]) -> float:
    n = len(values)
    if n < 2:
        return 0.0
    xm = (n - 1) / 2.0
    ym = sum(values) / n
    num = sum((i - xm) * (y - ym) for i, y in enumerate(values))
    den = sum((i - xm) ** 2 for i in range(n))
    return round(num / den, 3) if den > 0 else 0.0


def _pearson_corr(xs: List[float], ys: List[float]) -> Optional[float]:
    n = min(len(xs), len(ys))
    if n < 6:
        return None
    xs, ys = xs[:n], ys[:n]
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    dx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    dy = math.sqrt(sum((y - my) ** 2 for y in ys))
    if dx == 0 or dy == 0:
        return None
    return round(num / (dx * dy), 3)


def _seasonality_features(ts_iso: str) -> Dict[str, Any]:
    try:
        t = dt.datetime.fromisoformat(ts_iso.replace("Z", "+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=dt.timezone.utc)
    except Exception:
        t = utc_now()
    hour_utc = t.hour + t.minute / 60.0
    hour_wib = (hour_utc + 7.0) % 24.0
    dow = t.weekday()
    return {
        "hour_utc": round(hour_utc, 2),
        "hour_wib": round(hour_wib, 2),
        "day_of_week": dow,
        "is_weekend": dow >= 5,
        "diurnal_sin": round(math.sin(2.0 * math.pi * hour_wib / 24.0), 3),
        "diurnal_cos": round(math.cos(2.0 * math.pi * hour_wib / 24.0), 3),
        "weekly_sin": round(math.sin(2.0 * math.pi * dow / 7.0), 3),
        "weekly_cos": round(math.cos(2.0 * math.pi * dow / 7.0), 3),
    }


def _logit_score(point: Dict[str, Any], slope: float, season: Dict[str, Any], bias_corr: float = 0.0) -> float:
    score = float(point.get("master_score") or 0.0)
    err = float(point.get("error_count") or 0.0)
    total_layers = max(1.0, float(point.get("total_layers") or 28.0))
    err_ratio = min(1.0, err / total_layers)
    kp = point.get("kp_index")
    kp_excess = max(0.0, float(kp) - 4.0) if isinstance(kp, (int, float)) else 0.0
    eonet_pressure = min(1.0, float(point.get("eonet_open") or 0.0) / 10.0)
    # Mild diurnal risk factor (business hours WIB slightly higher traffic/change rate)
    seasonal_adj = 0.08 * float(season.get("diurnal_sin") or 0.0) - (0.06 if season.get("is_weekend") else 0.0)
    z = (
        -2.05
        + 0.028 * score
        + 0.09 * max(-5.0, min(5.0, slope))
        + 0.95 * err_ratio
        + 0.35 * kp_excess
        + 0.28 * eonet_pressure
        + seasonal_adj
        + bias_corr
    )
    return z


def _lagged_correlations(history: List[Dict[str, Any]], max_lags: Tuple[int, ...] = (1, 2, 4)) -> Dict[str, Any]:
    pairs_spec = [
        ("kp_to_errors", "kp_index", "error_count"),
        ("kp_to_master_score", "kp_index", "master_score"),
        ("eonet_to_master_score", "eonet_open", "master_score"),
    ]
    out: Dict[str, Any] = {}
    for name, src_k, dst_k in pairs_spec:
        lag_results: Dict[str, Any] = {}
        best_r: Optional[float] = None
        best_lag: Optional[int] = None
        for lag in max_lags:
            xs: List[float] = []
            ys: List[float] = []
            for idx in range(lag, len(history)):
                xv = history[idx - lag].get(src_k)
                yv = history[idx].get(dst_k)
                if isinstance(xv, (int, float)) and isinstance(yv, (int, float)):
                    xs.append(float(xv))
                    ys.append(float(yv))
            r = _pearson_corr(xs, ys)
            lag_results[f"lag_{lag}_c ({lag * 6}h)"] = {
                "pairs": len(xs),
                "pearson_r": r,
                "status": "READY" if r is not None else "INSUFFICIENT_LAG_SAMPLES",
            }
            if r is not None and (best_r is None or abs(r) > abs(best_r)):
                best_r = r
                best_lag = lag
        out[name] = {
            "lags": lag_results,
            "strongest_lag_hours": best_lag * 6 if best_lag is not None else None,
            "strongest_r": best_r,
        }
    return out


def _walk_forward_backtest(history: List[Dict[str, Any]], horizon_cycles: int = 4) -> Dict[str, Any]:
    # Evaluates predictions made at time t against realized 24h window [t+1 .. t+horizon_cycles]
    preds: List[float] = []
    outcomes: List[float] = []
    for t in range(len(history) - horizon_cycles):
        pt = history[t]
        window_scores = [float(x.get("master_score") or 0.0) for x in history[: t + 1][-12:]]
        slope = _ols_slope(window_scores)
        season = _seasonality_features(str(pt.get("ts") or ""))
        p = _sigmoid(_logit_score(pt, slope, season, 0.0))

        cur_score = float(pt.get("master_score") or 0.0)
        cur_err = float(pt.get("error_count") or 0.0)
        future = history[t + 1 : t + 1 + horizon_cycles]
        max_fut_score = max(float(x.get("master_score") or 0.0) for x in future)
        max_fut_err = max(float(x.get("error_count") or 0.0) for x in future)
        escalated = 1.0 if (max_fut_score >= max(75.0, cur_score + 5.0) or max_fut_err >= cur_err + 2.0) else 0.0
        preds.append(p)
        outcomes.append(escalated)

    n = len(preds)
    if n < 8:
        return {
            "status": "INSUFFICIENT_HISTORY",
            "evaluated_pairs": n,
            "min_required_pairs": 8,
            "brier_score": None,
            "calibration_bias": None,
            "bias_correction_applied": 0.0,
        }

    brier = round(sum((p - y) ** 2 for p, y in zip(preds, outcomes)) / n, 4)
    mean_pred = sum(preds) / n
    mean_obs = sum(outcomes) / n
    bias = round(mean_pred - mean_obs, 4)
    # Gentle online intercept adjustment clamped to [-0.5, +0.5]
    bias_corr = round(max(-0.5, min(0.5, -1.8 * bias)), 3)
    return {
        "status": "BACKTEST_ACTIVE",
        "evaluated_pairs": n,
        "min_required_pairs": 8,
        "brier_score": brier,
        "mean_predicted": round(mean_pred, 3),
        "observed_rate": round(mean_obs, 3),
        "calibration_bias": bias,
        "bias_correction_applied": bias_corr,
    }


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
    total_layers = len(health.get("layers") or []) or 28
    now_iso = utc_now_iso()

    point = {
        "ts": now_iso,
        "master_score": int(fusion.get("master_score") or 0),
        "coverage_pct": float(health.get("coverage_pct") or 0.0),
        "error_count": int((health.get("counts") or {}).get("ERROR") or 0),
        "total_layers": total_layers,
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
    history = history[-240:]
    hist_path.write_text("\n".join(json.dumps(x) for x in history) + "\n", encoding="utf-8")

    n = len(history)
    scores = [float(x.get("master_score") or 0.0) for x in history]
    avg_score = round(sum(scores) / n, 1)
    ewma_score = _ewma(scores[-16:], alpha=0.35)
    score_std = _std(scores[-16:])
    delta = round(scores[-1] - scores[-2], 1) if n >= 2 else 0.0
    slope = _ols_slope(scores[-12:])

    maturity = "CALIBRATED" if n >= 28 else ("WARMING" if n >= 12 else "COLD_START")
    calibration_warning = (
        None if maturity == "CALIBRATED"
        else f"Sampel masih {n} titik ({maturity}); akurasi statistik matang setelah >=28 siklus 6 jam (~7 hari)."
    )

    season = _seasonality_features(now_iso)
    backtest = _walk_forward_backtest(history, horizon_cycles=4)
    lagged = _lagged_correlations(history, max_lags=(1, 2, 4))

    z = _logit_score(point, slope, season, backtest["bias_correction_applied"])
    p_mid = round(max(0.05, min(0.95, _sigmoid(z))), 3)

    # 95% confidence interval combining finite-sample uncertainty & rolling score volatility
    se_finite = math.sqrt((p_mid * (1.0 - p_mid)) / max(2.0, float(n)))
    vol_term = min(0.12, score_std * 0.008)
    half_width = min(0.42, 1.96 * se_finite + vol_term)
    p_low = round(max(0.01, p_mid - half_width), 3)
    p_high = round(min(0.99, p_mid + half_width), 3)

    # QLS 3-branch superposition summing strictly to 1.00
    p_adv = round(min(0.85, p_mid), 2)
    p_base = round(max(0.05, min(0.85, (1.0 - p_adv) * 0.65)), 2)
    p_opt = round(max(0.0, 1.0 - p_adv - p_base), 2)

    regime = "ELEVATED" if p_mid >= 0.70 else ("WATCH" if p_mid >= 0.45 else "STABLE")

    return {
        "schema": "umbra.satori.forecast.v2.0",
        "generated_at": now_iso,
        "samples": n,
        "sample_maturity": maturity,
        "effective_window_days": round(n * 0.25, 2),
        "calibration_warning": calibration_warning,
        "current": point,
        "stats": {
            "avg_master_score": avg_score,
            "ewma_master_score": ewma_score,
            "rolling_std": score_std,
            "delta_last_cycle": delta,
            "ols_slope_per_cycle": slope,
        },
        "model": "logistic_calibrated_ewma_v2",
        "escalation_prob_24h": round(p_mid, 2),
        "confidence_interval_95": {
            "p_low": p_low,
            "p_mid": p_mid,
            "p_high": p_high,
            "half_width": round(half_width, 3),
        },
        "qls_branches": {
            "optimistic": {"prob": p_opt, "label": "Reda / normalisasi sensor"},
            "baseline": {"prob": p_base, "label": "Fluktuasi terkelola"},
            "adversarial": {"prob": p_adv, "label": "Eskalasi multi-domain <=24 jam"},
        },
        "seasonality": season,
        "lagged_correlations": lagged,
        "backtest": backtest,
        "regime": regime,
    }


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
        "fusion_schema": SCHEMA_VERSION,
        "blindspot_schema": blind["schema"],
        "satori_schema": satori["schema"],
        "satori_maturity": satori["sample_maturity"],
        "satori_prob": satori["escalation_prob_24h"],
        "satori_ci95": [satori["confidence_interval_95"]["p_low"], satori["confidence_interval_95"]["p_high"]],
        "satori_backtest_status": satori["backtest"]["status"],
        "satori_brier": satori["backtest"]["brier_score"],
        "satori_regime": satori["regime"],
    }, indent=2, ensure_ascii=False))
    return 0


def run_self_test() -> int:
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td)
        # Seed 16 synthetic points in TEMP ONLY to verify backtest, lagged corr, CI, seasonality
        hist_lines = []
        base_t = utc_now() - dt.timedelta(hours=96)
        for i in range(15):
            kp = 2.0 + (i % 5) * 0.9
            err = 3 if i >= 1 and (2.0 + ((i - 1) % 5) * 0.9) >= 4.5 else 1
            hist_lines.append(json.dumps({
                "ts": (base_t + dt.timedelta(hours=6 * i)).isoformat(),
                "master_score": 68 + (i % 4) * 7,
                "coverage_pct": 53.6,
                "error_count": err,
                "total_layers": 28,
                "kp_index": round(kp, 2),
                "eonet_open": 4 + (i % 3),
            }))
        (p / "osint_trend_history.jsonl").write_text("\n".join(hist_lines) + "\n", encoding="utf-8")
        (p / "osint_master_digest.json").write_text(json.dumps({"fusion": {"master_score": 88}}))
        (p / "osint_layer_health.json").write_text(json.dumps({"coverage_pct": 53.6, "counts": {"ERROR": 2}, "layers": [{"layer": "R_bgp_ripestat", "health": "ERROR"}, {"layer": "M_nasa_firms", "health": "NO_KEY"}]}))
        (p / "osint_expansion_latest.json").write_text(json.dumps({"fusion": {"layers": [{"layer": "U_id_news_rss", "headlines": [{"title": "Kondisi jaringan nasional aman stabil"}]}]}}))
        (p / "osint_instruments_latest.json").write_text(json.dumps({"fusion": {"layers": [{"layer": "Z_noaa_swpc", "kp_index": 5.2}, {"layer": "AA_nasa_eonet", "open_event_count": 7}]}}))
        rc = run_all(p, -6.9175, 107.6191)
        rep = json.loads((p / "umbra_satori_forecast.json").read_text(encoding="utf-8"))
        assert rep["schema"] == "umbra.satori.forecast.v2.0"
        assert rep["backtest"]["status"] == "BACKTEST_ACTIVE"
        assert rep["backtest"]["brier_score"] is not None
        assert abs(sum(b["prob"] for b in rep["qls_branches"].values()) - 1.0) < 0.02
        print("SELF_TEST_SATORI_V2_OK", json.dumps({
            "brier": rep["backtest"]["brier_score"],
            "kp_to_err_lags": rep["lagged_correlations"]["kp_to_errors"]["strongest_r"],
            "ci95": rep["confidence_interval_95"],
            "qls": {k: v["prob"] for k, v in rep["qls_branches"].items()},
        }))
        return rc


def main() -> int:
    parser = argparse.ArgumentParser(description="UMBRA Autonomous Fusion Agents v2.1")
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
