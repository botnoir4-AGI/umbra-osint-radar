#!/usr/bin/env python3
"""UMBRA Quant Autonomous Agent v1.0 (Stdlib-Only, Zero-Auth Public APIs)
Runs every 6 hours on GitHub Actions (0 MB NUC RAM):
  1. Consumes state/osint_demiurgic_latest.json (World Bank IDN/USA, Frankfurter FX,
     maritime chokepoint alerts).
  2. Pulls zero-auth crypto & sentiment pulse:
       - CoinGecko simple price (BTC, ETH, SOL, USDT in USD/IDR + 24h change)
       - Alternative.me Crypto Fear & Greed Index (0-100)
  3. Appends real snapshots to state/umbra_quant_history.jsonl (max 360 = 90 days @ 6h).
  4. Computes FX delta alerts, crypto volatility regime, rolling EWMA/std, and
     30/60/90-day defensive scenarios in state/umbra_quant_latest.json.

Note: Decision-support & monitoring analytics only; not automated trading advice.

Usage:
  python3 umbra_quant_agent.py --self-test
  python3 umbra_quant_agent.py --live --state-dir state
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import pathlib
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

SCHEMA = "umbra.quant.v1.0"
UA = "UMBRA-Quant-Agent/1.0 (+https://github.com/botnoir4-AGI/umbra-osint-radar)"


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _read_json(path: pathlib.Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8", errors="replace"))


def _get_json(url: str, timeout: int = 15) -> Tuple[Optional[Any], Optional[str]]:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace")), None
    except urllib.error.HTTPError as e:
        return None, f"HTTP_{e.code}"
    except Exception as e:
        return None, f"{type(e).__name__}: {str(e)[:80]}"


def _ewma(vals: List[float], alpha: float = 0.30) -> Optional[float]:
    if not vals:
        return None
    s = vals[0]
    for v in vals[1:]:
        s = alpha * v + (1.0 - alpha) * s
    return round(s, 2)


def _std(vals: List[float]) -> Optional[float]:
    if len(vals) < 2:
        return None
    mu = sum(vals) / len(vals)
    var = sum((x - mu) ** 2 for x in vals) / (len(vals) - 1)
    return round(math.sqrt(var), 2)


def fetch_crypto_pulse() -> Dict[str, Any]:
    errors: List[str] = []
    coins: Dict[str, Any] = {}
    cg_url = (
        "https://api.coingecko.com/api/v3/simple/price"
        "?ids=bitcoin,ethereum,solana,tether"
        "&vs_currencies=usd,idr&include_24hr_change=true"
    )
    cg, cg_err = _get_json(cg_url, timeout=15)
    if cg_err or not isinstance(cg, dict):
        errors.append(f"coingecko:{cg_err or 'empty'}")
    else:
        for cid, sym in (("bitcoin", "BTC"), ("ethereum", "ETH"), ("solana", "SOL"), ("tether", "USDT")):
            row = cg.get(cid)
            if isinstance(row, dict):
                coins[sym] = {
                    "usd": row.get("usd"),
                    "idr": row.get("idr"),
                    "chg_24h_pct": round(float(row["usd_24h_change"]), 2) if isinstance(row.get("usd_24h_change"), (int, float)) else None,
                }

    fng: Dict[str, Any] = {"value": None, "classification": None}
    fg_data, fg_err = _get_json("https://api.alternative.me/fng/?limit=1", timeout=12)
    if fg_err or not isinstance(fg_data, dict):
        errors.append(f"fng:{fg_err or 'empty'}")
    else:
        items = fg_data.get("data") or []
        if items and isinstance(items[0], dict):
            try:
                fng = {
                    "value": int(items[0].get("value")),
                    "classification": items[0].get("value_classification"),
                }
            except Exception:
                pass

    return {
        "status": "OK" if (coins or fng["value"] is not None) else "DEGRADED",
        "coins": coins,
        "fear_and_greed": fng,
        "errors": errors[:4],
    }


def evaluate_quant(demiurgic: Dict[str, Any], crypto: Dict[str, Any], history: List[Dict[str, Any]]) -> Dict[str, Any]:
    macro = demiurgic.get("macro_divergence") or {}
    fx = macro.get("fx") or {}
    rates = fx.get("latest") or {}
    deltas = fx.get("delta_7d_pct") or {}
    usd_idr = rates.get("IDR")
    idr_7d = deltas.get("USD/IDR")
    posture = macro.get("macro_posture_30_90d") or "UNKNOWN"
    cp_alerts = (demiurgic.get("maritime_chokepoints") or {}).get("alert_count") or 0

    # FX Alert Rule
    if isinstance(idr_7d, (int, float)) and idr_7d >= 2.0:
        fx_alert = "FX_STRESS_HIGH"
    elif isinstance(idr_7d, (int, float)) and idr_7d >= 1.0:
        fx_alert = "FX_WATCH"
    else:
        fx_alert = "FX_STABLE"

    # Crypto Regime Rule
    fg_val = (crypto.get("fear_and_greed") or {}).get("value")
    btc_24h = ((crypto.get("coins") or {}).get("BTC") or {}).get("chg_24h_pct")
    if isinstance(btc_24h, (int, float)) and abs(btc_24h) >= 6.0:
        crypto_regime = "HIGH_VOL"
    elif isinstance(fg_val, int) and fg_val <= 25:
        crypto_regime = "EXTREME_FEAR"
    elif isinstance(fg_val, int) and fg_val >= 75:
        crypto_regime = "EXTREME_GREED"
    else:
        crypto_regime = "NEUTRAL"

    point = {
        "ts": utc_now_iso(),
        "usd_idr": float(usd_idr) if isinstance(usd_idr, (int, float)) else None,
        "usd_idr_7d_pct": float(idr_7d) if isinstance(idr_7d, (int, float)) else None,
        "btc_usd": ((crypto.get("coins") or {}).get("BTC") or {}).get("usd"),
        "btc_24h_pct": btc_24h,
        "fng": fg_val,
        "macro_posture": posture,
        "chokepoint_alerts": int(cp_alerts),
    }

    full_hist = (history + [point])[-360:]  # 90 days @ 6h cycles
    n = len(full_hist)
    maturity = "CALIBRATED_90D" if n >= 120 else ("WARMING_30D" if n >= 28 else "COLD_START")

    idr_series = [float(x["usd_idr"]) for x in full_hist if isinstance(x.get("usd_idr"), (int, float))]
    btc_series = [float(x["btc_usd"]) for x in full_hist if isinstance(x.get("btc_usd"), (int, float))]

    alerts: List[Dict[str, str]] = []
    if fx_alert in ("FX_STRESS_HIGH", "FX_WATCH"):
        alerts.append({"domain": "FX", "severity": "HIGH" if fx_alert == "FX_STRESS_HIGH" else "WATCH", "detail": f"USD/IDR 7d delta={idr_7d}% (rate={usd_idr})."})
    if crypto_regime in ("HIGH_VOL", "EXTREME_FEAR", "EXTREME_GREED"):
        alerts.append({"domain": "CRYPTO", "severity": "WATCH", "detail": f"Regime={crypto_regime} (BTC 24h={btc_24h}%, F&G={fg_val})."})
    if cp_alerts >= 2:
        alerts.append({"domain": "LOGISTICS", "severity": "WATCH", "detail": f"{cp_alerts} peringatan aktif di chokepoint maritim."})

    scenarios_30_90d = {
        "defensive_stress": "Prioritaskan cadangan kas IDR/likuiditas dan hindari leverage bila FX_STRESS_HIGH berlanjut atau BTC HIGH_VOL.",
        "base_case": f"Postur makro saat ini {posture}; pantau delta 7 hari USD/IDR dan sentimen Fear & Greed sebelum mengambil eksposur baru.",
        "opportunity_window": "Evaluasi bertahap peluang valuasi aset atau produk data (Code-to-Capital) hanya ketika volatilitas mereda dan likuiditas aman.",
    }

    report = {
        "schema": SCHEMA,
        "generated_at": point["ts"],
        "samples": n,
        "window_days": round(n * 0.25, 2),
        "maturity": maturity,
        "fx_alert": fx_alert,
        "crypto_regime": crypto_regime,
        "macro_posture_30_90d": posture,
        "current": point,
        "rolling_stats": {
            "usd_idr_ewma": _ewma(idr_series[-28:]),
            "usd_idr_std": _std(idr_series[-28:]),
            "btc_usd_ewma": _ewma(btc_series[-28:]),
            "btc_usd_std": _std(btc_series[-28:]),
        },
        "crypto": crypto,
        "alert_count": len(alerts),
        "alerts": alerts,
        "scenarios_30_90d": scenarios_30_90d,
        "risk_disclaimer": "Monitoring & decision-support analytics only; not automated trading or financial advice.",
    }
    return {"report": report, "history": full_hist}


def run_self_test() -> int:
    dem = {"macro_divergence": {"macro_posture_30_90d": "EASING_WINDOW", "fx": {"latest": {"IDR": 18448}, "delta_7d_pct": {"USD/IDR": 2.3}}}, "maritime_chokepoints": {"alert_count": 3}}
    cry = {"status": "OK", "coins": {"BTC": {"usd": 92000, "idr": 1697216000, "chg_24h_pct": -6.8}}, "fear_and_greed": {"value": 24, "classification": "Extreme Fear"}}
    res = evaluate_quant(dem, cry, [])
    rep = res["report"]
    assert rep["fx_alert"] == "FX_STRESS_HIGH"
    assert rep["crypto_regime"] == "HIGH_VOL"
    assert rep["alert_count"] == 3
    print(json.dumps({"status": "SELF_TEST_OK", "schema": SCHEMA, "fx_alert": rep["fx_alert"], "crypto_regime": rep["crypto_regime"], "alerts": rep["alert_count"]}, indent=2))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="UMBRA Quant Autonomous Agent v1.0")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--state-dir", default="state")
    args = ap.parse_args()
    if args.self_test or not args.live:
        return run_self_test()

    sd = pathlib.Path(args.state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    demiurgic = _read_json(sd / "osint_demiurgic_latest.json")
    hist_path = sd / "umbra_quant_history.jsonl"
    history: List[Dict[str, Any]] = []
    if hist_path.exists():
        for ln in hist_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if ln.strip():
                try:
                    history.append(json.loads(ln))
                except Exception:
                    continue

    crypto = fetch_crypto_pulse()
    res = evaluate_quant(demiurgic, crypto, history)
    (sd / "umbra_quant_latest.json").write_text(json.dumps(res["report"], indent=2, ensure_ascii=False), encoding="utf-8")
    hist_path.write_text("\n".join(json.dumps(x) for x in res["history"]) + "\n", encoding="utf-8")
    rep = res["report"]
    print(json.dumps({
        "status": "OK",
        "schema": SCHEMA,
        "samples": rep["samples"],
        "maturity": rep["maturity"],
        "fx_alert": rep["fx_alert"],
        "crypto_regime": rep["crypto_regime"],
        "btc_usd": rep["current"]["btc_usd"],
        "fng": rep["current"]["fng"],
        "alerts": rep["alert_count"],
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
