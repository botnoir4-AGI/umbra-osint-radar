#!/usr/bin/env python3
"""UMBRA Demiurgic Intelligence Adapter v1.0 (Stdlib-Only, Zero-Auth Public APIs)
Aligned directly with Adiguna Sopyan's Medium architecture (@gundala.sipetir):
  1. Macro-Policy Divergence (OSINT Economic Intelligence, Aug 2025):
     - World Bank Open Data API (IDN vs USA inflation & GDP growth)
     - Frankfurter FX API (USD/IDR, EUR/IDR, SGD/IDR, CNY/IDR, JPY/IDR + 7d delta)
     - 30/60/90-day macro posture synthesis
  2. Compound Humanitarian & HydroMet (From Weather to Warfare, Aug 2025):
     - ReliefWeb API v1 (UN OCHA) recent Indonesia/ASEAN crises
     - NASA EONET v3 open events (RAW nested geometry.coordinates preserved!)
     - USGS Earthquake GeoJSON >= M4.5 (RAW nested geometry.coordinates preserved!)
     - BMKG autogempa + gempaterkini (RAW Coordinates "lat,lon" preserved!)
  3. Strategic Maritime Chokepoints:
     - Haversine proximity from live events to Tanjung Priok, Selat Malaka,
       Selat Sunda, Batam LNG Hub, and Lombok Strait.

Usage:
  python3 umbra_demiurgic_adapter.py --self-test
  python3 umbra_demiurgic_adapter.py --live --out state/osint_demiurgic_latest.json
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

SCHEMA = "umbra.demiurgic.v1.0"
UA = "UMBRA-Demiurgic-OSINT/1.0 (+https://github.com/botnoir4-AGI/umbra-osint-radar)"

CHOKEPOINTS: List[Tuple[str, float, float]] = [
    ("Tanjung_Priok_Port", -6.1075, 106.8805),
    ("Selat_Malaka", 2.5000, 101.2000),
    ("Selat_Sunda", -6.0000, 105.7500),
    ("Batam_LNG_Hub", 1.1301, 104.0529),
    ("Lombok_Strait", -8.7000, 115.7000),
]


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return round(2 * r * math.asin(min(1.0, math.sqrt(a))), 1)


def _get_json(url: str, timeout: int = 18) -> Tuple[Optional[Any], Optional[str]]:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace")), None
    except urllib.error.HTTPError as e:
        return None, f"HTTP_{e.code}"
    except Exception as e:
        return None, f"{type(e).__name__}: {str(e)[:80]}"


def fetch_macro_divergence() -> Dict[str, Any]:
    indicators = {
        "inflation_cpi_yoy": "FP.CPI.TOTL.ZG",
        "gdp_growth_yoy": "NY.GDP.MKTP.KD.ZG",
    }
    wb_data: Dict[str, Any] = {}
    errors: List[str] = []
    for label, code in indicators.items():
        wb_data[label] = {}
        for iso3 in ("IDN", "USA"):
            url = f"https://api.worldbank.org/v2/country/{iso3}/indicator/{code}?format=json&per_page=4"
            data, err = _get_json(url, timeout=15)
            if err or not isinstance(data, list) or len(data) < 2 or not isinstance(data[1], list):
                errors.append(f"wb_{iso3}_{code}:{err or 'empty'}")
                continue
            valid = [row for row in data[1] if row.get("value") is not None]
            if valid:
                latest = valid[0]
                wb_data[label][iso3] = {"year": latest.get("date"), "value": round(float(latest["value"]), 2)}

    # Frankfurter FX (USD/IDR, EUR/IDR, SGD/IDR, CNY/IDR, JPY/IDR) + 7d delta
    fx: Dict[str, Any] = {"latest": {}, "delta_7d_pct": {}}
    fx_latest, fx_err = _get_json("https://api.frankfurter.app/latest?from=USD&to=IDR,EUR,SGD,CNY,JPY", timeout=12)
    if fx_err or not isinstance(fx_latest, dict):
        errors.append(f"fx_latest:{fx_err or 'empty'}")
    else:
        rates = fx_latest.get("rates") or {}
        fx["date"] = fx_latest.get("date")
        fx["latest"] = rates
        try:
            d7 = (dt.date.today() - dt.timedelta(days=7)).isoformat()
            fx_old, _ = _get_json(f"https://api.frankfurter.app/{d7}?from=USD&to=IDR,SGD,CNY", timeout=12)
            old_rates = (fx_old or {}).get("rates") or {}
            for k in ("IDR", "SGD", "CNY"):
                if k in rates and k in old_rates and old_rates[k]:
                    fx["delta_7d_pct"][f"USD/{k}"] = round(((rates[k] - old_rates[k]) / old_rates[k]) * 100.0, 2)
        except Exception:
            pass

    id_inf = ((wb_data.get("inflation_cpi_yoy") or {}).get("IDN") or {}).get("value")
    us_inf = ((wb_data.get("inflation_cpi_yoy") or {}).get("USA") or {}).get("value")
    idr_7d = (fx.get("delta_7d_pct") or {}).get("USD/IDR")
    if idr_7d is not None and idr_7d >= 1.5:
        posture = "FX_PRESSURE"
    elif id_inf is not None and id_inf <= 3.5:
        posture = "EASING_WINDOW"
    else:
        posture = "WATCH_MACRO"

    return {
        "status": "OK" if (wb_data.get("inflation_cpi_yoy") or fx.get("latest")) else "DEGRADED",
        "world_bank": wb_data,
        "fx": fx,
        "inflation_spread_id_minus_us": round(id_inf - us_inf, 2) if (id_inf is not None and us_inf is not None) else None,
        "macro_posture_30_90d": posture,
        "errors": errors[:6],
    }


def fetch_humanitarian_and_hydromet() -> Dict[str, Any]:
    errors: List[str] = []
    # 1. ReliefWeb UN OCHA recent Indonesia / ASEAN crises
    rw_items: List[Dict[str, Any]] = []
    rw_url = "https://api.reliefweb.int/v1/reports?appname=umbra-osint&limit=6&query[value]=Indonesia+OR+ASEAN&sort[]=date:desc&fields[include][]=title&fields[include][]=date&fields[include][]=url"
    rw_data, rw_err = _get_json(rw_url, timeout=15)
    if rw_err or not isinstance(rw_data, dict):
        errors.append(f"reliefweb:{rw_err or 'empty'}")
    else:
        for row in (rw_data.get("data") or [])[:6]:
            fld = row.get("fields") or {}
            rw_items.append({
                "title": str(fld.get("title") or "")[:120],
                "date": ((fld.get("date") or {}).get("created") or "")[:10],
                "url": fld.get("url"),
            })

    # 2. NASA EONET v3 open events (RAW nested geometry preserved!)
    eonet_events: List[Dict[str, Any]] = []
    eo_data, eo_err = _get_json("https://eonet.gsfc.nasa.gov/api/v3/events?status=open&limit=12", timeout=15)
    if eo_err or not isinstance(eo_data, dict):
        errors.append(f"eonet:{eo_err or 'empty'}")
    else:
        for ev in (eo_data.get("events") or [])[:12]:
            cats = [c.get("title") for c in (ev.get("categories") or []) if c.get("title")]
            geoms = ev.get("geometry") or []
            last_g = geoms[-1] if isinstance(geoms, list) and geoms else None
            if isinstance(last_g, dict) and "coordinates" in last_g:
                eonet_events.append({
                    "id": ev.get("id"),
                    "title": str(ev.get("title") or "")[:100],
                    "category": cats[0] if cats else "Hazard",
                    "geometry": {"type": last_g.get("type", "Point"), "coordinates": last_g.get("coordinates")},
                })

    # 3. USGS Earthquakes >= M4.5 past 24h (RAW GeoJSON geometry preserved!)
    usgs_features: List[Dict[str, Any]] = []
    us_data, us_err = _get_json("https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/4.5_day.geojson", timeout=15)
    if us_err or not isinstance(us_data, dict):
        errors.append(f"usgs:{us_err or 'empty'}")
    else:
        for feat in (us_data.get("features") or [])[:15]:
            geom = feat.get("geometry") or {}
            props = feat.get("properties") or {}
            if isinstance(geom, dict) and "coordinates" in geom:
                usgs_features.append({
                    "title": f"M{props.get('mag')} {props.get('place', '')}"[:100],
                    "mag": props.get("mag"),
                    "geometry": {"type": geom.get("type", "Point"), "coordinates": geom.get("coordinates")},
                })

    # 4. BMKG latest felt/significant earthquakes (Indonesia local)
    bmkg_items: List[Dict[str, Any]] = []
    bm_data, bm_err = _get_json("https://data.bmkg.go.id/DataMKG/TEWS/gempaterkini.json", timeout=15)
    if bm_err or not isinstance(bm_data, dict):
        errors.append(f"bmkg:{bm_err or 'empty'}")
    else:
        gempa_list = ((bm_data.get("Infogempa") or {}).get("gempa") or [])
        for g in gempa_list[:8]:
            bmkg_items.append({
                "title": f"BMKG M{g.get('Magnitude')} {g.get('Wilayah', '')}"[:100],
                "Tanggal": g.get("Tanggal"),
                "Jam": g.get("Jam"),
                "Coordinates": g.get("Coordinates"),
                "Wilayah": g.get("Wilayah"),
            })

    return {
        "status": "OK" if (eonet_events or usgs_features or bmkg_items or rw_items) else "DEGRADED",
        "reliefweb_count": len(rw_items),
        "reliefweb_reports": rw_items,
        "eonet_raw_count": len(eonet_events),
        "eonet_events": eonet_events,
        "usgs_raw_count": len(usgs_features),
        "usgs_features": usgs_features,
        "bmkg_raw_count": len(bmkg_items),
        "bmkg_events": bmkg_items,
        "errors": errors[:6],
    }


def _compute_chokepoint_alerts(hydro: Dict[str, Any]) -> List[Dict[str, Any]]:
    points: List[Tuple[str, float, float]] = []
    for ev in (hydro.get("eonet_events") or []):
        coords = (ev.get("geometry") or {}).get("coordinates")
        if isinstance(coords, list) and len(coords) >= 2 and isinstance(coords[0], (int, float)) and isinstance(coords[1], (int, float)):
            points.append((ev.get("title", "EONET"), float(coords[1]), float(coords[0])))
    for ft in (hydro.get("usgs_features") or []):
        coords = (ft.get("geometry") or {}).get("coordinates")
        if isinstance(coords, list) and len(coords) >= 2 and isinstance(coords[0], (int, float)) and isinstance(coords[1], (int, float)):
            points.append((ft.get("title", "USGS"), float(coords[1]), float(coords[0])))
    for bm in (hydro.get("bmkg_events") or []):
        raw_c = bm.get("Coordinates") or ""
        parts = [p.strip() for p in str(raw_c).split(",")]
        if len(parts) == 2:
            try:
                points.append((bm.get("title", "BMKG"), float(parts[0]), float(parts[1])))
            except Exception:
                pass

    alerts: List[Dict[str, Any]] = []
    for label, lat, lon in points:
        for cp_name, cp_lat, cp_lon in CHOKEPOINTS:
            d = haversine_km(lat, lon, cp_lat, cp_lon)
            if d <= 600.0:
                alerts.append({
                    "chokepoint": cp_name,
                    "event": label,
                    "distance_km": d,
                    "tier": "HIGH" if d <= 250.0 else "WATCH",
                })
    alerts.sort(key=lambda x: x["distance_km"])
    return alerts[:12]


def run_self_test() -> int:
    sample_hydro = {
        "eonet_events": [{"title": "Tropical Cyclone Test", "geometry": {"type": "Point", "coordinates": [105.9, -6.2]}}],
        "usgs_features": [{"title": "M5.4 Sunda Strait", "geometry": {"type": "Point", "coordinates": [105.7, -6.1]}}],
        "bmkg_events": [{"title": "BMKG M5.1 Banten", "Coordinates": "-6.05,105.80"}],
    }
    alerts = _compute_chokepoint_alerts(sample_hydro)
    assert len(alerts) >= 3
    print(json.dumps({"status": "SELF_TEST_OK", "schema": SCHEMA, "chokepoint_alerts": alerts[:3]}, indent=2))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="UMBRA Demiurgic Intelligence Adapter v1.0")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--out", default="state/osint_demiurgic_latest.json")
    args = ap.parse_args()
    if args.self_test or not args.live:
        return run_self_test()

    macro = fetch_macro_divergence()
    hydro = fetch_humanitarian_and_hydromet()
    cp_alerts = _compute_chokepoint_alerts(hydro)
    payload = {
        "schema": SCHEMA,
        "generated_at": utc_now_iso(),
        "macro_divergence": macro,
        "humanitarian_hydromet": hydro,
        "maritime_chokepoints": {
            "tracked_hubs": len(CHOKEPOINTS),
            "alert_count": len(cp_alerts),
            "alerts": cp_alerts,
        },
    }
    out_path = pathlib.Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        "status": "OK",
        "schema": SCHEMA,
        "macro_posture": macro["macro_posture_30_90d"],
        "reliefweb": hydro["reliefweb_count"],
        "eonet_raw": hydro["eonet_raw_count"],
        "usgs_raw": hydro["usgs_raw_count"],
        "bmkg_raw": hydro["bmkg_raw_count"],
        "chokepoint_alerts": len(cp_alerts),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
