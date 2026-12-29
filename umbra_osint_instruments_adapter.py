#!/usr/bin/env python3
"""UMBRA OSINT Tier-1 Global Instruments Adapter v1.0 (Layers V-AA, Stdlib-Only)

Extends UMBRA OSINT v2.8 -> v2.9 (22 -> 28 endpoints) with zero-key world-class
scientific, orbital, space-weather, routing-probe, and internet-wide cyber telemetry:

  Layer V  - Shodan InternetDB (internet-wide scan DB: ports, vulns, CPEs, tags)
  Layer W  - GreyNoise Community API (internet background noise vs targeted scan)
  Layer X  - RIPE Atlas Active Probes (live hardware network probes in ID/target CC)
  Layer Y  - CelesTrak GP/TLE (active orbital ephemeris / space stations)
  Layer Z  - NOAA SWPC Planetary Kp Index (live geomagnetic space-weather telemetry)
  Layer AA - NASA EONET v3 (Earth Observatory verified open global natural events)

Usage:
  python3 umbra_osint_instruments_adapter.py --self-test
  python3 umbra_osint_instruments_adapter.py --live --ip 1.1.1.1 --country ID
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

SCHEMA_VERSION = "umbra.osint.instruments.v1.0"
USER_AGENT = "UMBRA-OSINT-Instruments/1.0 (Adiguna.Sopyan.RootKey; public-telemetry)"

SHODAN_INTERNETDB_URL = "https://internetdb.shodan.io"
GREYNOISE_COMMUNITY_URL = "https://api.greynoise.io/v3/community"
RIPE_ATLAS_PROBES_URL = "https://atlas.ripe.net/api/v2/probes/"
CELESTRAK_GP_URL = "https://celestrak.org/NORAD/elements/gp.php?GROUP=stations&FORMAT=json"
NOAA_SWPC_KP_URL = "https://services.swpc.noaa.gov/products/noaa-planetary-k-index.json"
NASA_EONET_URL = "https://eonet.gsfc.nasa.gov/api/v3/events?status=open&limit=8"

RETRYABLE_HTTP = {429, 500, 502, 503, 504}


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _http_get_json(url: str, timeout: int = 18, headers: Optional[Dict[str, str]] = None) -> Any:
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    last_exc: Optional[Exception] = None
    for idx in range(2):
        try:
            req = urllib.request.Request(url, headers=hdrs, method="GET")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code not in RETRYABLE_HTTP or idx == 1:
                raise
        except Exception as exc:
            last_exc = exc
            if idx == 1:
                raise
        time.sleep(0.8 * (2 ** idx))
    raise RuntimeError(str(last_exc) if last_exc else "retry_exhausted")


def _wrap(layer_id: str, fn: Callable[[], Dict[str, Any]]) -> Dict[str, Any]:
    t0 = time.monotonic()
    try:
        out = fn()
        out.setdefault("layer", layer_id)
        out.setdefault("health", "OK" if out.get("status") == "ok" else "DEGRADED")
        out["latency_ms"] = round((time.monotonic() - t0) * 1000, 1)
        return out
    except Exception as exc:
        return {
            "layer": layer_id,
            "status": "error",
            "health": "ERROR",
            "reason": str(exc)[:220],
            "latency_ms": round((time.monotonic() - t0) * 1000, 1),
        }


# Layer V - Shodan InternetDB (zero key)
def fetch_shodan_internetdb(target_ip: str) -> Dict[str, Any]:
    doc = _http_get_json(f"{SHODAN_INTERNETDB_URL}/{urllib.parse.quote(target_ip)}", timeout=15)
    ports = doc.get("ports") or []
    vulns = doc.get("vulns") or []
    return {
        "layer": "V_shodan_internetdb",
        "status": "ok",
        "health": "OK",
        "confidence": "C1",
        "ip": doc.get("ip", target_ip),
        "port_count": len(ports),
        "ports_sample": ports[:10],
        "vuln_count": len(vulns),
        "vulns_sample": vulns[:6],
        "tags": doc.get("tags") or [],
        "hostnames": (doc.get("hostnames") or [])[:5],
    }


# Layer W - GreyNoise Community API (zero key)
def fetch_greynoise_community(target_ip: str) -> Dict[str, Any]:
    try:
        doc = _http_get_json(f"{GREYNOISE_COMMUNITY_URL}/{urllib.parse.quote(target_ip)}", timeout=18)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {
                "layer": "W_greynoise_community",
                "status": "ok",
                "health": "OK",
                "confidence": "C1",
                "ip": target_ip,
                "noise": False,
                "riot": None,
                "classification": "not_observed",
                "reason": "IP not observed as noise (HTTP 404 normal)",
            }
        raise
    return {
        "layer": "W_greynoise_community",
        "status": "ok",
        "health": "OK",
        "confidence": "C1",
        "ip": doc.get("ip", target_ip),
        "noise": doc.get("noise"),
        "riot": doc.get("riot"),
        "classification": doc.get("classification"),
        "name": doc.get("name"),
        "last_seen": doc.get("last_seen"),
    }


# Layer X - RIPE Atlas Active Measurement Probes (zero key)
def fetch_ripe_atlas(country_code: str = "ID") -> Dict[str, Any]:
    params = urllib.parse.urlencode({"country_code": country_code.upper(), "status": 1, "page_size": 5})
    doc = _http_get_json(f"{RIPE_ATLAS_PROBES_URL}?{params}", timeout=20)
    results = doc.get("results") or []
    probes = [
        {"id": p.get("id"), "asn_v4": p.get("asn_v4"), "is_anchor": p.get("is_anchor")}
        for p in results[:5]
    ]
    return {
        "layer": "X_ripe_atlas",
        "status": "ok",
        "health": "OK",
        "confidence": "C1",
        "country_code": country_code.upper(),
        "connected_probe_count": int(doc.get("count") or 0),
        "sample_probes": probes,
    }


# Layer Y - CelesTrak GP/TLE Orbital Ephemeris (zero key)
def fetch_celestrak_tle() -> Dict[str, Any]:
    try:
        doc = _http_get_json(CELESTRAK_GP_URL, timeout=28)
    except Exception:
        doc = _http_get_json(CELESTRAK_GP_URL, timeout=28)
    objects = doc if isinstance(doc, list) else []
    sample = [
        {
            "name": o.get("OBJECT_NAME"),
            "norad_id": o.get("NORAD_CAT_ID"),
            "epoch": o.get("EPOCH"),
            "inclination": o.get("INCLINATION"),
        }
        for o in objects[:5]
    ]
    return {
        "layer": "Y_celestrak_tle",
        "status": "ok" if objects else "degraded",
        "health": "OK" if objects else "DEGRADED",
        "confidence": "C1",
        "object_count": len(objects),
        "sample": sample,
    }


# Layer Z - NOAA SWPC Planetary Kp Geomagnetic Index (zero key)
def fetch_noaa_swpc_kp() -> Dict[str, Any]:
    try:
        rows = _http_get_json(NOAA_SWPC_KP_URL, timeout=22)
    except Exception:
        rows = _http_get_json(NOAA_SWPC_KP_URL, timeout=22)
    if not isinstance(rows, list) or len(rows) < 1:
        return {"layer": "Z_noaa_swpc", "status": "degraded", "health": "DEGRADED", "reason": "empty_table"}
    latest = rows[-1]
    if isinstance(latest, dict):
        time_tag = latest.get("time_tag")
        raw_kp = latest.get("Kp", latest.get("kp_index", latest.get("kp")))
        station_count = latest.get("station_count")
    elif isinstance(latest, (list, tuple)) and len(latest) >= 2:
        time_tag = latest[0]
        raw_kp = latest[1]
        station_count = latest[3] if len(latest) > 3 else None
    else:
        return {"layer": "Z_noaa_swpc", "status": "degraded", "health": "DEGRADED", "reason": f"unexpected_row:{type(latest).__name__}"}
    kp_val: Optional[float] = None
    try:
        kp_val = float(raw_kp)
    except Exception:
        kp_val = None
    storm_level = "QUIET"
    if kp_val is not None:
        if kp_val >= 7:
            storm_level = "G3+_STRONG_STORM"
        elif kp_val >= 6:
            storm_level = "G2_MODERATE_STORM"
        elif kp_val >= 5:
            storm_level = "G1_MINOR_STORM"
    return {
        "layer": "Z_noaa_swpc",
        "status": "ok",
        "health": "OK",
        "confidence": "C1",
        "time_tag": time_tag,
        "kp_index": kp_val,
        "storm_level": storm_level,
        "station_count": station_count,
    }


# Layer AA - NASA EONET v3 Global Natural Events (zero key)
def fetch_nasa_eonet() -> Dict[str, Any]:
    doc = _http_get_json(NASA_EONET_URL, timeout=18)
    events = doc.get("events") or []
    sample = []
    for ev in events[:6]:
        cats = [c.get("title") for c in (ev.get("categories") or []) if c.get("title")]
        geom = (ev.get("geometry") or [{}])[-1]
        sample.append(
            {
                "id": ev.get("id"),
                "title": ev.get("title"),
                "category": cats[0] if cats else "",
                "date": geom.get("date"),
            }
        )
    return {
        "layer": "AA_nasa_eonet",
        "status": "ok" if events else "degraded",
        "health": "OK" if events else "DEGRADED",
        "confidence": "C1",
        "open_event_count": len(events),
        "sample_events": sample,
    }


def summarize_health(layers: List[Dict[str, Any]]) -> Dict[str, Any]:
    counts = {"OK": 0, "DEGRADED": 0, "NO_KEY": 0, "FALLBACK": 0, "ERROR": 0}
    for item in layers:
        h = str(item.get("health") or "ERROR").upper()
        counts[h] = counts.get(h, 0) + 1
    total = len(layers) or 1
    usable = counts["OK"] + counts["FALLBACK"]
    return {
        "total_layers": len(layers),
        "counts": counts,
        "coverage_pct": round((usable / total) * 100, 1),
    }


def compute_instrument_score(layers: List[Dict[str, Any]]) -> int:
    score = 0
    for item in layers:
        if item.get("health") == "OK":
            score += 12
        if item.get("layer") == "Z_noaa_swpc" and (item.get("kp_index") or 0) >= 5:
            score += 16
        if item.get("layer") == "V_shodan_internetdb" and int(item.get("vuln_count") or 0) > 0:
            score += 12
        if item.get("layer") == "AA_nasa_eonet" and int(item.get("open_event_count") or 0) > 0:
            score += 8
    return min(100, score)


def run_self_test() -> int:
    mock_layers = [
        {"layer": "V_shodan_internetdb", "health": "OK", "port_count": 4, "vuln_count": 0},
        {"layer": "W_greynoise_community", "health": "OK", "riot": True, "noise": False},
        {"layer": "X_ripe_atlas", "health": "OK", "connected_probe_count": 120},
        {"layer": "Y_celestrak_tle", "health": "OK", "object_count": 18},
        {"layer": "Z_noaa_swpc", "health": "OK", "kp_index": 2.33, "storm_level": "QUIET"},
        {"layer": "AA_nasa_eonet", "health": "OK", "open_event_count": 8},
    ]
    print(
        json.dumps(
            {
                "schema": SCHEMA_VERSION,
                "mode": "self_test",
                "status": "SUCCESS",
                "instrument_score": compute_instrument_score(mock_layers),
                "health_summary": summarize_health(mock_layers),
            },
            indent=2,
        )
    )
    return 0


def run_live(target_ip: str, country_code: str) -> int:
    jobs: List[Tuple[str, Callable[[], Dict[str, Any]]]] = [
        ("V_shodan_internetdb", lambda: fetch_shodan_internetdb(target_ip)),
        ("W_greynoise_community", lambda: fetch_greynoise_community(target_ip)),
        ("X_ripe_atlas", lambda: fetch_ripe_atlas(country_code)),
        ("Y_celestrak_tle", fetch_celestrak_tle),
        ("Z_noaa_swpc", fetch_noaa_swpc_kp),
        ("AA_nasa_eonet", fetch_nasa_eonet),
    ]
    layers = [_wrap(lid, fn) for lid, fn in jobs]
    out = {
        "schema": SCHEMA_VERSION,
        "mode": "live",
        "generated_at": utc_now_iso(),
        "status": "SUCCESS",
        "target_ip": target_ip,
        "country_code": country_code.upper(),
        "fusion": {
            "instrument_score": compute_instrument_score(layers),
            "active_layers": [x["layer"] for x in layers if x.get("health") == "OK"],
            "layer_count": sum(1 for x in layers if x.get("health") == "OK"),
            "health_summary": summarize_health(layers),
            "layers": layers,
        },
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="UMBRA OSINT Tier-1 Global Instruments Adapter v1.0 (Layers V-AA)")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--ip", default=os.environ.get("SHODAN_TARGET_IP", "1.1.1.1"))
    parser.add_argument("--country", default="ID")
    args = parser.parse_args()
    if args.self_test or not args.live:
        return run_self_test()
    return run_live(args.ip, args.country)


if __name__ == "__main__":
    sys.exit(main())
