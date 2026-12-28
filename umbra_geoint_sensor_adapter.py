#!/usr/bin/env python3
"""UMBRA GEOINT & Physical Sensor Adapter v1.0 (Stdlib-Only)

Extends UMBRA OSINT v2.4 from cyber/document signals into Cyber-Physical
Intelligence Fusion using 5 authorized, open physical-world endpoints
(4 require zero API key):

  Layer H — BMKG Open Data         (Indonesia latest seismic telemetry, JSON)
  Layer I — USGS Earthquake API    (Global M4.5+ 24h GeoJSON feed)
  Layer J — Open-Meteo API         (Live weather/wind/rain at lat,lon)
  Layer K — OSM Overpass API       (Public physical infrastructure around lat,lon)
  Layer L — OpenSky Network ADS-B  (Optional live aircraft count in bbox)

Optional Vault Integration:
  Automatically reuses umbra_osint_collector_v1.OsintVault when co-located.

Usage:
  python umbra_geoint_sensor_adapter.py --self-test
  python umbra_geoint_sensor_adapter.py \
    --bmkg --usgs \
    --weather -6.9175,107.6191 \
    --overpass -6.9175,107.6191:1500:power=substation \
    --opensky -7.1,107.3,-6.7,107.9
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
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = "umbra.osint.geoint_fusion.v1.0"
USER_AGENT = "UMBRA-GEOINT-Adapter/1.0 (Adiguna.Sopyan.RootKey; public-api-only)"
BMKG_AUTOGEMPA_URL = "https://data.bmkg.go.id/DataMKG/TEWS/autogempa.json"
USGS_M45_DAY_URL = "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/4.5_day.geojson"
OPEN_METEO_URL = "https://api.open-meteo.com/v1/forecast"
OVERPASS_URL = "https://overpass-api.de/api/interpreter"
OPENSKY_STATES_URL = "https://opensky-network.org/api/states/all"


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def sha256_json(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _http_get_json(url: str, timeout: int = 15, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _http_post_form_json(url: str, form_data: Dict[str, str], timeout: int = 20) -> Dict[str, Any]:
    encoded = urllib.parse.urlencode(form_data).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=encoded,
        headers={"User-Agent": USER_AGENT, "Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


# ---------------------------------------------------------------------------
# Layer H — BMKG Open Data (Indonesia Latest Earthquake)
# ---------------------------------------------------------------------------
def parse_bmkg_autogempa(doc: Dict[str, Any]) -> Dict[str, Any]:
    gempa = ((doc.get("Infogempa") or {}).get("gempa")) or {}
    mag_raw = str(gempa.get("Magnitude", "0")).strip()
    try:
        magnitude = float(mag_raw)
    except ValueError:
        magnitude = 0.0
    return {
        "layer": "H_bmkg_seismic",
        "confidence": "C1",
        "datetime_utc": gempa.get("DateTime"),
        "tanggal": gempa.get("Tanggal"),
        "jam": gempa.get("Jam"),
        "coordinates": gempa.get("Coordinates"),
        "magnitude": magnitude,
        "depth": gempa.get("Kedalaman"),
        "region": gempa.get("Wilayah"),
        "potential": gempa.get("Potensi"),
    }


def fetch_bmkg(timeout: int = 12) -> Dict[str, Any]:
    return parse_bmkg_autogempa(_http_get_json(BMKG_AUTOGEMPA_URL, timeout=timeout))


# ---------------------------------------------------------------------------
# Layer I — USGS Global Earthquake Feed (M4.5+ past 24h)
# ---------------------------------------------------------------------------
def parse_usgs_geojson(doc: Dict[str, Any], max_items: int = 15) -> Dict[str, Any]:
    features = doc.get("features") or []
    events: List[Dict[str, Any]] = []
    max_mag = 0.0
    for f in features[:max_items]:
        props = f.get("properties") or {}
        geom = f.get("geometry") or {}
        coords = geom.get("coordinates") or []
        mag = float(props.get("mag") or 0.0)
        if mag > max_mag:
            max_mag = mag
        events.append(
            {
                "id": f.get("id"),
                "mag": mag,
                "place": props.get("place"),
                "time_ms": props.get("time"),
                "coordinates_lon_lat_depth": coords[:3],
                "tsunami": props.get("tsunami", 0),
            }
        )
    return {
        "layer": "I_usgs_seismic",
        "confidence": "C1",
        "total_events_24h": len(features),
        "max_magnitude": max_mag,
        "events": events,
    }


def fetch_usgs(timeout: int = 15) -> Dict[str, Any]:
    return parse_usgs_geojson(_http_get_json(USGS_M45_DAY_URL, timeout=timeout))


# ---------------------------------------------------------------------------
# Layer J — Open-Meteo Live Weather Telemetry
# ---------------------------------------------------------------------------
def parse_open_meteo(doc: Dict[str, Any], lat: float, lon: float) -> Dict[str, Any]:
    cur = doc.get("current") or {}
    return {
        "layer": "J_open_meteo_weather",
        "confidence": "C1",
        "latitude": lat,
        "longitude": lon,
        "time": cur.get("time"),
        "temperature_c": cur.get("temperature_2m"),
        "precipitation_mm": cur.get("precipitation"),
        "wind_speed_kmh": cur.get("wind_speed_10m"),
        "weather_code": cur.get("weather_code"),
    }


def fetch_weather(lat_lon: str, timeout: int = 12) -> Dict[str, Any]:
    lat_s, lon_s = lat_lon.split(",", 1)
    lat, lon = float(lat_s.strip()), float(lon_s.strip())
    url = (
        f"{OPEN_METEO_URL}?latitude={lat}&longitude={lon}"
        "&current=temperature_2m,precipitation,weather_code,wind_speed_10m"
    )
    return parse_open_meteo(_http_get_json(url, timeout=timeout), lat, lon)


# ---------------------------------------------------------------------------
# Layer K — OpenStreetMap Overpass API (Public Infrastructure Mapping)
# ---------------------------------------------------------------------------
def parse_overpass(doc: Dict[str, Any], tag_filter: str, max_items: int = 25) -> Dict[str, Any]:
    elements = doc.get("elements") or []
    assets: List[Dict[str, Any]] = []
    for el in elements[:max_items]:
        tags = el.get("tags") or {}
        center = el.get("center") or {}
        lat = el.get("lat", center.get("lat"))
        lon = el.get("lon", center.get("lon"))
        assets.append(
            {
                "osm_type": el.get("type"),
                "osm_id": el.get("id"),
                "name": tags.get("name") or tags.get("operator") or "unnamed",
                "lat": lat,
                "lon": lon,
            }
        )
    return {
        "layer": "K_osm_overpass",
        "confidence": "C1",
        "tag_filter": tag_filter,
        "element_count": len(elements),
        "sample_assets": assets,
    }


def fetch_overpass(spec: str, timeout: int = 25) -> Dict[str, Any]:
    """spec format: 'lat,lon:radius_m:key=val' (e.g. '-6.9175,107.6191:1500:power=substation')"""
    parts = spec.split(":", 2)
    if len(parts) != 3 or "=" not in parts[2]:
        raise ValueError(f"Invalid --overpass spec '{spec}'. Expected 'lat,lon:radius_m:key=val'.")
    lat_s, lon_s = parts[0].split(",", 1)
    lat, lon = float(lat_s.strip()), float(lon_s.strip())
    radius_m = max(100, min(int(parts[1].strip()), 25000))
    key, val = parts[2].split("=", 1)
    query = (
        f"[out:json][timeout:18];"
        f'(nwr["{key.strip()}"="{val.strip()}"](around:{radius_m},{lat},{lon}););'
        f"out center 50;"
    )
    return parse_overpass(_http_post_form_json(OVERPASS_URL, {"data": query}, timeout=timeout), parts[2].strip())


# ---------------------------------------------------------------------------
# Layer L — OpenSky Network ADS-B (Optional Live Airspace Telemetry)
# ---------------------------------------------------------------------------
def parse_opensky(doc: Dict[str, Any], bbox: str, max_items: int = 15) -> Dict[str, Any]:
    states = doc.get("states") or []
    sample: List[Dict[str, Any]] = []
    for s in states[:max_items]:
        if not isinstance(s, list) or len(s) < 9:
            continue
        sample.append(
            {
                "icao24": s[0],
                "callsign": (s[1] or "").strip(),
                "origin_country": s[2],
                "lon": s[5],
                "lat": s[6],
                "baro_altitude_m": s[7],
                "on_ground": s[8],
            }
        )
    return {
        "layer": "L_opensky_adsb",
        "confidence": "C1",
        "bbox": bbox,
        "timestamp": doc.get("time"),
        "aircraft_count": len(states),
        "sample_aircraft": sample,
    }


def fetch_opensky(bbox: str, timeout: int = 15) -> Dict[str, Any]:
    """bbox format: 'lamin,lomin,lamax,lomax'"""
    lamin, lomin, lamax, lomax = [float(x.strip()) for x in bbox.split(",")]
    url = f"{OPENSKY_STATES_URL}?lamin={lamin}&lomin={lomin}&lamax={lamax}&lomax={lomax}"
    return parse_opensky(_http_get_json(url, timeout=timeout), bbox)


# ---------------------------------------------------------------------------
# GEOINT Fusion Core
# ---------------------------------------------------------------------------
def fuse_geoint_signals(layer_results: List[Dict[str, Any]]) -> Dict[str, Any]:
    active_layers: List[str] = []
    flags: List[Dict[str, Any]] = []
    score = 0

    for res in layer_results:
        layer = res.get("layer", "unknown")
        if layer == "H_bmkg_seismic":
            mag = float(res.get("magnitude") or 0.0)
            if mag > 0:
                active_layers.append(layer)
                pts = 35 if mag >= 6.0 else 20 if mag >= 5.0 else 10
                score += pts
                flags.append({"signal_type": "SEISMIC_ACTIVITY_ID", "layer": layer, "points": pts, "detail": f"M{mag} {res.get('region')}"})
        elif layer == "I_usgs_seismic" and res.get("total_events_24h", 0) > 0:
            active_layers.append(layer)
            max_m = float(res.get("max_magnitude") or 0.0)
            pts = 30 if max_m >= 6.5 else 15
            score += pts
            flags.append({"signal_type": "GLOBAL_SEISMIC_BASELINE", "layer": layer, "points": pts, "detail": f"{res['total_events_24h']} events, max M{max_m}"})
        elif layer == "J_open_meteo_weather":
            rain = float(res.get("precipitation_mm") or 0.0)
            wind = float(res.get("wind_speed_kmh") or 0.0)
            active_layers.append(layer)
            pts = 25 if (rain >= 10.0 or wind >= 40.0) else 8
            score += pts
            flags.append({"signal_type": "WEATHER_DISRUPTION_SIGNAL" if pts == 25 else "WEATHER_BASELINE", "layer": layer, "points": pts, "detail": f"rain={rain}mm, wind={wind}km/h"})
        elif layer == "K_osm_overpass" and res.get("element_count", 0) > 0:
            active_layers.append(layer)
            pts = min(20, 6 + res["element_count"])
            score += pts
            flags.append({"signal_type": "INFRASTRUCTURE_MAPPED", "layer": layer, "points": pts, "detail": f"{res['element_count']}x {res.get('tag_filter')}"})
        elif layer == "L_opensky_adsb" and res.get("aircraft_count", 0) > 0:
            active_layers.append(layer)
            pts = min(20, 5 + res["aircraft_count"])
            score += pts
            flags.append({"signal_type": "AIRSPACE_ACTIVITY_OBSERVED", "layer": layer, "points": pts, "detail": f"{res['aircraft_count']} aircraft in bbox"})

    unique_layers = sorted(set(active_layers))
    if len(unique_layers) >= 2:
        bonus = min(20, (len(unique_layers) - 1) * 5)
        score += bonus
        flags.append({"signal_type": "GEOINT_MULTI_LAYER_CONVERGENCE", "layer": "FUSION_CORE", "points": bonus, "detail": unique_layers})

    final_score = min(100, score)
    severity = "CRITICAL" if final_score >= 80 else "HIGH" if final_score >= 55 else "ELEVATED" if final_score >= 30 else "BASELINE"
    return {
        "geoint_score": final_score,
        "severity": severity,
        "active_layers": unique_layers,
        "signals": flags,
        "fusion_sha256": sha256_json({"score": final_score, "signals": flags}),
    }


def _try_record_in_vault(fusion: Dict[str, Any], layers: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    try:
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
        import umbra_osint_collector_v1 as collector  # type: ignore

        vault = collector.OsintVault(collector.default_db_path())
        try:
            return vault.record(
                "geoint_fusion",
                "umbra_physical_watch",
                {"fusion": fusion, "layer_count": len(layers)},
                confidence="C2" if len(fusion["active_layers"]) >= 2 else "C1",
            )
        finally:
            vault.close()
    except Exception:
        return None


def run_self_test() -> int:
    l_bmkg = parse_bmkg_autogempa({"Infogempa": {"gempa": {"DateTime": "2026-12-28T06:00:00Z", "Tanggal": "28 Des 2026", "Jam": "13:00 WIB", "Coordinates": "-7.2,107.4", "Magnitude": "5.3", "Kedalaman": "12 km", "Wilayah": "Kab. Bandung, Jawa Barat", "Potensi": "Tidak berpotensi tsunami"}}})
    l_usgs = parse_usgs_geojson({"features": [{"id": "us1", "properties": {"mag": 5.8, "place": "Java Sea", "time": 1798437000000, "tsunami": 0}, "geometry": {"coordinates": [108.1, -5.9, 25]}}]})
    l_wx = parse_open_meteo({"current": {"time": "2026-12-28T08:00", "temperature_2m": 26.5, "precipitation": 14.2, "wind_speed_10m": 22.0, "weather_code": 63}}, -6.9175, 107.6191)
    l_osm = parse_overpass({"elements": [{"type": "node", "id": 1001, "lat": -6.91, "lon": 107.61, "tags": {"name": "GI Bandung"}}]}, "power=substation")
    l_sky = parse_opensky({"time": 1798437000, "states": [["8a0123", "GIA123 ", "Indonesia", 0, 0, 107.55, -6.90, 8200.0, False]]}, "-7.1,107.3,-6.7,107.9")

    fusion = fuse_geoint_signals([l_bmkg, l_usgs, l_wx, l_osm, l_sky])
    assert len(fusion["active_layers"]) == 5
    assert fusion["geoint_score"] >= 80

    print(json.dumps({
        "schema": SCHEMA_VERSION,
        "mode": "self_test",
        "status": "SUCCESS",
        "layer_count": len(fusion["active_layers"]),
        "layers_triggered": fusion["active_layers"],
        "geoint_score": fusion["geoint_score"],
        "severity": fusion["severity"],
        "signal_types": [s["signal_type"] for s in fusion["signals"]],
        "fusion_sha256": fusion["fusion_sha256"],
    }, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="UMBRA GEOINT & Physical Sensor Adapter v1.0")
    parser.add_argument("--self-test", action="store_true", help="Offline test across all 5 sensor layers")
    parser.add_argument("--bmkg", action="store_true", help="Layer H: Fetch BMKG latest Indonesian earthquake")
    parser.add_argument("--usgs", action="store_true", help="Layer I: Fetch USGS M4.5+ global 24h earthquakes")
    parser.add_argument("--weather", type=str, default="", help="Layer J: lat,lon for Open-Meteo current weather")
    parser.add_argument("--overpass", action="append", default=[], help="Layer K: lat,lon:radius_m:key=val for OSM Overpass")
    parser.add_argument("--opensky", type=str, default="", help="Layer L: lamin,lomin,lamax,lomax for OpenSky ADS-B")
    parser.add_argument("--out", type=str, default=None, help="Optional output JSON report path")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    layers: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []

    if args.bmkg:
        try:
            layers.append(fetch_bmkg())
        except Exception as exc:
            errors.append({"layer": "H_bmkg_seismic", "target": "ID", "error": str(exc)})
    if args.usgs:
        try:
            layers.append(fetch_usgs())
        except Exception as exc:
            errors.append({"layer": "I_usgs_seismic", "target": "global", "error": str(exc)})
    if args.weather.strip():
        try:
            layers.append(fetch_weather(args.weather.strip()))
        except Exception as exc:
            errors.append({"layer": "J_open_meteo_weather", "target": args.weather, "error": str(exc)})
    for spec in args.overpass:
        try:
            layers.append(fetch_overpass(spec))
        except Exception as exc:
            errors.append({"layer": "K_osm_overpass", "target": spec, "error": str(exc)})
    if args.opensky.strip():
        try:
            layers.append(fetch_opensky(args.opensky.strip()))
        except Exception as exc:
            errors.append({"layer": "L_opensky_adsb", "target": args.opensky, "error": str(exc)})

    fusion = fuse_geoint_signals(layers)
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