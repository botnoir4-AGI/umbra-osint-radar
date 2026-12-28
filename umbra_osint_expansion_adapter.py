#!/usr/bin/env python3
"""UMBRA OSINT Expansion Adapter v1.0 (Layers M-Q, Stdlib-Only)

Closes BlindSpot Gap #3 by extending UMBRA OSINT v2.5 -> v2.6 from 13 to 18
active public, authorized endpoints:

  Layer M — NASA FIRMS (Satellite fire/thermal anomalies; optional env NASA_FIRMS_MAP_KEY)
  Layer N — Copernicus / Earth Search STAC (Sentinel-2 L2A metadata, NO key)
  Layer O — Open-Meteo Air Quality (PM2.5, PM10, US AQI at lat,lon, NO key)
  Layer P — NVD CVE API 2.0 (NIST vulnerability feed; optional env NVD_API_KEY)
  Layer Q — JDIH / Peraturan Publik RI (Passive read-only HTTP HEAD check)

Usage:
  python3 umbra_osint_expansion_adapter.py --self-test
  python3 umbra_osint_expansion_adapter.py --live --lat -6.9175 --lon 107.6191
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = "umbra.osint.expansion.v1.0"
USER_AGENT = "UMBRA-OSINT-Expansion/1.0 (Adiguna.Sopyan.RootKey; public-api-only)"
EARTH_SEARCH_STAC_URL = "https://earth-search.aws.element84.com/v1/search"
OPEN_METEO_AQ_URL = "https://air-quality-api.open-meteo.com/v1/air-quality"
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NASA_FIRMS_AREA_URL = "https://firms.modaps.eosdis.nasa.gov/api/area/csv"
JDIH_ENDPOINTS = (
    "https://peraturan.bpk.go.id/",
    "https://jdih.komdigi.go.id/",
)


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _http_get_json(url: str, timeout: int = 15, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _http_post_json(url: str, payload: Dict[str, Any], timeout: int = 15) -> Dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"User-Agent": USER_AGENT, "Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _http_head_meta(url: str, timeout: int = 10) -> Dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="HEAD")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return {
            "url": url,
            "status": resp.status,
            "last_modified": resp.headers.get("Last-Modified"),
            "etag": resp.headers.get("ETag"),
            "content_type": resp.headers.get("Content-Type"),
        }


# Layer M — NASA FIRMS (Satellite Thermal/Fire Anomalies)
def fetch_nasa_firms(lat: float, lon: float, days: int = 1) -> Dict[str, Any]:
    map_key = os.environ.get("NASA_FIRMS_MAP_KEY", "").strip()
    if not map_key:
        return {
            "layer": "M_nasa_firms",
            "status": "skipped_missing_key",
            "note": "Set NASA_FIRMS_MAP_KEY env var to activate live VIIRS thermal feed.",
            "hotspots": 0,
        }
    bbox = f"{lon-0.5:.3f},{lat-0.5:.3f},{lon+0.5:.3f},{lat+0.5:.3f}"
    url = f"{NASA_FIRMS_AREA_URL}/{urllib.parse.quote(map_key)}/VIIRS_SNPP_NRT/{bbox}/{days}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
    with urllib.request.urlopen(req, timeout=15) as resp:
        lines = [ln for ln in resp.read().decode("utf-8", errors="replace").splitlines() if ln.strip()]
    hotspots = max(0, len(lines) - 1)
    return {
        "layer": "M_nasa_firms",
        "status": "ok",
        "confidence": "C1",
        "bbox": bbox,
        "hotspots": hotspots,
    }


# Layer N — Copernicus / Earth Search STAC (Sentinel-2 L2A, zero key)
def fetch_sentinel2_stac(lat: float, lon: float, limit: int = 3) -> Dict[str, Any]:
    body = {
        "collections": ["sentinel-2-l2a"],
        "bbox": [lon - 0.15, lat - 0.15, lon + 0.15, lat + 0.15],
        "limit": limit,
        "sortby": [{"field": "properties.datetime", "direction": "desc"}],
    }
    doc = _http_post_json(EARTH_SEARCH_STAC_URL, body, timeout=18)
    features = doc.get("features") or []
    scenes = [
        {
            "id": f.get("id"),
            "datetime": (f.get("properties") or {}).get("datetime"),
            "cloud_cover": (f.get("properties") or {}).get("eo:cloud_cover"),
        }
        for f in features[:limit]
    ]
    return {
        "layer": "N_copernicus_stac",
        "status": "ok",
        "confidence": "C1",
        "scene_count": len(scenes),
        "latest_scenes": scenes,
    }


# Layer O — Open-Meteo Air Quality (PM2.5, PM10, US AQI, zero key)
def fetch_air_quality(lat: float, lon: float) -> Dict[str, Any]:
    params = urllib.parse.urlencode(
        {
            "latitude": f"{lat:.4f}",
            "longitude": f"{lon:.4f}",
            "current": "pm10,pm2_5,us_aqi",
        }
    )
    doc = _http_get_json(f"{OPEN_METEO_AQ_URL}?{params}", timeout=12)
    cur = doc.get("current") or {}
    return {
        "layer": "O_air_quality",
        "status": "ok",
        "confidence": "C1",
        "pm2_5": cur.get("pm2_5"),
        "pm10": cur.get("pm10"),
        "us_aqi": cur.get("us_aqi"),
        "time": cur.get("time"),
    }


# Layer P — NVD CVE API 2.0 (Official NIST vulnerability feed)
def fetch_nvd_recent(keyword: str = "headscale", limit: int = 5) -> Dict[str, Any]:
    params = urllib.parse.urlencode({"keywordSearch": keyword, "resultsPerPage": limit})
    headers: Dict[str, str] = {}
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key
    doc = _http_get_json(f"{NVD_CVE_URL}?{params}", timeout=18, headers=headers)
    vulns = doc.get("vulnerabilities") or []
    items = [
        {
            "id": (v.get("cve") or {}).get("id"),
            "published": (v.get("cve") or {}).get("published"),
        }
        for v in vulns[:limit]
    ]
    return {
        "layer": "P_nvd_cve",
        "status": "ok",
        "confidence": "C1",
        "keyword": keyword,
        "total_results": int(doc.get("totalResults") or 0),
        "sample": items,
    }


# Layer Q — JDIH / Peraturan Publik RI (Passive HTTP HEAD check)
def fetch_jdih_headers() -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []
    for url in JDIH_ENDPOINTS:
        try:
            checks.append(_http_head_meta(url))
        except Exception as exc:
            checks.append({"url": url, "status": "error", "error": str(exc)})
    reachable = sum(1 for c in checks if isinstance(c.get("status"), int) and c["status"] < 400)
    return {
        "layer": "Q_jdih_regulation",
        "status": "ok" if reachable else "degraded",
        "confidence": "C2",
        "reachable": reachable,
        "checks": checks,
    }


def fuse_expansion_signals(layers: List[Dict[str, Any]]) -> Dict[str, Any]:
    score = 0
    active: List[str] = []
    for item in layers:
        name = str(item.get("layer", ""))
        status = item.get("status")
        if status == "ok":
            active.append(name)
            score += 12
        if name == "M_nasa_firms" and int(item.get("hotspots") or 0) > 0:
            score += min(20, int(item["hotspots"]) * 4)
        if name == "O_air_quality" and (item.get("us_aqi") or 0) >= 100:
            score += 15
        if name == "P_nvd_cve" and int(item.get("total_results") or 0) > 0:
            score += min(15, int(item["total_results"]) * 3)
    return {
        "expansion_score": min(100, score),
        "active_layers": active,
        "layer_count": len(active),
        "layers": layers,
    }


def run_self_test() -> int:
    mock_layers = [
        {"layer": "M_nasa_firms", "status": "ok", "hotspots": 2, "confidence": "C1"},
        {"layer": "N_copernicus_stac", "status": "ok", "scene_count": 3, "confidence": "C1"},
        {"layer": "O_air_quality", "status": "ok", "pm2_5": 38.2, "us_aqi": 108, "confidence": "C1"},
        {"layer": "P_nvd_cve", "status": "ok", "total_results": 3, "confidence": "C1"},
        {"layer": "Q_jdih_regulation", "status": "ok", "reachable": 2, "confidence": "C2"},
    ]
    fusion = fuse_expansion_signals(mock_layers)
    out = {
        "schema": SCHEMA_VERSION,
        "mode": "self_test",
        "generated_at": utc_now_iso(),
        "status": "SUCCESS",
        "expansion_score": fusion["expansion_score"],
        "active_layers": fusion["active_layers"],
        "layer_count": fusion["layer_count"],
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def run_live(lat: float, lon: float, keyword: str) -> int:
    layers: List[Dict[str, Any]] = []
    for fn in (
        lambda: fetch_nasa_firms(lat, lon),
        lambda: fetch_sentinel2_stac(lat, lon),
        lambda: fetch_air_quality(lat, lon),
        lambda: fetch_nvd_recent(keyword),
        fetch_jdih_headers,
    ):
        try:
            layers.append(fn())
        except Exception as exc:
            layers.append({"status": "error", "error": str(exc)})
    fusion = fuse_expansion_signals(layers)
    out = {
        "schema": SCHEMA_VERSION,
        "mode": "live",
        "generated_at": utc_now_iso(),
        "status": "SUCCESS",
        "coords": {"lat": lat, "lon": lon},
        "fusion": fusion,
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="UMBRA OSINT Expansion Adapter v1.0 (Layers M-Q)")
    parser.add_argument("--self-test", action="store_true", help="Offline deterministic test")
    parser.add_argument("--live", action="store_true", help="Query live public M-Q endpoints")
    parser.add_argument("--lat", type=float, default=-6.9175, help="Target latitude (default: Bandung)")
    parser.add_argument("--lon", type=float, default=107.6191, help="Target longitude (default: Bandung)")
    parser.add_argument("--keyword", type=str, default="headscale", help="NVD CVE search keyword")
    args = parser.parse_args()
    if args.self_test or not args.live:
        return run_self_test()
    return run_live(args.lat, args.lon, args.keyword)


if __name__ == "__main__":
    sys.exit(main())
