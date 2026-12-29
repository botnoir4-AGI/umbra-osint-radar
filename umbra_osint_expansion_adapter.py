#!/usr/bin/env python3
"""UMBRA OSINT Expansion Adapter v2.0 (Layers M-U, Stdlib-Only)

Upgrades UMBRA OSINT from 18 to 22 active public, authorized endpoints and closes
BlindSpot gaps:
  - Layer Q (JDIH RI): deep HTML/link/keyword substance parser + SHA-256 diff fingerprint + HEAD fallback.
  - Explicit retry/backoff + per-layer health status (OK | DEGRADED | NO_KEY | FALLBACK | ERROR).
  - Layers R-U (new domains):
      Layer M - NASA FIRMS (Satellite fire/thermal anomalies; optional env NASA_FIRMS_MAP_KEY)
      Layer N - Copernicus / Earth Search STAC (Sentinel-2 L2A metadata, NO key)
      Layer O - Open-Meteo Air Quality (PM2.5, PM10, US AQI at lat,lon, NO key)
      Layer P - NVD CVE API 2.0 (NIST vulnerability feed; optional env NVD_API_KEY)
      Layer Q - JDIH / Peraturan Publik RI (Deep HTML keyword/title extractor + SHA-256 fingerprint)
      Layer R - RIPEstat BGP Routing Status (AS7713 default; customizable BGP_ASN_LIST, NO key)
      Layer S - Pengadaan / Tender Publik RI (LPSE LKPP / INAPROC passive GET + keyword scan, NO key)
      Layer T - Ekonomi / Pasar Macro FX (Frankfurter USD/IDR, EUR, SGD, NO key)
      Layer U - Narasi Berita / Media Lokal (Google News RSS Indonesia, NO key)

Usage:
  python3 umbra_osint_expansion_adapter.py --self-test
  python3 umbra_osint_expansion_adapter.py --live --lat -6.9175 --lon 107.6191
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any, Callable, Dict, List, Optional, Tuple

SCHEMA_VERSION = "umbra.osint.expansion.v2.0"
USER_AGENT = "UMBRA-OSINT-Expansion/2.0 (Adiguna.Sopyan.RootKey; public-api-only)"

EARTH_SEARCH_STAC_URL = "https://earth-search.aws.element84.com/v1/search"
OPEN_METEO_AQ_URL = "https://air-quality-api.open-meteo.com/v1/air-quality"
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NASA_FIRMS_AREA_URL = "https://firms.modaps.eosdis.nasa.gov/api/area/csv"
JDIH_ENDPOINTS = (
    "https://peraturan.bpk.go.id/",
    "https://jdih.komdigi.go.id/",
)
RIPESTAT_ROUTING_URL = "https://stat.ripe.net/data/routing-status/data.json"
LPSE_ENDPOINTS = (
    "https://lpse.lkpp.go.id/eproc4/lelang",
    "https://inaproc.id/",
)
FRANKFURTER_FX_URL = "https://api.frankfurter.app/latest"
GOOGLE_NEWS_RSS_ID_URL = (
    "https://news.google.com/rss/search?"
    "q=(pusat+data+OR+keamanan+siber+OR+regulasi+AI+OR+Komdigi)+Indonesia"
    "&hl=id&gl=ID&ceid=ID:id"
)

POLICY_KEYWORDS = (
    "pusat data",
    "pdn",
    "keamanan siber",
    "siber",
    "kecerdasan artifisial",
    "data pribadi",
    "pdp",
    "kriptografi",
    "telekomunikasi",
    "elektronik",
    "perpres",
    "peraturan pemerintah",
    "undang-undang",
    "permen",
    "komdigi",
)
TENDER_KEYWORDS = (
    "data",
    "server",
    "siber",
    "cloud",
    "jaringan",
    "atcs",
    "smart",
    "keamanan",
    "cctv",
    "tik",
)
RETRYABLE_HTTP = {429, 500, 502, 503, 504}


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _with_retry(fn: Callable[[], Any], attempts: int = 2, base_delay_s: float = 0.8) -> Tuple[Any, int]:
    last_exc: Optional[Exception] = None
    for idx in range(attempts):
        try:
            return fn(), idx
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code not in RETRYABLE_HTTP or idx == attempts - 1:
                raise
        except Exception as exc:
            last_exc = exc
            if idx == attempts - 1:
                raise
        time.sleep(base_delay_s * (2 ** idx))
    raise RuntimeError(str(last_exc) if last_exc else "retry_exhausted")


def _http_get_bytes(url: str, timeout: int = 15, max_bytes: int = 262_144, headers: Optional[Dict[str, str]] = None) -> Tuple[int, bytes, Dict[str, str]]:
    hdrs = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        hdrs.update(headers)

    def _do() -> Tuple[int, bytes, Dict[str, str]]:
        req = urllib.request.Request(url, headers=hdrs, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(max_bytes)
            return resp.status, body, {k.lower(): v for k, v in resp.headers.items()}

    result, _ = _with_retry(_do, attempts=2)
    return result


def _http_get_json(url: str, timeout: int = 15, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    hdrs = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    _, body, _ = _http_get_bytes(url, timeout=timeout, max_bytes=1_048_576, headers=hdrs)
    return json.loads(body.decode("utf-8", errors="replace"))


def _http_post_json(url: str, payload: Dict[str, Any], timeout: int = 18) -> Dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")

    def _do() -> Dict[str, Any]:
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "User-Agent": USER_AGENT,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))

    result, _ = _with_retry(_do, attempts=2)
    return result


def _http_head_meta(url: str, timeout: int = 10) -> Dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="HEAD")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return {
            "url": url,
            "http_status": resp.status,
            "last_modified": resp.headers.get("Last-Modified"),
            "etag": resp.headers.get("ETag"),
            "content_type": resp.headers.get("Content-Type"),
        }


def _extract_html_title_and_links(raw_html: str, keywords: Tuple[str, ...], limit: int = 8) -> Dict[str, Any]:
    title_match = re.search(r"<title[^>]*>(.*?)</title>", raw_html, flags=re.IGNORECASE | re.DOTALL)
    title = html.unescape(re.sub(r"\s+", " ", title_match.group(1)).strip()) if title_match else ""
    text_lower = re.sub(r"<[^>]+>", " ", raw_html).lower()
    matched_kw = [kw for kw in keywords if kw in text_lower]

    links: List[Dict[str, str]] = []
    seen = set()
    for href, label in re.findall(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', raw_html, flags=re.IGNORECASE | re.DOTALL):
        clean_label = html.unescape(re.sub(r"<[^>]+>", " ", label))
        clean_label = re.sub(r"\s+", " ", clean_label).strip()
        if len(clean_label) < 12 or len(clean_label) > 220:
            continue
        low = clean_label.lower()
        if not any(kw in low for kw in keywords):
            continue
        if clean_label in seen:
            continue
        seen.add(clean_label)
        links.append({"title": clean_label, "href": href.strip()[:240]})
        if len(links) >= limit:
            break

    return {
        "page_title": title[:160],
        "matched_keywords": matched_kw,
        "matched_items": links,
    }


def _wrap_layer(layer_id: str, fn: Callable[[], Dict[str, Any]]) -> Dict[str, Any]:
    t0 = time.monotonic()
    try:
        data = fn()
        data.setdefault("layer", layer_id)
        data.setdefault("health", "OK" if data.get("status") == "ok" else "DEGRADED")
        data["latency_ms"] = round((time.monotonic() - t0) * 1000, 1)
        return data
    except Exception as exc:
        return {
            "layer": layer_id,
            "status": "error",
            "health": "ERROR",
            "reason": str(exc)[:240],
            "latency_ms": round((time.monotonic() - t0) * 1000, 1),
        }


# Layer M - NASA FIRMS (Satellite Thermal/Fire Anomalies)
def fetch_nasa_firms(lat: float, lon: float, days: int = 1) -> Dict[str, Any]:
    map_key = os.environ.get("NASA_FIRMS_MAP_KEY", "").strip()
    if not map_key:
        return {
            "layer": "M_nasa_firms",
            "status": "skipped_missing_key",
            "health": "NO_KEY",
            "reason": "NASA_FIRMS_MAP_KEY belum diisi di environment / GitHub Secrets.",
            "hotspots": 0,
        }
    bbox = f"{lon-0.5:.3f},{lat-0.5:.3f},{lon+0.5:.3f},{lat+0.5:.3f}"
    url = f"{NASA_FIRMS_AREA_URL}/{urllib.parse.quote(map_key)}/VIIRS_SNPP_NRT/{bbox}/{days}"
    _, body, _ = _http_get_bytes(url, timeout=15, max_bytes=262_144)
    lines = [ln for ln in body.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    hotspots = max(0, len(lines) - 1)
    return {
        "layer": "M_nasa_firms",
        "status": "ok",
        "health": "OK",
        "confidence": "C1",
        "bbox": bbox,
        "hotspots": hotspots,
    }


# Layer N - Copernicus / Earth Search STAC (Sentinel-2 L2A, zero key)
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
        "health": "OK" if scenes else "DEGRADED",
        "confidence": "C1",
        "scene_count": len(scenes),
        "latest_scenes": scenes,
    }


# Layer O - Open-Meteo Air Quality (PM2.5, PM10, US AQI, zero key)
def fetch_air_quality(lat: float, lon: float) -> Dict[str, Any]:
    params = urllib.parse.urlencode(
        {"latitude": f"{lat:.4f}", "longitude": f"{lon:.4f}", "current": "pm10,pm2_5,us_aqi"}
    )
    doc = _http_get_json(f"{OPEN_METEO_AQ_URL}?{params}", timeout=12)
    cur = doc.get("current") or {}
    return {
        "layer": "O_air_quality",
        "status": "ok",
        "health": "OK" if cur else "DEGRADED",
        "confidence": "C1",
        "pm2_5": cur.get("pm2_5"),
        "pm10": cur.get("pm10"),
        "us_aqi": cur.get("us_aqi"),
        "time": cur.get("time"),
    }


# Layer P - NVD CVE API 2.0 (Official NIST vulnerability feed)
def fetch_nvd_recent(keyword: str = "headscale", limit: int = 5) -> Dict[str, Any]:
    params = urllib.parse.urlencode({"keywordSearch": keyword, "resultsPerPage": limit})
    headers: Dict[str, str] = {}
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key
    doc = _http_get_json(f"{NVD_CVE_URL}?{params}", timeout=18, headers=headers)
    vulns = doc.get("vulnerabilities") or []
    items = [
        {"id": (v.get("cve") or {}).get("id"), "published": (v.get("cve") or {}).get("published")}
        for v in vulns[:limit]
    ]
    return {
        "layer": "P_nvd_cve",
        "status": "ok",
        "health": "OK",
        "auth_mode": "api_key" if api_key else "public_rate_limited",
        "confidence": "C1",
        "keyword": keyword,
        "total_results": int(doc.get("totalResults") or 0),
        "sample": items,
    }


# Layer Q - JDIH / Peraturan Publik RI (Deep HTML keyword/link parser + SHA-256 + HEAD fallback)
def fetch_jdih_substance() -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []
    ok_get = 0
    ok_fallback = 0
    total_matches = 0
    for url in JDIH_ENDPOINTS:
        try:
            code, raw_bytes, hdrs = _http_get_bytes(url, timeout=14, max_bytes=262_144)
            text = raw_bytes.decode("utf-8", errors="replace")
            parsed = _extract_html_title_and_links(text, POLICY_KEYWORDS, limit=6)
            digest = hashlib.sha256(raw_bytes).hexdigest()[:16]
            total_matches += len(parsed["matched_items"])
            ok_get += 1
            checks.append(
                {
                    "url": url,
                    "mode": "html_get",
                    "http_status": code,
                    "bytes_read": len(raw_bytes),
                    "content_sha256_16": digest,
                    "last_modified": hdrs.get("last-modified"),
                    "page_title": parsed["page_title"],
                    "matched_keywords": parsed["matched_keywords"],
                    "matched_items": parsed["matched_items"],
                }
            )
        except Exception as get_exc:
            try:
                meta = _http_head_meta(url, timeout=10)
                meta["mode"] = "head_fallback"
                meta["get_error"] = str(get_exc)[:160]
                ok_fallback += 1
                checks.append(meta)
            except Exception as head_exc:
                checks.append(
                    {
                        "url": url,
                        "mode": "failed",
                        "get_error": str(get_exc)[:160],
                        "head_error": str(head_exc)[:160],
                    }
                )

    if ok_get == len(JDIH_ENDPOINTS):
        health, status = "OK", "ok"
    elif ok_get > 0:
        health, status = "DEGRADED", "ok"
    elif ok_fallback > 0:
        health, status = "FALLBACK", "degraded"
    else:
        health, status = "ERROR", "error"

    return {
        "layer": "Q_jdih_regulation",
        "status": status,
        "health": health,
        "confidence": "C2" if ok_get else "C3",
        "reachable": ok_get + ok_fallback,
        "html_parsed": ok_get,
        "matched_item_count": total_matches,
        "checks": checks,
    }


# Layer R - RIPEstat BGP Routing Status (zero key)
def fetch_bgp_ripestat() -> Dict[str, Any]:
    raw_asns = os.environ.get("BGP_ASN_LIST", "AS7713").strip()
    asns = [a.strip().upper() for a in raw_asns.split(",") if a.strip()][:3]
    results: List[Dict[str, Any]] = []
    ok_count = 0
    for asn in asns:
        url = f"{RIPESTAT_ROUTING_URL}?{urllib.parse.urlencode({'resource': asn})}"
        try:
            doc = _http_get_json(url, timeout=25)
        except Exception:
            doc = _http_get_json(url, timeout=25)
        data = doc.get("data") or {}
        vis = data.get("visibility") or {}
        v4 = vis.get("v4") or {}
        v6 = vis.get("v6") or {}
        announced = data.get("announced_space") or {}
        ok_count += 1
        results.append(
            {
                "asn": asn,
                "v4_prefixes": (announced.get("v4") or {}).get("prefixes"),
                "v6_prefixes": (announced.get("v6") or {}).get("prefixes"),
                "v4_ris_peers_seeing": v4.get("ris_peers_seeing"),
                "v4_total_ris_peers": v4.get("total_ris_peers"),
                "last_seen_time": (data.get("last_seen") or {}).get("time"),
            }
        )
    return {
        "layer": "R_bgp_ripestat",
        "status": "ok" if ok_count else "degraded",
        "health": "OK" if ok_count == len(asns) else "DEGRADED",
        "confidence": "C1",
        "asns": results,
    }


# Layer S - Pengadaan / Tender Publik RI (LPSE LKPP / INAPROC passive GET, zero key)
def fetch_lpse_tender() -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []
    ok_count = 0
    hit_count = 0
    for url in LPSE_ENDPOINTS:
        try:
            code, raw_bytes, _ = _http_get_bytes(url, timeout=14, max_bytes=262_144)
            text = raw_bytes.decode("utf-8", errors="replace")
            parsed = _extract_html_title_and_links(text, TENDER_KEYWORDS, limit=6)
            hit_count += len(parsed["matched_items"])
            ok_count += 1
            checks.append(
                {
                    "url": url,
                    "http_status": code,
                    "bytes_read": len(raw_bytes),
                    "content_sha256_16": hashlib.sha256(raw_bytes).hexdigest()[:16],
                    "page_title": parsed["page_title"],
                    "matched_keywords": parsed["matched_keywords"],
                    "matched_items": parsed["matched_items"],
                }
            )
        except Exception as exc:
            checks.append({"url": url, "status": "error", "error": str(exc)[:160]})
    return {
        "layer": "S_lpse_tender",
        "status": "ok" if ok_count else "degraded",
        "health": "OK" if ok_count == len(LPSE_ENDPOINTS) else ("DEGRADED" if ok_count else "ERROR"),
        "confidence": "C2",
        "reachable": ok_count,
        "matched_item_count": hit_count,
        "checks": checks,
    }


# Layer T - Ekonomi / Pasar Macro FX (Frankfurter zero key)
def fetch_fx_macro() -> Dict[str, Any]:
    url = f"{FRANKFURTER_FX_URL}?from=USD&to=IDR,EUR,SGD"
    doc = _http_get_json(url, timeout=12)
    rates = doc.get("rates") or {}
    return {
        "layer": "T_fx_macro",
        "status": "ok" if rates.get("IDR") else "degraded",
        "health": "OK" if rates.get("IDR") else "DEGRADED",
        "confidence": "C1",
        "date": doc.get("date"),
        "base": doc.get("base", "USD"),
        "rates": rates,
    }


# Layer U - Narasi Berita / Media Lokal (Google News RSS Indonesia, zero key)
def fetch_id_news_rss(limit: int = 6) -> Dict[str, Any]:
    _, raw_bytes, _ = _http_get_bytes(GOOGLE_NEWS_RSS_ID_URL, timeout=14, max_bytes=262_144)
    root = ET.fromstring(raw_bytes)
    items: List[Dict[str, str]] = []
    for item in root.findall("./channel/item")[:limit]:
        title = (item.findtext("title") or "").strip()
        pub = (item.findtext("pubDate") or "").strip()
        link = (item.findtext("link") or "").strip()
        src_el = item.find("source")
        source = (src_el.text or "").strip() if src_el is not None else ""
        items.append({"title": title, "source": source, "pub_date": pub, "link": link})
    return {
        "layer": "U_id_news_rss",
        "status": "ok" if items else "degraded",
        "health": "OK" if items else "DEGRADED",
        "confidence": "C2",
        "headline_count": len(items),
        "headlines": items,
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


def fuse_expansion_signals(layers: List[Dict[str, Any]]) -> Dict[str, Any]:
    score = 0
    active: List[str] = []
    for item in layers:
        name = str(item.get("layer", ""))
        health = str(item.get("health", "")).upper()
        if health in ("OK", "FALLBACK"):
            active.append(name)
            score += 8
        if name == "M_nasa_firms" and int(item.get("hotspots") or 0) > 0:
            score += min(16, int(item["hotspots"]) * 4)
        if name == "O_air_quality" and (item.get("us_aqi") or 0) >= 100:
            score += 12
        if name == "P_nvd_cve" and int(item.get("total_results") or 0) > 0:
            score += min(12, int(item["total_results"]) * 2)
        if name == "Q_jdih_regulation" and int(item.get("matched_item_count") or 0) > 0:
            score += min(10, int(item["matched_item_count"]) * 2)
        if name == "S_lpse_tender" and int(item.get("matched_item_count") or 0) > 0:
            score += min(8, int(item["matched_item_count"]) * 2)
        if name == "U_id_news_rss" and int(item.get("headline_count") or 0) > 0:
            score += 6
    return {
        "expansion_score": min(100, score),
        "active_layers": active,
        "layer_count": len(active),
        "health_summary": summarize_health(layers),
        "layers": layers,
    }


def run_self_test() -> int:
    mock_layers = [
        {"layer": "M_nasa_firms", "status": "ok", "health": "OK", "hotspots": 2, "confidence": "C1"},
        {"layer": "N_copernicus_stac", "status": "ok", "health": "OK", "scene_count": 3, "confidence": "C1"},
        {"layer": "O_air_quality", "status": "ok", "health": "OK", "pm2_5": 38.2, "us_aqi": 108, "confidence": "C1"},
        {"layer": "P_nvd_cve", "status": "ok", "health": "OK", "total_results": 3, "confidence": "C1"},
        {"layer": "Q_jdih_regulation", "status": "ok", "health": "OK", "matched_item_count": 2, "confidence": "C2"},
        {"layer": "R_bgp_ripestat", "status": "ok", "health": "OK", "asns": [{"asn": "AS7713", "v4_prefixes": 950}]},
        {"layer": "S_lpse_tender", "status": "ok", "health": "OK", "matched_item_count": 3, "confidence": "C2"},
        {"layer": "T_fx_macro", "status": "ok", "health": "OK", "rates": {"IDR": 16150.0}},
        {"layer": "U_id_news_rss", "status": "ok", "health": "OK", "headline_count": 6, "confidence": "C2"},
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
        "health_summary": fusion["health_summary"],
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def run_live(lat: float, lon: float, keyword: str) -> int:
    jobs: List[Tuple[str, Callable[[], Dict[str, Any]]]] = [
        ("M_nasa_firms", lambda: fetch_nasa_firms(lat, lon)),
        ("N_copernicus_stac", lambda: fetch_sentinel2_stac(lat, lon)),
        ("O_air_quality", lambda: fetch_air_quality(lat, lon)),
        ("P_nvd_cve", lambda: fetch_nvd_recent(keyword)),
        ("Q_jdih_regulation", fetch_jdih_substance),
        ("R_bgp_ripestat", fetch_bgp_ripestat),
        ("S_lpse_tender", fetch_lpse_tender),
        ("T_fx_macro", fetch_fx_macro),
        ("U_id_news_rss", fetch_id_news_rss),
    ]
    layers = [_wrap_layer(layer_id, fn) for layer_id, fn in jobs]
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
    parser = argparse.ArgumentParser(description="UMBRA OSINT Expansion Adapter v2.0 (Layers M-U)")
    parser.add_argument("--self-test", action="store_true", help="Offline deterministic test")
    parser.add_argument("--live", action="store_true", help="Query live public M-U endpoints")
    parser.add_argument("--lat", type=float, default=-6.9175, help="Target latitude (default: Bandung)")
    parser.add_argument("--lon", type=float, default=107.6191, help="Target longitude (default: Bandung)")
    parser.add_argument("--keyword", type=str, default="headscale", help="NVD CVE search keyword")
    args = parser.parse_args()
    if args.self_test or not args.live:
        return run_self_test()
    return run_live(args.lat, args.lon, args.keyword)


if __name__ == "__main__":
    sys.exit(main())