# UMBRA OSINT v3.0 Autonomous Fusion Brief — 2026-12-28T15:42Z

- **Coverage:** **14/28 (50.0%)**
- **Master Score:** **91/100 (CRITICAL)** | **Satori Regime:** **ELEVATED (P24h=0.72)**
- **Health Breakdown:** `OK=14 | DEGRADED=8 | NO_KEY=2 | FALLBACK=0 | ERROR=4`

## umbra-blindspot (3 temuan)
- **[HIGH] coverage_gap:** Hanya 50.0% endpoint aktif (8 degraded, 4 error, 2 no-key).
- **[CRITICAL] high_risk_with_blind_sensors:** Master score 91/100 saat sensor G_threatfox, M_nasa_firms belum memiliki API key.
- **[MEDIUM] geo_runner_asymmetry:** Endpoint infrastruktur/portal RI gagal dari runner AS (kemungkinan latency atau geo-filtering).

## umbra-satori (Rolling Time-Series)
- Samples: `1` | Avg Score: `91.0` | Delta: `0.0` | P(eskalasi 24j): **`0.72`**

## umbra-maps (1 titik terlacak)
- `Primary Target` → nearest `Bandung_HQ` (`0.0 km`, **NEAR**)

## Status Kesehatan 28 Endpoint
| Layer | Group | Health | Catatan |
| :--- | :--- | :--- | :--- |
| `GH_collector` | cyber | **OK** | - |
| `A_crt_sh` | cyber | **DEGRADED** | tidak aktif di output |
| `B_wayback_cdx` | cyber | **DEGRADED** | HTTP/timeout di siklus ini |
| `C_cisa_kev` | cyber | **OK** | - |
| `D_arxiv_precedence` | cyber | **OK** | - |
| `E_osv_dev` | cyber | **DEGRADED** | tidak aktif di output |
| `F_openalex` | cyber | **DEGRADED** | tidak aktif di output |
| `G_threatfox` | cyber | **NO_KEY** | ABUSECH_AUTH_KEY belum diisi |
| `H_bmkg_seismic` | geoint | **OK** | - |
| `I_usgs_seismic` | geoint | **OK** | - |
| `J_open_meteo` | geoint | **DEGRADED** | tidak aktif di output |
| `K_osm_overpass` | geoint | **DEGRADED** | tidak aktif di output |
| `L_opensky` | geoint | **DEGRADED** | tidak aktif di output |
| `M_nasa_firms` | expansion | **NO_KEY** | NASA_FIRMS_MAP_KEY belum diisi di environment / GitHub Secrets. |
| `N_copernicus_stac` | expansion | **OK** | - |
| `O_air_quality` | expansion | **OK** | - |
| `P_nvd_cve` | expansion | **OK** | tanpa NVD_API_KEY (rate-limited) |
| `Q_jdih_regulation` | expansion | **DEGRADED** | - |
| `R_bgp_ripestat` | expansion | **ERROR** | The read operation timed out |
| `S_lpse_tender` | expansion | **ERROR** | - |
| `T_fx_macro` | expansion | **OK** | - |
| `U_id_news_rss` | expansion | **OK** | - |
| `V_shodan_internetdb` | instrument | **OK** | - |
| `W_greynoise_community` | instrument | **ERROR** | HTTP Error 404: Not Found |
| `X_ripe_atlas` | instrument | **OK** | - |
| `Y_celestrak_tle` | instrument | **OK** | - |
| `Z_noaa_swpc` | instrument | **ERROR** | 0 |
| `AA_nasa_eonet` | instrument | **OK** | - |
