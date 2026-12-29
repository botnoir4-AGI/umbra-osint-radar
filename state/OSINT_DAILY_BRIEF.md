# UMBRA OSINT v3.0 Autonomous Fusion Brief — 2026-12-29T01:00Z

- **Coverage:** **13/28 (46.4%)**
- **Master Score:** **91/100 (CRITICAL)** | **Satori Regime:** **ELEVATED (P24h=0.72)**
- **Health Breakdown:** `OK=13 | DEGRADED=8 | NO_KEY=2 | FALLBACK=0 | ERROR=5`

## umbra-blindspot (4 temuan)
- **[HIGH] semantic_contradiction:** Keterkaitan semantik primer vs media lokal sangat rendah (cosine=0.0).
- **[HIGH] chronic_endpoint_outage:** Gangguan kronis (>=3 siklus berturut-turut): A_crt_sh, B_wayback_cdx, E_osv_dev, F_openalex, J_open_meteo, K_osm_overpass, L_opensky, Q_jdih_regulation, R_bgp_ripestat, S_lpse_tender, W_greynoise_community, Z_noaa_swpc.
- **[LOW] transient_degradation:** Gangguan sesaat (1-2 siklus): Y_celestrak_tle.
- **[CRITICAL] high_risk_with_blind_sensors:** Master score 91/100 saat sensor G_threatfox, M_nasa_firms tanpa API key.

## umbra-satori (Rolling Time-Series)
- Samples: `8` | Avg Score: `None` | Delta: `None` | P(eskalasi 24j): **`0.72`**

## umbra-maps (25 titik terlacak)
- `Primary Target` → nearest `Bandung_HQ` (`0.0 km`, **NEAR**)
- `Tropical Cyclone 08P` → nearest `Surabaya_Node` (`10681.5 km`, **GLOBAL**)
- `Prescribed Fire Rx Newton 0510, Newton, Texas` → nearest `Surabaya_Node` (`16188.5 km`, **GLOBAL**)
- `Prescribed Fire TPR Texas Point RX, Jefferson, Texas` → nearest `Surabaya_Node` (`16273.9 km`, **GLOBAL**)
- `Prescribed Fire TXBRR-HFR-FY26-RX-Austin Bayou, Brazoria, Texas` → nearest `Surabaya_Node` (`16194.3 km`, **GLOBAL**)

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
| `Y_celestrak_tle` | instrument | **ERROR** | The read operation timed out |
| `Z_noaa_swpc` | instrument | **ERROR** | 0 |
| `AA_nasa_eonet` | instrument | **OK** | - |
