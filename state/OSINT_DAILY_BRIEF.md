# UMBRA OSINT Brief v2.9 — 2026-12-28T15:29Z

- **Coverage:** **14/28 (50.0%)**
- **Master Score:** **91/100 (CRITICAL)** | **Instruments (V-AA):** **56/100**
- **Health Breakdown:** `OK=14 | DEGRADED=8 | NO_KEY=2 | FALLBACK=0 | ERROR=4`

## Tier-1 Global Instruments Telemetry (Layers V-AA)
- **Shodan InternetDB (`1.1.1.1`):** `OK`, ports `6` (`[53, 80, 443, 2082, 2083, 8080]`), vulns `0`
- **GreyNoise Community:** `ERROR`, classification `None`, noise `None`, riot `None` (None)
- **RIPE Atlas Probes (`ID`):** `OK`, connected probes **`127`**
- **CelesTrak GP/TLE (Stations):** `OK`, active objects **`17`**
- **NOAA SWPC Space Weather:** `ERROR`, Kp Index **`None`** (`None`)
- **NASA EONET v3 Global Events:** `OK`, open events **`8`**
  - [Severe Storms] Tropical Cyclone 08P
  - [Wildfires] Prescribed Fire Rx Newton 0510, Newton, Texas
  - [Wildfires] Prescribed Fire TPR Texas Point RX, Jefferson, Texas
  - [Wildfires] Prescribed Fire TXBRR-HFR-FY26-RX-Austin Bayou, Brazoria, Texas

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
