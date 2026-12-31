# UMBRA OSINT v3.0 Autonomous Fusion Brief — 2026-12-31T12:55Z

- **Coverage:** **16/28 (57.1%)**
- **Master Score:** **100/100 (CRITICAL)** | **Satori Regime:** **WATCH (P24h=0.67)**
- **Health Breakdown:** `OK=16 | DEGRADED=7 | NO_KEY=2 | FALLBACK=0 | ERROR=3`

## umbra-blindspot (4 temuan)
- **[HIGH] semantic_contradiction:** Keterkaitan semantik primer vs media lokal sangat rendah (cosine=0.0).
- **[HIGH] chronic_endpoint_outage:** Gangguan kronis (>=3 siklus berturut-turut): B_wayback_cdx, E_osv_dev, F_openalex, J_open_meteo, K_osm_overpass, L_opensky, Q_jdih_regulation, S_lpse_tender.
- **[LOW] transient_degradation:** Gangguan sesaat (1-2 siklus): R_bgp_ripestat, AA_nasa_eonet.
- **[CRITICAL] high_risk_with_blind_sensors:** Master score 100/100 saat sensor G_threatfox, M_nasa_firms tanpa API key.

## umbra-satori (Rolling Time-Series)
- Samples: `35` | Avg Score: `None` | Delta: `None` | P(eskalasi 24j): **`0.67`**

## umbra-maps (23 titik terlacak)
- `Primary Target` → nearest `Bandung_HQ` (`0.0 km`, **NEAR**)
- `M5.1 248 km ESE of Biak, Indonesia` → nearest `Surabaya_Node` (`2862.4 km`, **GLOBAL**)
- `M4.7 23 km ESE of Flor de Cacao, Mexico` → nearest `Surabaya_Node` (`17329.2 km`, **GLOBAL**)
- `M4.6 15 km SSW of Methóni, Greece` → nearest `Prabumulih_ATCS` (`9578.6 km`, **GLOBAL**)
- `M6 144 km S of Boyolangu, Indonesia` → nearest `Surabaya_Node` (`261.1 km`, **REGIONAL**)

## Status Kesehatan 28 Endpoint
| Layer | Group | Health | Catatan |
| :--- | :--- | :--- | :--- |
| `GH_collector` | cyber | **OK** | - |
| `A_crt_sh` | cyber | **OK** | - |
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
| `W_greynoise_community` | instrument | **OK** | IP not observed as noise (HTTP 404 normal) |
| `X_ripe_atlas` | instrument | **OK** | - |
| `Y_celestrak_tle` | instrument | **OK** | - |
| `Z_noaa_swpc` | instrument | **OK** | - |
| `AA_nasa_eonet` | instrument | **ERROR** | <urlopen error _ssl.c:994: The handshake operation timed out> |
