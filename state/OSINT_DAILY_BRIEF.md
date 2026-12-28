# UMBRA OSINT Brief v2.8 — 2026-12-28T15:21Z

- **Status:** `PARTIAL` | **Coverage:** **10/22 (45.5%)**
- **Master Score:** **91/100 (CRITICAL)** | **Expansion (M-U):** **72/100**
- **Health Breakdown:** `OK=10 | DEGRADED=8 | NO_KEY=2 | FALLBACK=0 | ERROR=2`
- **Vault Chain Valid:** `True` (rows: `6`)

## Status Kesehatan 22 Endpoint (Anti Silent-Degradation)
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

## Sinyal Domain Baru (Layers Q-U)
- **Layer Q (JDIH RI):** `DEGRADED`, HTML parsed `1`, keyword hits `6`
- **Layer S (LPSE/INAPROC):** `ERROR`, reachable `0`, matched items `0`
- **Layer T (Macro FX USD):** `IDR=18448`, `EUR=0.93659`, `SGD=1.3011` (2026-12-28)
- **Layer U (Media Lokal RSS — 6 judul terbaru):**
  - Prediksi AI 2027: Sasaran Serangan Siber dan Profesi yang Digantikan - CNBC Indonesia (CNBC Indonesia)
  - Mengapa Indonesia Butuh Pusat Data Sendiri? Apakah Data Center Jamin Kedaulatan Digital? - TIMES Indonesia (TIMES Indonesia)
  - Waspada Agen AI & Modus Menyamar Jadi Staf TI: 7 Tips Jaga Keamanan Siber Jelang 2027 - The Econopost (The Econopost)
  - Komdigi Kaji Aturan Pusat Data dan Jaringan Kabel Laut - Peradaban.id (Peradaban.id)

## Counter-Hypothesis Seed
- **H1 (Utama):** Cross-domain convergence indicates a real structural shift affecting monitored assets.
- **H2 (Tandingan):** Coincidental timing across independent public feeds (seasonal/routine releases or benign background activity).
- **Uji Pembeda:** Re-poll identical targets on next scheduled cycle; downgrade if delta clears or remains single-layer.

## Error API Orchestrator (3)
- `A_ct_logs` / `headscale.net`: HTTP Error 502: Bad Gateway
- `A_ct_logs` / `tailscale.com`: HTTP Error 502: Bad Gateway
- `B_wayback_drift` / `headscale.net/stable/`: HTTP Error 503: Service Unavailable
