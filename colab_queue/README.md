# UMBRA Zero-OAuth GitHub -> Colab Queue

Jalur satu arah tanpa token Google Drive di GitHub:
- `scripts/`: skrip publik non-sensitif yang diverifikasi dengan `sha256`.
- `inbox/`: job JSON yang ditarik oleh `umbra_colab_worker.ipynb` saat sesi GPU dibuka.
- Hasil disimpan ke Google Drive `UMBRA_COLAB_QUEUE/done/res_<job_id>.json`.
- **Batas Keamanan:** hanya data/skrip publik & non-rahasia.
