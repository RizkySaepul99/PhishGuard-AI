# PhishGuard AI (Kelompok 14 / Kelas 4B-TNK)

Paket program, server simulasi lokal, dan suite uji otomatis untuk proyek **Keamanan Data dan Jaringan Telekomunikasi** yang disusun selaras dengan proposal final Kelompok 14.

## 1. Instalasi Lingkungan (Di Laptop Lokal)

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux / macOS:
source .venv/bin/activate

pip install -r requirements.txt
playwright install chromium
```

Simpan output versi aktual untuk memperbarui **TABEL II** pada artikel akhir:
```bash
python --version
pip freeze > reports/actual_versions.txt
```

## 2. Pelatihan Model Baseline Random Forest & Evaluasi (U08)

1. Unduh dataset **UCI PhiUSIIL Phishing URL** (235.795 URL) dari repositori UCI dan simpan ke `data/PhiUSIIL_Phishing_URL_Dataset.csv`.
2. Jalankan pelatihan (hanya memakai kolom `URL` dan `label`, deduplikasi, serta *domain-based split*):
```bash
python -m src.train_rf --data data/PhiUSIIL_Phishing_URL_Dataset.csv --out models
```
3. Jalankan evaluasi pada data uji terpisah untuk menghasilkan `reports/u08_model_evaluation.json` dan grafik `reports/u08_confusion_matrix.png`:
```bash
python -m src.evaluate --model models/rf_phishguard.joblib --test-csv models/phiusiil_test_split.csv --out reports
```

## 3. Menjalankan Demo Lokal (2 Terminal)

Terminal 1 (Server Simulasi Lokal Flask di `127.0.0.1:5050`):
```bash
python sim_server/app.py
```

Terminal 2 (Dashboard Streamlit PhishGuard AI):
```bash
streamlit run app.py
```

## 4. Menjalankan Suite Uji Otomatis (U01 sampai U09)

```bash
python -m unittest discover -s tests -v
```

## 5. Bahan Bukti yang Dihasilkan untuk Laporan & Artikel Akhir

- `reports/actual_versions.txt` -> Bukti versi aktual lingkungan untuk mengganti *Versi Rencana* pada TABEL II.
- `reports/u08_model_evaluation.json` & `reports/u08_confusion_matrix.png` -> Bukti metrik evaluasi model (Precision, Recall phishing vs sasaran 95%, F1-score, FPR, Confusion Matrix) untuk Bab VI.
- `logs/audit_events.jsonl` -> Bukti log urutan peringatan sebelum navigasi (U02), pembatalan (U05), rekap permintaan eksternal dicoba/diblokir/lolos = 0 (U06), dan sanitasi query sensitif (U09) untuk Bab VI dan Lampiran.
