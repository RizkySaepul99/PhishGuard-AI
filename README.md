&lt;div align=&quot;center&quot;&gt;

# PhishGuard AI

**Deteksi URL Phishing Berbasis Teks (Zero Public Request) dengan Isolasi Browser Lokal Playwright**







Proyek Mata Kuliah **Keamanan Data dan Jaringan Telekomunikasi**
Program Studi D4 Teknik Telekomunikasi, Politeknik Negeri Bandung (POLBAN)

**Pengembang:** Muhammad Rizky Saepul Putra (NIM `231344055`, Kelas `4B-TNK`, Kelompok 14)

&lt;/div&gt;

## Gambaran Arsitektur Sistem

PhishGuard AI memisahkan tahap inspeksi URL dari navigasi browser. Tahap awal berjalan murni sebagai analisis teks URL (**0 permintaan jaringan keluar**), sedangkan simulasi halaman web dijalankan di dalam Chromium lokal yang dikunci ketat ke `127.0.0.1:5050` melalui interceptor Playwright.

```mermaid
flowchart LR
    U["1. Input URL (Streamlit UI)"] --> P["2. URL Parser (Validasi HTTP/HTTPS + 12 Fitur Leksikal)"]
    P -->|"0 Request Publik"| M["3. Model Random Forest (200 Pohon)"]
    M -->|"Model Rusak / Hilang"| FC["Mode Fail-Closed (Tombol Navigasi Dikunci)"]
    M -->|"Skor Phishing + Verified Domains"| L["4. Audit Logger (Sensor Token -> REDACTED)"]
    L -->|"User Pilih Simulasi"| B["5. Playwright Browser Guard (Whitelist 127.0.0.1:5050)"]
    B -->|"Izinkan Lokal"| F["Flask Sim Server (/resmi, /phishing-tiruan, /uji-eksternal)"]
    B -.->|"Blokir Eksternal (route.abort / HTTP 403)"| X["Situs & Aset Eksternal (18/18 Diblokir)"]
```

## Preview Sistem & Bukti Pengujian

Seluruh tangkapan layar berikut diambil langsung dari eksekusi lokal sistem (`reports/`):

&lt;table align=&quot;center&quot;&gt;
  &lt;tr&gt;
    &lt;td align=&quot;center&quot; width=&quot;50%&quot;&gt;
      &lt;img src=&quot;reports/ss_local_resmi.png&quot; alt=&quot;Simulasi Halaman Lokal Resmi&quot; width=&quot;100%&quot; /&gt;
      &lt;br /&gt;
      &lt;b&gt;Simulasi Halaman Lokal (/resmi)&lt;/b&gt;
      &lt;br /&gt;
      &lt;sub&gt;Halaman /resmi dan /phishing-tiruan dibuat identik secara visual untuk menunjukkan pentingnya inspeksi URL.&lt;/sub&gt;
    &lt;/td&gt;
    &lt;td align=&quot;center&quot; width=&quot;50%&quot;&gt;
      &lt;img src=&quot;reports/ss_local_u06_uji_eksternal.png&quot; alt=&quot;Bukti Isolasi Playwright U06&quot; width=&quot;100%&quot; /&gt;
      &lt;br /&gt;
      &lt;b&gt;Isolasi Jaringan Playwright (U06)&lt;/b&gt;
      &lt;br /&gt;
      &lt;sub&gt;Aset eksternal pada halaman /uji-eksternal gagal dimuat karena langsung dicegat route.abort().&lt;/sub&gt;
    &lt;/td&gt;
  &lt;/tr&gt;
&lt;/table&gt;

&lt;div align=&quot;center&quot;&gt;
  &lt;img src=&quot;reports/u08_confusion_matrix.png&quot; alt=&quot;Confusion Matrix Random Forest U08&quot; width=&quot;640&quot; /&gt;
  &lt;br /&gt;
  &lt;b&gt;Confusion Matrix Evaluasi Random Forest (U08, 44.119 Data Uji UCI PhiUSIIL)&lt;/b&gt;
&lt;/div&gt;

## Kontrol Keamanan Utama (NIST SP 800-30 Rev. 1)

| Kode Risiko | Ancaman Utama | Skor Inheren | Kontrol Implementasi | Skenario Uji |
| :--- | :--- | :---: | :--- | :---: |
| **R1** | False negative meloloskan URL phishing | 20 / 25 | Target Recall `>= 95%` + catatan bukan jaminan aman mutlak | U02, U03, U08 |
| **R2** | Browser mengakses situs atau aset publik | 15 / 25 | Whitelist lokal `127.0.0.1:5050` + `route.abort()` + tolak redirect `HTTP 403` | U06 |
| **R3** | Model gagal dimuat lalu akses terbuka | 12 / 25 | Kebijakan **Fail-Closed** (kunci seluruh tombol navigasi) | U04 |
| **R4** | Rekomendasi menebak URL salah ketik | 12 / 25 | Daftar kurasi terpisah `data/verified_domains.json` | U07 |
| **R5** | Kebocoran token, OTP, atau password di log | 12 / 25 | Sanitasi query string otomatis menjadi `[REDACTED]` | U09 |

## Hasil Evaluasi Terverifikasi

### 1. Performa Model Random Forest (U08, Dataset UCI PhiUSIIL)

Dataset **UCI PhiUSIIL Phishing URL** (`235.795` URL awal, `235.370` setelah deduplikasi) dibagi berdasarkan nama domain menggunakan `GroupShuffleSplit` (`191.251` data latih dan `44.119` data uji) untuk mencegah kebocoran data antar domain.

| Metrik | Nilai Terukur | Detail |
| :--- | :---: | :--- |
| **Recall Phishing** | **99,06%** | Melampaui target minimum `>= 95%` (`TP = 16.897`, `FN = 161`) |
| **Precision** | **99,76%** | Sangat sedikit alarm palsu internal (`FP = 40`) |
| **F1-Score** | **99,41%** | Keseimbangan presisi dan recall |
| **Internal FPR** | **0,15%** | `TN = 27.021` pada domain uji terpisah |
| **Accuracy** | **99,54%** | Pada 44.119 URL uji terpisah |

Fitur leksikal paling dominan: `is_https` (**41,67%**), `path_length` (**28,01%**), `digit_count` (**11,09%**), dan `url_length` (**8,21%**).

### 2. Uji Generalisasi 40 URL Resmi Indonesia (0 Request Publik)

Pengujian murni berbasis teks pada 40 URL resmi Indonesia (`10` `.ac.id`, `10` `.go.id`, `10` `.co.id`, dan `10` `.com/.id`) mencatat **32 True Negative**, **8 False Positive**, dan **External FPR 20,0%**. Seluruh 8 kasus salah deteksi terjadi pada URL dengan path tambahan atau subdomain tanpa awalan `www.` (termasuk `oss.go.id`, `bri.co.id`, dan `shopee.co.id`), sedangkan 32/32 domain berawalan `www.` dikenali akurat (`0,0%` sampai `1,4%`).

### 3. Matriks Isolasi Jaringan Playwright (U06, 3 Putaran Lokal)

| Jenis Permintaan | Tanpa Pengaman | Dengan Playwright | Mekanisme Blokir |
| :--- | :---: | :---: | :--- |
| Gambar (`<img>`) | 3 / 3 lolos | **3 / 3 diblokir** | `route.abort()` |
| Skrip (`<script>`) | 3 / 3 lolos | **3 / 3 diblokir** | `route.abort()` |
| Fetch / XHR | 6 / 6 lolos | **6 / 6 diblokir** | `route.abort()` |
| Iframe (`<iframe>`) | 3 / 3 lolos | **3 / 3 diblokir** | `route.abort()` |
| Redirect HTTP 302 | 3 / 3 lolos | **3 / 3 ditolak** | `max_redirects=0` (`HTTP 403`) |
| **Total** | **18 / 18 lolos** | **18 / 18 diblokir (100%)** | **0 permintaan lolos** |

### 4. Suite Unit Test Otomatis (10/10 OK)

Seluruh **10 fungsi uji** pada `tests/test_scenarios.py` (mencakup 9 kode skenario `U01` sampai `U09`, dengan 2 fungsi uji terpisah untuk `U06`) berstatus **OK** dalam `0,030s` sampai `0,038s`. Pengujian memisahkan secara transparan antara pengujian alur menggunakan mock (`U01` sampai `U05`, `U07`, `U09`), evaluasi performa dengan model Random Forest asli (`U08` dan 40 URL Indonesia), serta isolasi Playwright lokal asli (`U06`).

## Struktur Repositori

```text
phishguard_ai/
├── app.py                        # Antarmuka utama Streamlit (Dashboard PhishGuard AI)
├── sim_server/
│   └── app.py                    # Server simulasi lokal Flask (127.0.0.1:5050)
├── src/
│   ├── url_parser.py             # Validasi skema HTTP/HTTPS & ekstraksi 12 fitur leksikal
│   ├── train_rf.py               # Pelatihan Random Forest (domain-based GroupShuffleSplit)
│   ├── evaluate.py               # Evaluasi metrik U08 & generator confusion matrix
│   ├── decision_engine.py        # Logika keputusan, fail-closed (U04), & verified domains (U07)
│   ├── browser_guard.py          # Interceptor Playwright whitelist lokal & blokir eksternal (U06)
│   └── audit_logger.py           # Pencatatan audit JSONL & sensor data sensitif [REDACTED] (U09)
├── data/
│   └── verified_domains.json     # Daftar kurasi domain resmi terverifikasi
├── tests/
│   └── test_scenarios.py         # Suite 10 unit test otomatis (U01 sampai U09)
├── reports/                      # Bukti evaluasi JSON, tangkapan layar lokal, & confusion matrix
├── eval_external_id_urls.py      # Skrip evaluasi teks-only pada 40 URL resmi Indonesia
├── run_local_all.py              # Utilitas pembantu menjalankan alur pengujian lokal
└── requirements.txt              # Daftar dependensi Python
```

## Cara Menjalankan di Laptop Lokal

### 1. Instalasi Lingkungan

```bash
python -m venv .venv

# Windows (PowerShell)
.venv\Scripts\Activate.ps1

# Linux / macOS
source .venv/bin/activate

pip install -r requirements.txt
playwright install chromium
```

### 2. Pelatihan & Evaluasi Model (Opsional)

Unduh dataset **UCI PhiUSIIL Phishing URL** dan simpan di `data/PhiUSIIL_Phishing_URL_Dataset.csv`, lalu jalankan:

```bash
python -m src.train_rf --data data/PhiUSIIL_Phishing_URL_Dataset.csv --out models
python -m src.evaluate --model models/rf_phishguard.joblib --test-csv models/phiusiil_test_split.csv --out reports
```

### 3. Menjalankan Demo Lokal (2 Terminal)

Terminal 1 (Server Simulasi Lokal Flask di `127.0.0.1:5050`):

```bash
python sim_server/app.py
```

Terminal 2 (Dashboard Streamlit PhishGuard AI):

```bash
streamlit run app.py
```

### 4. Menjalankan Suite Unit Test Otomatis

```bash
python -m unittest discover -s tests -v
```

## Batasan Prototipe

1. Status **Tidak Terindikasi Phishing** merupakan indikasi awal berdasarkan fitur teks URL dan bukan jaminan aman mutlak.
2. Risk register berbasis NIST SP 800-30 Rev. 1 pada tahap ini mengevaluasi *inherent risk* (risiko inheren), sedangkan *residual risk* belum dikuantifikasi.
3. Model belum dikalibrasi ulang dengan korpus URL lokal Indonesia sehingga masih menghasilkan external FPR 20,0% pada pola URL tanpa `www.` atau dengan path tambahan.