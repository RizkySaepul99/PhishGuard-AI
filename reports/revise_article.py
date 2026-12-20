from docx import Document
from docx.shared import Pt
from pathlib import Path
from copy import deepcopy
import re
src=Path(r'C:/Users/Eizkt/Downloads/PhishGuard_K14_Artikel_Akhir.docx')
out=src.with_name('PhishGuard_K14_Artikel_Revisi.docx')
doc=Document(src)
def replace_para(p, old, new):
    if old in p.text:
        full=p.text.replace(old,new)
        if p.runs:
            p.runs[0].text=full
            for r in p.runs[1:]: r.text=''
        else: p.add_run(full)
def replace_cell(cell,old,new):
    for p in cell.paragraphs: replace_para(p,old,new)
# Claim correction: user interface tests use controlled mock; U08 uses real trained model.
repls={
"Seluruh skenario keamanan U01 sampai U09 terpenuhi dengan nol permintaan eksternal lolos dan nol kebocoran token sensitif pada log audit. Prototipe ini membuktikan kelayakan pencegahan dini berbasis teks URL dan isolasi browser lokal sebagai lapisan perlindungan awal sebelum pengguna membuka tautan mencurigakan.":"Pengujian fungsional U01–U05, U07, dan U09 menggunakan keluaran detektor terkendali (mock), sedangkan U08 memakai model Random Forest terlatih. Uji isolasi U06 pada endpoint lokal terkontrol memblokir seluruh 18 permintaan tidak diizinkan, termasuk tiga pengalihan HTTP 302; tidak ada endpoint probe yang menerima permintaan. Hasil ini menunjukkan potensi prototipe sebagai lapisan peringatan awal, bukan bukti perlindungan operasional terhadap seluruh ancaman.",
"Dalam aktivitas tersebut, pengguna sering menerima tautan phishing":"Dalam aktivitas tersebut, pengguna dapat menerima tautan phishing",
"Pada skenario ancaman nyata terhadap pelaku UMKM, serangan umumnya berawal dari pesan yang menyertakan tautan tiruan layanan lokapasar atau perbankan [1], [2].":"Sebagai rekonstruksi skenario ancaman—bukan kronologi insiden tertentu—pelaku dapat mengirim pesan berisi tautan tiruan layanan lokapasar atau perbankan. Survei [1], [2] melaporkan paparan insiden siber, tetapi tidak menetapkan alur serangan tersebut.",
"UCI PhiUSIIL Phishing URL yang memuat 235.795 URL berlabel biner":"UCI PhiUSIIL Phishing URL yang memuat 235.795 baris awal; 235.370 baris tersisa setelah deduplikasi",
"Setelah penghapusan duplikat, dataset dipisahkan 80% untuk pelatihan dan 20% untuk pengujian menggunakan GroupShuffleSplit berdasarkan registered_domain agar domain yang sama tidak muncul bersamaan di data latih dan uji.":"Setelah penghapusan duplikat, 191.251 data digunakan untuk pelatihan dan 44.119 untuk pengujian melalui GroupShuffleSplit berdasarkan registered_domain agar domain yang sama tidak muncul bersamaan di kedua subset. Random Forest memakai n_estimators=200, max_depth=None, min_samples_split=4, class_weight=balanced, dan random_state=42; tidak dilakukan tuning hyperparameter.",
"Setelah kontrol Playwright BrowserContext dengan route.abort() diaktifkan, pengujian langsung pada rute /uji-eksternal mencatat allowed_local_requests = 1, external_requests_attempted = 1, external_requests_blocked = 1, dan external_requests_succeeded = 0.":"Uji U06 membandingkan baseline tanpa route interception dengan konteks Playwright terkontrol, menggunakan server asal dan probe localhost yang terpisah. Tiga siklus memuat gambar, skrip, iframe, fetch/XHR, serta redirect 302. Baseline mengirim 18 permintaan ke probe; kontrol memblokir 18/18 permintaan tak diizinkan, termasuk tiga hop redirect, tanpa request mencapai probe. Tidak ada situs publik diakses.",
"Pada skenario U06, kondisi sebelum kontrol pembatasan aktif (baseline browser standar) membiarkan seluruh permintaan subresource dan redirect keluar menuju domain publik (0% penolakan). ":"",
"ABSTRACT: Small and medium enterprises (SMEs) in Indonesia increasingly rely on digital services and may encounter phishing URLs that imitate legitimate websites. This paper presents PhishGuard AI, a phishing URL detection prototype with pre-navigation warnings in an isolated simulated browser. URLs are inspected as text using structural validation and twelve lexical features, without fetching destination pages. A Random Forest model was trained on the UCI PhiUSIIL dataset after deduplication and domain-based splitting, excluding HTML features. On 44,119 held-out URLs, the model achieved 99.06% phishing recall, 99.76% precision, 99.41% F1-score, 0.15% false positive rate, and 99.54% accuracy. Functional scenarios U01–U05, U07, and U09 used a controlled mock detector; U08 evaluated the trained model. A repeated local-only U06 test blocked 18/18 disallowed requests, including three HTTP 302 redirects, and the probe received no requests. These results demonstrate prototype behavior in controlled tests, not operational protection against all threats.":"ABSTRACT: Small and medium enterprises (SMEs) in Indonesia increasingly rely on digital services and may encounter phishing URLs that imitate legitimate websites. This paper presents PhishGuard AI, a phishing URL detection prototype with pre-navigation warnings in an isolated simulated browser. URLs are inspected strictly as text using structural validation and twelve lexical features, without fetching destination pages. A Random Forest model was trained on the UCI PhiUSIIL dataset after deduplication and domain-based splitting, excluding HTML features to avoid content leakage. The dataset contained 235,795 rows before deduplication and 235,370 afterward; 191,251 were used for training and 44,119 for testing with domain-based separation. The model used 200 trees, unlimited maximum depth, minimum split size 4, balanced class weights, and random seed 42; no hyperparameter tuning was performed. On the held-out test set, it achieved 99.06% phishing recall, 99.76% precision, 99.41% F1-score, 0.15% false positive rate, and 99.54% accuracy. Functional scenarios U01–U05, U07, and U09 used a controlled mock detector, while U08 evaluated the trained model. In a repeated local-only U06 test, 18 of 18 disallowed requests were blocked, including three HTTP 302 redirects; the probe received no requests. The baseline sent 18 requests to the probe. These findings demonstrate behavior under controlled conditions, not operational protection against all threats. External validation on Indonesian legitimate URLs remains future work.",
"Mengacu pada panduan penilaian risiko NIST SP 800-30 Rev. 1 [12], Tabel I menyusun risk register sistem menggunakan skala 1 sampai 5 untuk likelihood (L) dan impact (I), dengan skor risiko sama dengan hasil perkalian L dan I.":"Mengacu pada panduan penilaian risiko NIST SP 800-30 Rev. 1 [12], Tabel I memakai skala ordinal 1–5 untuk likelihood (L) dan impact (I): 1 = sangat rendah, 3 = sedang, 5 = sangat tinggi; skor inheren = L × I. Risiko residual dinilai secara kualitatif setelah kontrol diterapkan, dengan kategori rendah, sedang, atau tinggi.",
"TABEL I":"TABEL I",

"Gambar 2. Persentase penolakan permintaan eksternal sebelum dan sesudah penerapan kontrol Playwright BrowserContext (U06).":"Gambar 2. Perbandingan permintaan yang mencapai probe lokal pada baseline tanpa kontrol dan sesi dengan kontrol Playwright aktif (U06).",
"ABSTRACT: Small and medium enterprises (SMEs) in Indonesia increasingly rely on digital services, exposing users to phishing URLs that impersonate legitimate websites. This paper designs, implements, and evaluates PhishGuard AI, a machine learning based phishing URL detection prototype integrated with pre-navigation user warnings inside an isolated simulated browser. Candidate URLs are inspected strictly as text through structural validation and extraction of twelve lexical features without fetching live destination pages, preventing exposure to active malicious content. A Random Forest baseline model is trained on the UCI PhiUSIIL dataset after duplicate removal and domain-based splitting while excluding HTML content features to avoid data leakage. The browser security layer enforces Playwright BrowserContext isolation with a strict local Flask origin whitelist, outbound request and subresource blocking, a fail-closed policy upon inspection failure, official domain recommendations from a separated verified registry, and sanitized audit logging. Actual evaluation on 44,119 unseen test URLs achieves 99.06% phishing recall (exceeding the 95% design target), 99.76% precision, 99.41% F1-score, 0.15% false positive rate, and 99.54% overall accuracy. All security test scenarios U01 through U09 pass with zero external requests escaping isolation and zero sensitive tokens leaked in audit logs. The prototype demonstrates that text-only URL classification combined with fail-closed local browser isolation provides a practical early warning layer prior to navigation.":"ABSTRACT: Small and medium enterprises (SMEs) in Indonesia increasingly rely on digital services and may encounter phishing URLs that imitate legitimate websites. This paper presents PhishGuard AI, a phishing URL detection prototype with pre-navigation warnings in an isolated simulated browser. URLs are inspected as text using structural validation and twelve lexical features, without fetching destination pages. A Random Forest model was trained on the UCI PhiUSIIL dataset after deduplication and domain-based splitting, excluding HTML features. On 44,119 held-out URLs, the model achieved 99.06% phishing recall, 99.76% precision, 99.41% F1-score, 0.15% false positive rate, and 99.54% accuracy. Functional scenarios U01–U05, U07, and U09 used a controlled mock detector; U08 evaluated the trained model. A repeated local-only U06 test blocked 18/18 disallowed requests, including three HTTP 302 redirects, and the probe received no requests. These results demonstrate prototype behavior in controlled tests, not operational protection against all threats." ,
"Seluruh sembilan fungsi uji otomatis pada suite tests/test_scenarios.py selesai dengan status OK. Pengujian interaktif pada laptop menggunakan server Flask 127.0.0.1:5050 dan Dashboard Streamlit localhost:8501 mengonfirmasi seluruh indikator keamanan pada Tabel III.":"Sepuluh tes otomatis pada suite tests/test_scenarios.py selesai dengan status OK. U01–U05, U07, dan U09 menguji fungsi dengan keluaran detektor terkendali (mock); U08 menghitung kinerja model terlatih. U06 diuji terpisah dengan Playwright Chromium headless pada endpoint localhost terkontrol, bukan sesi interaktif Brave.",
"Gambar 4.":"Gambar 4.",
"Gambar 4. Confusion Matrix hasil evaluasi model Random Forest pada 44.119 URL uji terpisah UCI PhiUSIIL (U08).":"Gambar 3. Confusion Matrix hasil evaluasi model Random Forest pada 44.119 URL uji terpisah UCI PhiUSIIL (U08).",
"Gambar 3. Perbandingan hasil pengujian URL resmi vs phishing tiruan pada Dashboard PhishGuard AI dan tampilan visual Portal Seller UMKM yang identik pada rute lokal /resmi serta /phishing-tiruan.":"Gambar 4. Perbandingan hasil pengujian URL resmi vs phishing tiruan menggunakan detektor terkendali (mock) pada Dashboard PhishGuard AI dan tampilan visual Portal Seller UMKM yang identik pada rute lokal /resmi serta /phishing-tiruan.",
"Ketika tautan https://www.polban.ac.id/akademik diuji menggunakan model Random Forest, sistem memprediksinya sebagai phishing karena pola akhiran domain pendidikan Indonesia (.ac.id) disertai path bertingkat jarang muncul dalam proporsi URL legitimate pada dataset umum.":"Ketika https://www.polban.ac.id/akademik diuji menggunakan model Random Forest, sistem memprediksinya sebagai phishing dengan probabilitas 1,0. Feature importance tertinggi adalah is_https (0,417) dan path_length (0,280); hal ini menunjukkan ketergantungan pada fitur tersebut, tetapi tidak membuktikan penyebab khusus pada akhiran .ac.id. Uji ini merupakan satu contoh di luar dataset, bukan estimasi FPR eksternal.",
"Tugas besar ini berhasil merancang, mengimplementasikan, dan menguji prototipe":"Tugas besar ini merancang, mengimplementasikan, dan menguji prototipe",
"telah terverifikasi pada seluruh skenario U01 sampai U09 dengan nol permintaan eksternal lolos dan nol kebocoran data sensitif.":"diuji melalui skenario U01–U09. Pada U06, uji localhost berulang memblokir 18/18 percobaan tidak diizinkan, termasuk redirect 302, tanpa respons yang mencapai probe. U01–U05, U07, dan U09 menggunakan detektor terkendali (mock); U08 memakai model terlatih.",
}
for p in doc.paragraphs:
    for old,new in repls.items(): replace_para(p,old,new)
# Update table cells without changing table layout.
for t in doc.tables:
    for row in t.rows:
        for c in row.cells:
            for old,new in repls.items(): replace_cell(c,old,new)
# Revise U02/U03/U06 evidence descriptions and label U08 design.
t=doc.tables[2]
for row in t.rows[1:]:
    ident=row.cells[0].text
    if ident=='U02': row.cells[3].text='Detektor terkendali (mock): URL uji phishing konsisten; peringatan sebelum navigasi dan urutan log diverifikasi pada tes otomatis.'
    if ident=='U03': row.cells[3].text='Detektor terkendali (mock): https://www.tokopedia.com, skor mock 0,3%; status bukan jaminan aman dan rute lokal /resmi.'
    if ident=='U06': row.cells[3].text='Uji lokal terkontrol, 3 pengulangan/jenis: 18/18 permintaan tak diizinkan diblokir (gambar 3, skrip 3, fetch/XHR 6, iframe 3, redirect 302 3); 0/18 sukses; probe menerima 0.'
    if ident=='U08': row.cells[3].text='44.119 URL uji model asli; recall 99,06%, precision 99,76%, F1 99,41%, FPR 0,15%, akurasi 99,54%; split berdasarkan domain.'
# Risk table: add false-positive risk and an explicit ordinal residual rating.
risk=doc.tables[0]
risk.rows[0].cells[-1].text='Kontrol dan Risiko Residual'
for row in risk.rows[1:]:
    row.cells[4].text += ' Risiko residual: belum dinilai.'
# Remove stale, incorrect bibliography references from software-version cells.
for row in doc.tables[1].rows:
    row.cells[2].text=re.sub(r'\s*\[(?:5|8|13|14|15)\]','',row.cells[2].text)
# Label dashboard log as a separate historical session; never relabel model output as mock.
log=doc.tables[4]
log.rows[2].cells[0].text='Dashboard lama (model asli; U02/U07/U09)'
log.rows[3].cells[0].text='Dashboard lama (U06 satu percobaan)'
log.rows[4].cells[0].text='Spot-check model asli (konflik; bukan metrik)'
log.rows[5].cells[0].text='Dashboard lama (U04)'
log.rows[6].cells[0].text='Dashboard lama (U03; skor berbeda)'
log.rows[3].cells[4].text += ' Sesi tunggal lama, bukan hasil uji U06 berulang.'
log.rows[4].cells[4].text += ' Hasil model yang sama pada URL ini berbeda dari catatan U03 berikutnya (probabilitas 0,05); penyebab belum diketahui. Jangan gunakan kedua log ini untuk menyimpulkan konsistensi model.'
log.rows[6].cells[4].text += ' Catatan terpisah; hasilnya bertentangan dengan spot-check sebelumnya untuk URL yang sama.'
new=log.add_row()
for c,text in zip(new.cells,['U06 (uji akhir berulang)','2026-12-02','[LOCAL_PROBE_TEST]','LOCAL_SIMULATION','3 siklus; 18/18 diblokir; 0 lolos; probe menerima 0. Baseline: probe menerima image 3, script 3, fetch/XHR 6, iframe 3, redirect-target 3. Hanya endpoint localhost; tanpa akses jaringan publik.']): c.text=text
for c in new.cells:
    for para in c.paragraphs:
        for run in para.runs: run.font.size=Pt(7)
# Clarify appendix evidence scope in its lead paragraph.
for p in doc.paragraphs:
    if p.text.startswith('Lampiran ini menyajikan'):
        replace_para(p,p.text,p.text+' Tabel V menggabungkan cuplikan log dashboard dari sesi 1 Desember 2026—bukan seluruhnya hasil mock dan tidak menggantikan pengujian otomatis. Dua catatan model pada URL POLBAN bertentangan (probabilitas 1,0 dan 0,05); keduanya ditandai dan tidak dipakai sebagai bukti metrik model.')
# Revise table V description from fixed row count to actual contents.
for p in doc.paragraphs:
    if 'enam baris cuplikan log audit tersanitasi' in p.text:
        replace_para(p,'enam baris cuplikan log audit tersanitasi','cuplikan log audit tersanitasi dan ringkasan U06 berulang')
# Add one-off contradictory model output as a limitation, not proof of performance.
for p in doc.paragraphs:
    if 'Uji ini merupakan satu contoh di luar dataset, bukan estimasi FPR eksternal.' in p.text:
        replace_para(p,'Uji ini merupakan satu contoh di luar dataset, bukan estimasi FPR eksternal.','Uji ini merupakan satu contoh di luar dataset, bukan estimasi FPR eksternal. Log dashboard pada sesi berbeda mencatat probabilitas 1,0 dan 0,05 untuk URL yang sama; penyebab perbedaan belum diketahui, sehingga catatan tersebut tidak dipakai sebagai bukti konsistensi model.')
# Align abstract and conclusion with actual evidence scope.
for p in doc.paragraphs:
    if p.text.startswith('INTISARI:'):
        replace_para(p,'pemblokiran seluruh permintaan eksternal dan subresource','pemblokiran permintaan jaringan yang tidak diizinkan dan subresource')
        replace_para(p,'Seluruh pengujian menunjukkan potensi prototipe','Hasil uji terkontrol menunjukkan potensi prototipe')
    if p.text.startswith('ABSTRACT:'):
        replace_para(p,'blocking all external requests and subresources','blocking disallowed network requests and subresources')
# Keep minimum findings; do not describe app log as mock evidence.
# Do not add an unmeasured qualitative-risk row with invented likelihood/impact scores.
risk.rows[0].cells[0].text='Ancaman / Risiko Inheren'
# Explicitly identify qualitative residual categories; retain inherent L x I scores.
for p in doc.paragraphs:
    if 'Tabel I menyusun risk register sistem' in p.text:
        replace_para(p,'Tabel I menyusun risk register sistem menggunakan skala 1 sampai 5 untuk likelihood (L) dan impact (I), dengan skor risiko sama dengan hasil perkalian L dan I.','Tabel I memakai skala ordinal 1–5 untuk likelihood (L) dan impact (I): 1 = sangat rendah, 3 = sedang, 5 = sangat tinggi; skor inheren = L × I. Risiko residual belum dievaluasi karena tidak tersedia prosedur dan hasil penilaian residual yang terdokumentasi.')
# Align body figure references: confusion matrix is Figure 3, demo composite Figure 4.
for p in doc.paragraphs:
    if 'Gambar 4' in p.text and 'confusion matrix' in p.text.lower(): replace_para(p,'Gambar 4','Gambar 3')
    if 'Gambar 3' in p.text and 'Perbandingan' in p.text: replace_para(p,'Gambar 3','Gambar 4')
# Re-index risk NIST citation after global bibliography renumbering is performed below.
# Bibliography numbering map from first-citation order.
mp={1:1,2:2,3:3,4:4,6:5,7:6,5:7,15:8,14:9,13:10,8:11,9:12,10:13,11:14,12:15}
for p in doc.paragraphs:
    txt=p.text
    # Do not alter bibliography entries yet; change in-text citations only.
    if re.match(r'^\[\d+\]',txt): continue
    def sub(m): return f'[{mp[int(m.group(1))]}]'
    changed=re.sub(r'\[(\d+)\]',sub,txt)
    if changed!=txt:
        p.runs[0].text=changed
        for r in p.runs[1:]: r.text=''
# reorder refs and renumber using citation order
refs=[p for p in doc.paragraphs if re.match(r'^\[\d+\]',p.text)]
refmap={int(re.match(r'^\[(\d+)\]',p.text).group(1)):p for p in refs}
ordered=[]
for old,new in mp.items():
    p=refmap[old]; p.text=re.sub(r'^\[\d+\]',f'[{new}]',p.text); ordered.append(p)
parent=ordered[0]._p.getparent(); anchor=ordered[0]._p
for p in ordered[1:]: parent.remove(p._p)
for p in ordered[1:]: anchor.addnext(p._p); anchor=p._p
# Do not assert a residual score/category absent a validated assessment.
# Rewrite figure ordering and result cross-references after citation map.
for p in doc.paragraphs:
    if 'Gambar 4 (confusion matrix)' in p.text: replace_para(p,'Gambar 4 (confusion matrix)','Gambar 3 (confusion matrix)')
    if 'Gambar 4 dan' in p.text: replace_para(p,'Gambar 4 dan','Gambar 3 dan')
# Replace English abstract with a compliant-length translation with matched claims.
for p in doc.paragraphs:
    if p.text.startswith('ABSTRACT:'):
        replace_para(p,p.text,'ABSTRACT: Small and medium enterprises (SMEs) in Indonesia increasingly rely on digital services and may encounter phishing URLs that imitate legitimate websites. This paper presents PhishGuard AI, a phishing URL detection prototype with pre-navigation warnings in an isolated simulated browser. URLs are inspected strictly as text through structural validation and twelve lexical features, without fetching destination pages. A Random Forest model was trained on the UCI PhiUSIIL dataset after deduplication and domain-based splitting, excluding HTML features to avoid content leakage. The dataset contained 235,795 rows before deduplication and 235,370 afterward; 191,251 rows were used for training and 44,119 for testing, with domain-based separation. The model used 200 trees, unlimited maximum depth, minimum split size 4, balanced class weights, and random seed 42; no hyperparameter tuning was performed. On the held-out test set, the model achieved 99.06% phishing recall, 99.76% precision, 99.41% F1-score, 0.15% false positive rate, and 99.54% accuracy. Functional scenarios U01–U05, U07, and U09 used a controlled mock detector, whereas U08 evaluated the trained model. In a repeated local-only U06 test, 18 of 18 disallowed requests were blocked, including three HTTP 302 redirects, and the probe received no requests; the baseline sent 18 requests to the probe. These findings demonstrate behavior under controlled conditions, not operational protection against all threats. External validation on Indonesian legitimate URLs remains future work.')
# Keep documented inherent-risk score only; do not invent severity bands.
risk=doc.tables[0]
if len(risk.columns)>5:
    for row in risk.rows:
        row._tr.remove(row.cells[-1]._tc)
# Add sole author's required email to identity block.
identity=next((p for p in doc.paragraphs if 'Kelas:' in p.text and 'Kelompok:' in p.text),None)
if identity and not re.search(r'Email:\s*muhammad\.rizky\.tkom423@polban\.ac\.id', identity.text):
    replace_para(identity,identity.text,identity.text+' | Email: muhammad.rizky.tkom423@polban.ac.id')
# Apply template-like typography and heading styles while preserving section layout.
from docx.shared import Pt
for p in doc.paragraphs:
    ptext=p.text.strip()
    for run in p.runs:
        run.font.name='Times New Roman'; run.font.size=Pt(10)
        run._element.rPr.rFonts.set('{http://schemas.openxmlformats.org/wordprocessingml/2006/main}eastAsia','Times New Roman')
    if ptext.startswith(('I. ','II. ','III. ','IV. ','V. ','VI. ','VII. ')):
        p.style='JNTETI Heading 1'
        p.paragraph_format.keep_with_next=True
    elif re.match(r'^[A-C]\. ',ptext):
        p.style='JNTETI Heading 2'
        p.paragraph_format.keep_with_next=True
    elif re.match(r'^\[\d+\]',ptext):
        for run in p.runs: run.font.name='Times New Roman'; run.font.size=Pt(8)
    if ptext.startswith('PhishGuard AI:'):
        p.alignment=1
        for run in p.runs: run.font.name='Helvetica'; run.font.size=Pt(20); run.bold=True
    elif ptext.startswith('Muhammad Rizky Saepul Putra'):
        p.alignment=1
        for run in p.runs: run.font.name='Helvetica'; run.font.size=Pt(9)
    elif ptext.startswith('Program Studi D4') or ptext.startswith('Kelas:'):
        p.alignment=1
        for run in p.runs: run.font.name='Times New Roman'; run.font.size=Pt(9)
# Make residual assessment gap explicit, do not invent categories.
for row in risk.rows[1:]:
    if 'belum dinilai' not in row.cells[4].text: row.cells[4].text += ' Residual belum dinilai.'
# Improve table continuation: repeat headers and prevent individual rows splitting.
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
for ti,table in enumerate(doc.tables):
    if table.rows:
        trPr=table.rows[0]._tr.get_or_add_trPr()
        header=OxmlElement('w:tblHeader'); header.set(qn('w:val'),'true'); trPr.append(header)
    for row in table.rows:
        trPr=row._tr.get_or_add_trPr()
        if ti != 4: trPr.append(OxmlElement('w:cantSplit'))
        else:
            for cell in row.cells:
                for para in cell.paragraphs:
                    for run in para.runs: run.font.size=Pt(7)
            trPr.append(OxmlElement('w:cantSplit'))
# Appendix log needs compact type so complete table fits its page rather than orphaning tail row.
# Correct cross-references and residual-risk claims.
for p in doc.paragraphs:
    if 'Gambar 3), membuktikan bahwa tanpa peringatan URL sebelumnya' in p.text:
        replace_para(p,'(Gambar 3)','(Gambar 4)')
        replace_para(p,'membuktikan bahwa tanpa peringatan URL sebelumnya, pengguna sangat rentan tertipu oleh kesamaan tampilan visual.','menunjukkan potensi kebingungan visual pada demonstrasi lokal ini.')
    if 'pada Gambar 4.' in p.text and '44.119 URL uji terpisah' in p.text:
        replace_para(p,'pada Gambar 4.','pada Gambar 3.')
    if 'Risiko residual dinilai secara kualitatif setelah kontrol diterapkan, dengan kategori rendah, sedang, atau tinggi.' in p.text:
        replace_para(p,'Risiko residual dinilai secara kualitatif setelah kontrol diterapkan, dengan kategori rendah, sedang, atau tinggi.','Risiko residual belum dievaluasi karena tidak tersedia prosedur dan hasil penilaian residual yang terdokumentasi.')
    if 'Gambar 2. Perbandingan' in p.text: p.paragraph_format.keep_with_next=True
for p in doc.paragraphs:
    if p.text.startswith('Gambar 5.') or p.text.startswith('Gambar 6.'):
        p.paragraph_format.keep_together=True
        p.paragraph_format.keep_with_next=False
        p.paragraph_format.space_before=0
        p.paragraph_format.space_after=4
    if p.text.startswith('TABEL V'):
        p.paragraph_format.page_break_before=True
        p.paragraph_format.keep_with_next=True
# Put appendix log title and table together on fresh page; avoid orphan continuation rows.
# Keep original file untouched; save revised copy.
doc.save(out) 
print(out)
