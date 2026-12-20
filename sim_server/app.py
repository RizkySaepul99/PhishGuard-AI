"""Server halaman simulasi lokal Flask untuk PhishGuard AI (localhost only).

Pembaruan tampilan identik untuk live demo:
- /resmi dan /phishing-tiruan memiliki tampilan visual Portal Seller UMKM yang SAMA PERSIS
  untuk mendemonstrasikan bahwa korban mudah tertipu secara visual tanpa peringatan URL.
- Tetap aman dan etis: formulir hanya mode simulasi (non-aktif), tidak meminta atau
  menyimpan kata sandi nyata, dan tidak mengirim data ke luar localhost.
- /uji-eksternal dan /redirect-eksternal tetap tersedia untuk membuktikan U06.
"""

from __future__ import annotations

from flask import Flask, redirect, render_template_string

app = Flask(__name__)

PORTAL_TEMPLATE = """<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <title>Portal Seller UMKM - Masuk Akun</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: 'Segoe UI', Arial, sans-serif;
      background: #f3f6f4;
      color: #1f2937;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }
    header {
      background: #ffffff;
      border-bottom: 1px solid #e5e7eb;
      padding: 14px 32px;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .brand {
      font-size: 20px;
      font-weight: 800;
      color: #03ac0e;
      letter-spacing: -0.3px;
    }
    .brand span {
      color: #1f2937;
      font-weight: 600;
      font-size: 14px;
      margin-left: 8px;
      padding-left: 8px;
      border-left: 1px solid #d1d5db;
    }
    .nav-tag {
      font-size: 12px;
      color: #6b7280;
    }
    main {
      flex: 1;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 32px 16px;
    }
    .card {
      background: #ffffff;
      width: 100%;
      max-width: 420px;
      border-radius: 12px;
      border: 1px solid #e5e7eb;
      box-shadow: 0 8px 24px rgba(15, 23, 42, 0.06);
      padding: 28px 28px 24px;
    }
    h1 {
      margin: 0 0 6px;
      font-size: 20px;
      color: #111827;
    }
    .subtitle {
      margin: 0 0 20px;
      font-size: 13px;
      color: #6b7280;
      line-height: 1.45;
    }
    label {
      display: block;
      font-size: 13px;
      font-weight: 600;
      margin-bottom: 6px;
      color: #374151;
    }
    input {
      width: 100%;
      padding: 10px 12px;
      border: 1px solid #d1d5db;
      border-radius: 8px;
      font-size: 14px;
      margin-bottom: 14px;
      background: #f9fafb;
      color: #6b7280;
    }
    .btn-primary {
      width: 100%;
      padding: 11px;
      background: #03ac0e;
      color: #ffffff;
      border: none;
      border-radius: 8px;
      font-size: 14px;
      font-weight: 700;
      cursor: not-allowed;
      opacity: 0.92;
    }
    .safety-note {
      margin-top: 16px;
      padding: 10px 12px;
      background: #f8fafc;
      border: 1px dashed #cbd5e1;
      border-radius: 8px;
      font-size: 11.5px;
      color: #475569;
      line-height: 1.45;
    }
    footer {
      text-align: center;
      padding: 12px 16px;
      font-size: 11.5px;
      color: #64748b;
      background: #ffffff;
      border-top: 1px solid #e5e7eb;
    }
    .route-badge {
      font-family: Consolas, monospace;
      font-weight: 700;
      color: #0f172a;
    }
    .u06-link {
      color: #0284c7;
      text-decoration: none;
      margin-left: 10px;
      font-weight: 600;
    }
  </style>
</head>
<body>
  <header>
    <div class="brand">Tokopedia <span>Seller UMKM</span></div>
    <div class="nav-tag">Pusat Edukasi &amp; Operasional Toko</div>
  </header>

  <main>
    <div class="card">
      <h1>Masuk ke Portal Seller UMKM</h1>
      <p class="subtitle">Kelola pesanan pelanggan, pencairan saldo, dan verifikasi akun toko Anda.</p>

      <form onsubmit="return false;">
        <label for="akun">Email atau Nomor HP Terdaftar</label>
        <input id="akun" type="text" placeholder="contoh: toko.umkm@email.com (simulasi non-aktif)" disabled>

        <label for="sandi">Kata Sandi</label>
        <input id="sandi" type="password" placeholder="Dinonaktifkan demi keamanan simulasi" disabled>

        <button class="btn-primary" type="button" disabled>Masuk (Mode Simulasi Lokal)</button>
      </form>

      <div class="safety-note">
        <strong>Catatan Simulasi PhishGuard AI:</strong> Tampilan halaman resmi dan phishing tiruan
        sengaja dibuat identik secara visual. Halaman ini berjalan lokal di <code>127.0.0.1</code>
        serta tidak meminta, mengirim, atau menyimpan kata sandi nyata.
      </div>
    </div>
  </main>

  <footer>
    Lingkungan Simulasi Lokal PhishGuard AI | Rute aktif:
    <span class="route-badge">{{ route_label }}</span>
    {% if show_u06_link %}
      <a class="u06-link" href="/uji-eksternal">[Uji Blokir Eksternal U06]</a>
    {% endif %}
  </footer>
</body>
</html>
"""

SIMPLE_STYLE = """
<style>
  body { font-family: 'Segoe UI', Arial, sans-serif; max-width: 720px; margin: 40px auto; padding: 0 20px; color: #1f2937; }
  .banner { padding: 14px 18px; border-radius: 8px; margin-bottom: 18px; font-weight: bold; }
  .warn { background: #fef2f2; border: 1px solid #ef4444; color: #991b1b; }
  .box { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 18px; }
  a.btn { display: inline-block; margin-top: 12px; padding: 8px 14px; background: #1e3a5f; color: #fff; text-decoration: none; border-radius: 6px; }
</style>
"""


@app.route("/")
def index():
    return render_template_string(
        SIMPLE_STYLE
        + """
        <h1>Server Simulasi Lokal PhishGuard AI</h1>
        <div class="box">
          <p>Server ini hanya berjalan di localhost (127.0.0.1:5050) untuk demonstrasi terkontrol.</p>
          <ul>
            <li><a href="/resmi">Halaman Simulasi Layanan Resmi (/resmi)</a></li>
            <li><a href="/phishing-tiruan">Halaman Simulasi Phishing Tiruan (/phishing-tiruan)</a></li>
            <li><a href="/uji-eksternal">Halaman Uji Subresource &amp; Redirect Eksternal (/uji-eksternal)</a></li>
          </ul>
        </div>
        """
    )


@app.route("/resmi")
def halaman_resmi():
    return render_template_string(
        PORTAL_TEMPLATE,
        route_label="/resmi (Simulasi Layanan Resmi)",
        show_u06_link=False,
    )


@app.route("/phishing-tiruan")
def halaman_phishing_tiruan():
    return render_template_string(
        PORTAL_TEMPLATE,
        route_label="/phishing-tiruan (Simulasi Phishing Tiruan)",
        show_u06_link=True,
    )


@app.route("/uji-eksternal")
def uji_eksternal():
    """Memuat subresource eksternal dan tautan redirect eksternal untuk membuktikan U06."""
    return render_template_string(
        SIMPLE_STYLE
        + """
        <div class="banner warn">UJI ISOLASI BROWSER (U06): Percobaan Subresource dan Redirect Eksternal</div>
        <div class="box">
          <p>Halaman lokal ini sengaja menyertakan gambar subresource eksternal dan tautan pengalihan ke domain publik.</p>
          <p>Ketika Playwright BrowserContext aktif, seluruh permintaan di luar 127.0.0.1 wajib diblokir (target: 0 lolos).</p>
          <img src="https://example.com/subresource-test.png" alt="Subresource eksternal (harus diblokir)" width="200">
          <p><a class="btn" href="/redirect-eksternal">Uji HTTP Redirect ke Domain Eksternal</a></p>
        </div>
        """
    )


@app.route("/redirect-eksternal")
def redirect_eksternal():
    return redirect("https://example.com/external-redirect-target", code=302)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5050, debug=False)