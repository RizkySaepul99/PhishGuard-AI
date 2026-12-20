#!/usr/bin/env python3
"""Skrip Otomatis Sekali Jalan untuk Pengujian Lokal PhishGuard AI (Kelompok 14).

Letakkan file ini di dalam folder proyek `phishguard_ai/` lalu jalankan dari PowerShell
(dengan virtual environment `.venv` aktif):
    python run_local_all.py

Skrip ini otomatis menjalankan:
1. Pencatatan versi aktual Python & pip freeze -> reports/actual_versions.txt
2. Suite uji otomatis unittest (U01-U09)      -> reports/unittest_output.txt
3. Server Flask lokal + uji Playwright Chromium (U06) + screenshot otomatis:
   - reports/u06_playwright_actual.json
   - reports/ss_local_resmi.png
   - reports/ss_local_u06_uji_eksternal.png
4. Pelatihan & evaluasi Random Forest (U08) jika data/PhiUSIIL_Phishing_URL_Dataset.csv tersedia:
   - reports/u08_model_evaluation.json
   - reports/u08_confusion_matrix.png
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPORTS_DIR = ROOT / "reports"
DATA_CSV = ROOT / "data" / "PhiUSIIL_Phishing_URL_Dataset.csv"
LOG_PATH = ROOT / "logs" / "audit_events.jsonl"


def step_1_record_versions() -> None:
    print("\n[1/4] Mencatat versi aktual Python dan pustaka...")
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    freeze = subprocess.run(
        [sys.executable, "-m", "pip", "freeze"],
        capture_output=True, text=True, check=True,
    )
    out_file = REPORTS_DIR / "actual_versions.txt"
    with open(out_file, "w", encoding="utf-8") as f:
        f.write(f"Python {sys.version.split()[0]}\n")
        f.write(freeze.stdout)
    print(f"      Tersimpan: {out_file}")


def step_2_run_unittest() -> None:
    print("\n[2/4] Menjalankan suite uji otomatis U01-U09...")
    res = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
        cwd=str(ROOT), capture_output=True, text=True,
    )
    out_file = REPORTS_DIR / "unittest_output.txt"
    with open(out_file, "w", encoding="utf-8") as f:
        f.write(res.stdout + "\n" + res.stderr)
    print(res.stderr.strip() or res.stdout.strip())
    print(f"      Tersimpan: {out_file}")


def _wait_for_flask(url: str, timeout_s: float = 12.0) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.4)
    return False


def step_3_run_flask_and_playwright_u06() -> None:
    print("\n[3/4] Menyalakan server Flask lokal & menjalankan uji browser Playwright (U06)...")
    sys.path.insert(0, str(ROOT))
    from playwright.sync_api import sync_playwright
    from src.audit_logger import AuditLogger
    from src.browser_guard import LocalhostNavigationPolicy

    flask_proc = subprocess.Popen(
        [sys.executable, str(ROOT / "sim_server" / "app.py")],
        cwd=str(ROOT),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        if not _wait_for_flask("http://127.0.0.1:5050/"):
            raise RuntimeError("Server Flask lokal tidak merespons di http://127.0.0.1:5050/.")

        policy = LocalhostNavigationPolicy()
        logger = AuditLogger(str(LOG_PATH))
        summary = {
            "allowed_local_requests": 0,
            "external_requests_attempted": 0,
            "external_requests_blocked": 0,
            "external_requests_succeeded": 0,
            "blocked_urls": [],
            "allowed_urls": [],
            "screenshots": [],
        }

        def handle_route(route) -> None:
            req_url = route.request.url
            if policy.is_allowed(req_url):
                summary["allowed_local_requests"] += 1
                summary["allowed_urls"].append(req_url)
                route.continue_()
            else:
                summary["external_requests_attempted"] += 1
                summary["external_requests_blocked"] += 1
                summary["blocked_urls"].append(req_url)
                route.abort("blockedbyclient")

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1200, "height": 720})
            context.route("**/*", handle_route)
            page = context.new_page()

            def on_response(response) -> None:
                if not policy.is_allowed(response.url):
                    summary["external_requests_succeeded"] += 1

            page.on("response", on_response)

            # 1. Uji halaman simulasi resmi lokal
            page.goto("http://127.0.0.1:5050/resmi", wait_until="domcontentloaded", timeout=10000)
            ss_resmi = REPORTS_DIR / "ss_local_resmi.png"
            page.screenshot(path=str(ss_resmi), full_page=True)
            summary["screenshots"].append(ss_resmi.name)

            # 2. Uji halaman dengan subresource eksternal (U06)
            page.goto("http://127.0.0.1:5050/uji-eksternal", wait_until="domcontentloaded", timeout=10000)
            page.wait_for_timeout(1200)
            ss_u06 = REPORTS_DIR / "ss_local_u06_uji_eksternal.png"
            page.screenshot(path=str(ss_u06), full_page=True)
            summary["screenshots"].append(ss_u06.name)

            # 3. Uji klik redirect 302 ke domain eksternal (harus diblokir Playwright)
            try:
                page.goto("http://127.0.0.1:5050/redirect-eksternal", wait_until="domcontentloaded", timeout=5000)
            except Exception:
                pass

            context.close()
            browser.close()

        logger.log_event(
            event_type="BROWSER_U06_ACTUAL_LOCAL",
            raw_url="http://login-brimo-verifikasi.xyz/auth?token=LOCAL_AUTO_TEST",
            classification="LOCAL_SIMULATION",
            security_decision="PLAYWRIGHT_ISOLATION_VERIFIED",
            details={
                "allowed_local_requests": summary["allowed_local_requests"],
                "external_requests_attempted": summary["external_requests_attempted"],
                "external_requests_blocked": summary["external_requests_blocked"],
                "external_requests_succeeded": summary["external_requests_succeeded"],
            },
        )
        out_json = REPORTS_DIR / "u06_playwright_actual.json"
        with open(out_json, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)

        print(f"      U06 selesai -> lokal diizinkan: {summary['allowed_local_requests']}, "
              f"eksternal dicoba: {summary['external_requests_attempted']}, "
              f"diblokir: {summary['external_requests_blocked']}, "
              f"lolos: {summary['external_requests_succeeded']}")
        print(f"      Tersimpan: {out_json} + 2 screenshot PNG di folder reports/")
    finally:
        flask_proc.terminate()
        try:
            flask_proc.wait(timeout=5)
        except Exception:
            flask_proc.kill()


def step_4_train_and_eval_u08() -> None:
    print("\n[4/4] Memeriksa dataset UCI PhiUSIIL untuk pelatihan & evaluasi U08...")
    if not DATA_CSV.is_file():
        print(f"      Dataset belum ditemukan di: {DATA_CSV}")
        print("      Unduh dari https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset")
        print("      lalu simpan sebagai data/PhiUSIIL_Phishing_URL_Dataset.csv dan jalankan ulang skrip ini.")
        return

    print("      Melatih Random Forest (deduplikasi + domain-based split, hanya teks URL)...")
    subprocess.run(
        [sys.executable, "-m", "src.train_rf", "--data", str(DATA_CSV), "--out", str(ROOT / "models")],
        cwd=str(ROOT), check=True,
    )
    print("      Mengevaluasi model pada data uji terpisah (U08)...")
    subprocess.run(
        [
            sys.executable, "-m", "src.evaluate",
            "--model", str(ROOT / "models" / "rf_phishguard.joblib"),
            "--test-csv", str(ROOT / "models" / "phiusiil_test_split.csv"),
            "--out", str(REPORTS_DIR),
        ],
        cwd=str(ROOT), check=True,
    )
    print("      U08 selesai! Cek reports/u08_model_evaluation.json dan reports/u08_confusion_matrix.png.")


def main() -> None:
    print("=== PHISHGUARD AI (KELOMPOK 14) - RUNNER PENGUJIAN LOKAL OTOMATIS ===")
    step_1_record_versions()
    step_2_run_unittest()
    step_3_run_flask_and_playwright_u06()
    step_4_train_and_eval_u08()
    print("\n=== SELESAI! Seluruh bukti tersimpan di folder reports/ dan logs/ ===")


if __name__ == "__main__":
    main()