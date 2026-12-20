"""Dashboard Streamlit PhishGuard AI (URL Scanner, Peringatan, Rekomendasi, dan Log Audit).

Jalankan:
1. Terminal 1: python sim_server/app.py
2. Terminal 2: streamlit run app.py
"""

from __future__ import annotations

import os
from typing import Any, Dict, Optional

import pandas as pd
import streamlit as st

from src.audit_logger import AuditLogger
from src.browser_guard import launch_isolated_local_simulation
from src.decision_engine import (
    STATUS_FAILED,
    STATUS_INVALID,
    STATUS_NOT_INDICATED,
    STATUS_PHISHING,
    SecurityDecisionEngine,
    VerifiedDomainRegistry,
)
from src.url_parser import LEXICAL_FEATURE_NAMES

MODEL_PATH = os.path.join("models", "rf_phishguard.joblib")
REGISTRY_PATH = os.path.join("data", "verified_domains.json")
LOG_PATH = os.path.join("logs", "audit_events.jsonl")


def load_rf_predictor(model_path: str):
    """Memuat model Random Forest dari disk. Mengembalikan None bila belum tersedia (memicu fail-closed)."""
    if not os.path.isfile(model_path):
        return None
    import joblib

    clf = joblib.load(model_path)

    def predict_fn(features: Dict[str, float]) -> Dict[str, Any]:
        row = pd.DataFrame([features], columns=LEXICAL_FEATURE_NAMES)
        label = int(clf.predict(row)[0])
        proba_phish = float(clf.predict_proba(row)[0][0]) if hasattr(clf, "predict_proba") else (1.0 if label == 0 else 0.0)
        return {"label": label, "phishing_probability": proba_phish}

    return predict_fn


def build_demo_controlled_predictor(mode: str):
    """Keluaran deteksi terkendali untuk pengujian antarmuka (U02, U03, U04) sesuai proposal."""
    if mode == "Simulasi Model Gagal (U04 Fail-Closed)":
        return None
    if mode == "Terkendali: Prediksi Phishing (U02/U05/U06)":
        return lambda _: {"label": 0, "phishing_probability": 0.96}
    if mode == "Terkendali: Tidak Terindikasi (U03)":
        return lambda _: {"label": 1, "phishing_probability": 0.05}
    return load_rf_predictor(MODEL_PATH)


def main() -> None:
    st.set_page_config(page_title="PhishGuard AI - Kelompok 14", layout="wide")
    st.title("PhishGuard AI: Prototipe Deteksi URL Phishing dan Browser Simulasi")
    st.caption(
        "Kelompok 14 / Kelas 4B-TNK | Keamanan Data dan Jaringan Telekomunikasi | "
        "URL publik hanya diperiksa sebagai teks. Navigasi browser dibatasi pada server Flask lokal."
    )

    logger = AuditLogger(LOG_PATH)
    registry = VerifiedDomainRegistry(REGISTRY_PATH)

    with st.sidebar:
        st.header("Pengaturan Mode Uji")
        mode = st.selectbox(
            "Sumber Prediksi",
            [
                "Model Random Forest (models/rf_phishguard.joblib)",
                "Terkendali: Prediksi Phishing (U02/U05/U06)",
                "Terkendali: Tidak Terindikasi (U03)",
                "Simulasi Model Gagal (U04 Fail-Closed)",
            ],
        )
        headless = st.checkbox("Jalankan Chromium Headless", value=False)
        test_external_route = st.checkbox("Gunakan Rute Uji Eksternal (/uji-eksternal) untuk U06", value=False)
        st.info(
            "Pastikan server simulasi lokal berjalan di http://127.0.0.1:5050 "
            "dengan perintah: python sim_server/app.py"
        )

    url_input = st.text_input(
        "Masukkan URL yang ingin diperiksa (hanya dianalisis sebagai teks):",
        placeholder="Contoh: http://login-brimo-verifikasi.xyz/auth?token=rahasia123",
    )

    if st.button("Periksa URL", type="primary"):
        predictor = build_demo_controlled_predictor(mode)
        engine = SecurityDecisionEngine(predictor=predictor, registry=registry, logger=logger)
        decision = engine.inspect_url(url_input)
        st.session_state["last_url"] = url_input
        st.session_state["last_decision"] = decision

    decision = st.session_state.get("last_decision")
    last_url = st.session_state.get("last_url", "")

    if decision is not None:
        st.subheader("Hasil Pemeriksaan Keamanan")
        if decision.status == STATUS_PHISHING:
            st.error(f"**{decision.headline}**\n\n{decision.message}")
        elif decision.status == STATUS_NOT_INDICATED:
            st.success(f"**{decision.headline}**\n\n{decision.message}")
        elif decision.status == STATUS_FAILED:
            st.warning(f"**{decision.headline}**\n\n{decision.message}")
        else:
            st.warning(f"**{decision.headline}**\n\n{decision.message}")

        if decision.phishing_probability is not None:
            st.write(f"Skor indikasi phishing model: **{decision.phishing_probability * 100:.1f}%**")

        if decision.recommendation is not None:
            rec = decision.recommendation
            st.info(
                f"**Rekomendasi Domain Resmi Terverifikasi (Modul Terpisah, Tanpa Redirect Otomatis):**\n\n"
                f"- Layanan: {rec.service_name}\n"
                f"- Domain Resmi: `{rec.official_domain}` ({rec.official_url})\n"
                f"- Sumber Verifikasi: {rec.verification_source}"
            )

        # Kontrol Navigasi Browser Simulasi Lokal
        if decision.allow_local_simulation and decision.target_local_route:
            col1, col2 = st.columns(2)
            with col1:
                if st.button("Batalkan Simulasi (Aman)"):
                    engine = SecurityDecisionEngine(predictor=None, registry=registry, logger=logger)
                    engine.record_user_cancellation(last_url)
                    st.success("Simulasi dibatalkan. Tidak ada halaman yang dibuka dan pembatalan tercatat di log.")
            with col2:
                route_to_open = "/uji-eksternal" if test_external_route else decision.target_local_route
                label_btn = (
                    f"Lanjutkan Demonstrasi Lokal ({route_to_open})"
                    if decision.requires_user_confirmation
                    else f"Buka Halaman Simulasi Lokal ({route_to_open})"
                )
                if st.button(label_btn):
                    with st.spinner("Menjalankan Chromium terisolasi melalui Playwright..."):
                        nav_report = launch_isolated_local_simulation(
                            local_route=route_to_open,
                            raw_inspected_url=last_url,
                            logger=logger,
                            headless=headless,
                        )
                    st.write("**Ringkasan Isolasi Browser (U06):**")
                    st.json({
                        "status": nav_report.status,
                        "allowed_local_requests": nav_report.allowed_local_requests,
                        "external_requests_attempted": nav_report.external_requests_attempted,
                        "external_requests_blocked": nav_report.external_requests_blocked,
                        "external_requests_succeeded": nav_report.external_requests_succeeded,
                    })

    st.subheader("Riwayat Log Audit Tersanitasi (U02, U05, U06, U09)")
    events = logger.read_events(limit=25)
    if events:
        st.dataframe(pd.DataFrame(events), use_container_width=True)
    else:
        st.caption("Belum ada catatan pemeriksaan pada sesi ini.")


if __name__ == "__main__":
    main()
