"""Suite pengujian otomatis skenario U01 sampai U09 PhishGuard AI (diperluas).

Jalankan dari direktori proyek:
    python -m unittest discover -s tests -v > reports/unittest_output.txt
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np

from src.audit_logger import AuditLogger
from src.browser_guard import LocalhostNavigationPolicy
from src.decision_engine import (
    STATUS_FAILED,
    STATUS_INVALID,
    STATUS_NOT_INDICATED,
    STATUS_PHISHING,
    SecurityDecisionEngine,
    VerifiedDomainRegistry,
)
from src.evaluate import compute_phishing_metrics
from src.url_parser import sanitize_url_for_log


class TestPhishGuardScenarios(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.log_path = os.path.join(self.tmp_dir.name, "audit_test.jsonl")
        self.logger = AuditLogger(self.log_path)
        self.registry = VerifiedDomainRegistry(os.path.join("data", "verified_domains.json"))

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_u01_empty_or_invalid_url_rejected(self) -> None:
        engine = SecurityDecisionEngine(lambda _: {"label": 0, "phishing_probability": 0.9}, self.registry, self.logger)
        for bad_url in ["", "   ", "bukan-url", "ftp://example.com/file", "http://contoh domain.com"]:
            with self.subTest(bad_url=bad_url):
                res = engine.inspect_url(bad_url)
                self.assertEqual(res.status, STATUS_INVALID)
                self.assertFalse(res.allow_local_simulation)

    def test_u02_phishing_warning_before_navigation_and_sequence_log(self) -> None:
        """U02: Verifikasi peringatan sebelum navigasi pada 10 URL phishing berbeda."""
        engine = SecurityDecisionEngine(lambda _: {"label": 0, "phishing_probability": 0.96}, self.registry, self.logger)
        phishing_samples = [
            "http://promo-seller-tokopedia-resmi.xyz/auth?token=RAHASIA123",
            "http://login-brimo-verifikasi.xyz/auth?token=RAHASIA123",
            "http://klikbca-update-keamanan.top/login",
            "http://livin-mandiri-hadiah.click/klaim",
            "http://seller-shopee-pencairan.info/verifikasi",
            "http://oss-nib-umkm-cepat.xyz/daftar",
            "http://akademik-polban-reset.net/sso",
            "http://192.168.10.25/tokopedia/seller/login",
            "http://verifikasi-rekening-umkm.buzz/konfirmasi?otp=998877",
            "http://promo-ongkir-tokped.shop/masuk",
        ]
        for url in phishing_samples:
            with self.subTest(url=url):
                res = engine.inspect_url(url)
                self.assertEqual(res.status, STATUS_PHISHING)
                self.assertTrue(res.requires_user_confirmation)
                self.assertTrue(res.default_navigation_cancelled)
                self.assertEqual(res.target_local_route, "/phishing-tiruan")
                self.assertIn("4_WARNING_DISPLAYED_BEFORE_NAVIGATION", res.event_sequence)

        events = self.logger.read_events(limit=50)
        self.assertEqual(len(events), len(phishing_samples))
        for ev in events:
            self.assertEqual(ev["security_decision"], "WARNING_SHOWN_DEFAULT_CANCELLED")
            self.assertIn("sequence", ev["details"])

    def test_u03_legitimate_status_without_safety_guarantee(self) -> None:
        engine = SecurityDecisionEngine(lambda _: {"label": 1, "phishing_probability": 0.04}, self.registry, self.logger)
        for url in ["https://www.tokopedia.com", "https://www.polban.ac.id/akademik"]:
            with self.subTest(url=url):
                res = engine.inspect_url(url)
                self.assertEqual(res.status, STATUS_NOT_INDICATED)
                self.assertIn("bukan jaminan", res.message.lower())
                self.assertEqual(res.target_local_route, "/resmi")

    def test_u04_model_failure_enforces_fail_closed(self) -> None:
        """U04: Verifikasi fail-closed pada 3 mode kegagalan (hilang, rusak, galat ekstraksi fitur)."""
        # Mode 1: Model tidak tersedia (None)
        eng_missing = SecurityDecisionEngine(None, self.registry, self.logger)
        res1 = eng_missing.inspect_url("https://www.polban.ac.id")
        self.assertEqual(res1.status, STATUS_FAILED)
        self.assertFalse(res1.allow_local_simulation)
        self.assertTrue(res1.default_navigation_cancelled)

        # Mode 2: Model rusak / exception saat inferensi
        def corrupted_predictor(_):
            raise RuntimeError("Corrupted model artifact")

        eng_err = SecurityDecisionEngine(corrupted_predictor, self.registry, self.logger)
        res2 = eng_err.inspect_url("https://www.polban.ac.id")
        self.assertEqual(res2.status, STATUS_FAILED)
        self.assertFalse(res2.allow_local_simulation)

        # Mode 3: Galat saat ekstraksi fitur leksikal
        eng_ok = SecurityDecisionEngine(lambda _: {"label": 1, "phishing_probability": 0.05}, self.registry, self.logger)
        with patch("src.decision_engine.extract_lexical_features", side_effect=ValueError("Feature extraction failed")):
            res3 = eng_ok.inspect_url("https://www.tokopedia.com")
        self.assertEqual(res3.status, STATUS_FAILED)
        self.assertFalse(res3.allow_local_simulation)
        self.assertTrue(res3.default_navigation_cancelled)

    def test_u05_user_cancellation_logged_safely(self) -> None:
        engine = SecurityDecisionEngine(lambda _: {"label": 0, "phishing_probability": 0.92}, self.registry, self.logger)
        secret_url = "http://brimo-palsu.xyz/login?token=TOKENSECRET12345"
        engine.inspect_url(secret_url)
        engine.record_user_cancellation(secret_url)

        events = self.logger.read_events()
        self.assertEqual(events[-1]["security_decision"], "USER_CANCELLED_SIMULATION")
        self.assertFalse(events[-1]["details"]["navigation_executed"])
        self.assertNotIn("TOKENSECRET12345", events[-1]["sanitized_url"])

    def test_u06_localhost_whitelist_blocks_external_and_redirects(self) -> None:
        policy = LocalhostNavigationPolicy()
        self.assertTrue(policy.is_allowed("http://127.0.0.1:5050/resmi"))
        self.assertTrue(policy.is_allowed("http://127.0.0.1:5050/phishing-tiruan"))
        self.assertTrue(policy.is_allowed("http://localhost:5050/uji-eksternal"))

        external_samples = [
            "https://example.com/subresource-test.png",
            "https://example.com/external-redirect-target",
            "http://login-brimo-palsu.xyz/auth",
            "http://127.0.0.1:8080/admin",
            "http://127.0.0.1:5050/rute-tidak-terdaftar",
        ]
        for url in external_samples:
            with self.subTest(url=url):
                self.assertFalse(policy.is_allowed(url))

    def test_u06_redirect_handler_rejects_external_location(self) -> None:
        from urllib.parse import urljoin
        source = "http://127.0.0.1:5050/redirect-eksternal"
        destination = urljoin(source, "https://example.com/redirect-target")
        self.assertTrue(LocalhostNavigationPolicy().is_allowed(source))
        self.assertFalse(LocalhostNavigationPolicy().is_allowed(destination))
        source_code = Path(__file__).parents[1].joinpath("src", "browser_guard.py").read_text(encoding="utf-8")
        self.assertIn("route.fulfill(status=403", source_code)

    def test_u07_verified_domain_recommendation_no_guessing(self) -> None:
        engine = SecurityDecisionEngine(lambda _: {"label": 0, "phishing_probability": 0.91}, self.registry, self.logger)
        res_known = engine.inspect_url("http://klikbca-promo-hadiah.xyz/verifikasi")
        self.assertIsNotNone(res_known.recommendation)
        self.assertEqual(res_known.recommendation.official_domain, "bca.co.id")

        # Domain tidak dikenal dan domain tiruan (typosquatting) tidak boleh ditebak
        for unknown_url in [
            "http://toko-maju-jaya-9988.example.net/order",
            "http://tokopedla.com/promo-seller",
        ]:
            with self.subTest(url=unknown_url):
                res_unknown = engine.inspect_url(unknown_url)
                self.assertIsNone(res_unknown.recommendation)

    def test_u08_model_evaluation_metrics_and_95pct_target(self) -> None:
        y_true = np.array([0] * 20 + [1] * 20)
        y_pred = np.array([0] * 19 + [1] * 1 + [1] * 19 + [0] * 1)
        m = compute_phishing_metrics(y_true, y_pred)
        self.assertEqual(m["recall_phishing"], 0.95)
        self.assertTrue(m["meets_recall_target_95pct"])
        self.assertIn("precision_phishing", m)
        self.assertIn("f1_score_phishing", m)
        self.assertIn("false_positive_rate", m)
        self.assertIn("confusion_matrix", m)

    def test_u09_sensitive_query_and_token_redacted_in_log(self) -> None:
        """U09: Verifikasi redaksi 6 pola data sensitif (token, password, otp, session, email, fragment+cred)."""
        cases = [
            ("https://portal.contoh.id/auth?token=TOK_RAHASIA_1", "TOK_RAHASIA_1"),
            ("https://portal.contoh.id/login?password=PASS_RAHASIA_2", "PASS_RAHASIA_2"),
            ("https://portal.contoh.id/verify?otp=884422", "884422"),
            ("https://portal.contoh.id/home?session=SESS_XYZ_4", "SESS_XYZ_4"),
            ("https://portal.contoh.id/reset?email=owner@umkm.id", "owner@umkm.id"),
            ("https://admin:CRED_5@portal.contoh.id/cb#access_token=FRAG_6", "CRED_5"),
        ]
        for raw_url, secret in cases:
            with self.subTest(secret=secret):
                sanitized = sanitize_url_for_log(raw_url)
                self.assertNotIn(secret, sanitized)
                self.assertNotIn("FRAG_6", sanitized)
                self.assertIn("REDACTED", sanitized)


if __name__ == "__main__":
    unittest.main()