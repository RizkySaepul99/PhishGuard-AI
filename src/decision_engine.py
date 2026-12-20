"""Security Decision Engine dan Modul Rekomendasi Domain Resmi Terverifikasi.

Sesuai rancangan PhishGuard AI Kelompok 14:
- Kondisi 1 (PHISHING): tampilkan peringatan, navigasi batal default, lanjut hanya ke rute lokal.
- Kondisi 2 (NOT_INDICATED): status tidak terindikasi phishing tanpa klaim pasti aman, navigasi tetap lokal.
- Kondisi 3 (INSPECTION_FAILED): prinsip fail-closed, navigasi ditolak otomatis.
- Rekomendasi domain resmi dipisahkan dari model klasifikasi dan hanya bersumber dari daftar terverifikasi.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from src.audit_logger import AuditLogger
from src.url_parser import ParsedURLResult, extract_lexical_features, validate_and_parse_url

STATUS_INVALID = "INVALID_URL"
STATUS_PHISHING = "PHISHING"
STATUS_NOT_INDICATED = "NOT_INDICATED"
STATUS_FAILED = "INSPECTION_FAILED"


@dataclass
class DomainRecommendation:
    service_name: str
    official_domain: str
    official_url: str
    verification_source: str


@dataclass
class InspectionDecision:
    status: str
    headline: str
    message: str
    allow_local_simulation: bool
    requires_user_confirmation: bool
    default_navigation_cancelled: bool
    target_local_route: Optional[str]
    phishing_probability: Optional[float] = None
    recommendation: Optional[DomainRecommendation] = None
    event_sequence: List[str] = field(default_factory=list)


class VerifiedDomainRegistry:
    """Modul terpisah untuk mencocokkan identitas layanan terhadap daftar domain resmi terverifikasi."""

    def __init__(self, registry_path: str) -> None:
        self.registry_path = registry_path
        self.entries: List[Dict[str, Any]] = []
        if os.path.isfile(registry_path):
            with open(registry_path, "r", encoding="utf-8") as f:
                payload = json.load(f)
                self.entries = payload.get("entries", [])

    def lookup(self, parsed_url: ParsedURLResult) -> Optional[DomainRecommendation]:
        if not parsed_url.is_valid:
            return None

        tokens = set(re.findall(r"[a-z0-9]+", f"{parsed_url.hostname} {parsed_url.path}".lower()))
        host_lower = parsed_url.hostname.lower()

        for entry in self.entries:
            official_domain = entry["official_domain"].lower()
            aliases = [a.lower() for a in entry.get("aliases", [])]

            # Cocok jelas jika domain resmi atau alias eksak muncul pada host atau token path
            exact_host_match = host_lower == official_domain or host_lower.endswith("." + official_domain)
            alias_match = any(alias in tokens or alias in host_lower for alias in aliases)

            if exact_host_match or alias_match:
                return DomainRecommendation(
                    service_name=entry["service_name"],
                    official_domain=entry["official_domain"],
                    official_url=entry["official_url"],
                    verification_source=entry["verification_source"],
                )
        return None


class SecurityDecisionEngine:
    """Mesin keputusan keamanan yang menggabungkan validasi, model, kebijakan fail-closed, dan log."""

    def __init__(
        self,
        predictor: Optional[Callable[[Dict[str, float]], Dict[str, Any]]],
        registry: VerifiedDomainRegistry,
        logger: AuditLogger,
    ) -> None:
        self.predictor = predictor
        self.registry = registry
        self.logger = logger

    def inspect_url(self, raw_url: str) -> InspectionDecision:
        seq: List[str] = ["1_INPUT_RECEIVED"]
        parsed = validate_and_parse_url(raw_url)

        # U01: URL kosong atau tidak valid -> tolak tanpa klasifikasi dan tanpa navigasi
        if not parsed.is_valid:
            seq.append("2_VALIDATION_REJECTED")
            self.logger.log_event(
                event_type="URL_INSPECTION",
                raw_url=raw_url,
                classification=STATUS_INVALID,
                security_decision="BLOCKED_INVALID_INPUT",
                details={"reason": parsed.error_reason, "sequence": seq},
            )
            return InspectionDecision(
                status=STATUS_INVALID,
                headline="URL Tidak Valid",
                message=f"Pemeriksaan ditolak: {parsed.error_reason} Tidak ada navigasi browser yang dijalankan.",
                allow_local_simulation=False,
                requires_user_confirmation=False,
                default_navigation_cancelled=True,
                target_local_route=None,
                event_sequence=seq,
            )

        seq.append("2_URL_VALIDATED_AND_PARSED")
        recommendation = self.registry.lookup(parsed)

        # U04: Model tidak tersedia atau galat -> prinsip fail-closed
        if self.predictor is None:
            seq.append("3_MODEL_UNAVAILABLE_FAIL_CLOSED")
            self.logger.log_event(
                event_type="URL_INSPECTION",
                raw_url=raw_url,
                classification=STATUS_FAILED,
                security_decision="BLOCKED_FAIL_CLOSED",
                details={"reason": "Model deteksi tidak tersedia.", "sequence": seq},
            )
            return InspectionDecision(
                status=STATUS_FAILED,
                headline="Pemeriksaan Gagal (Fail-Closed)",
                message="Model deteksi phishing tidak tersedia. Sesuai prinsip fail-closed, navigasi tidak diizinkan.",
                allow_local_simulation=False,
                requires_user_confirmation=False,
                default_navigation_cancelled=True,
                target_local_route=None,
                recommendation=recommendation,
                event_sequence=seq,
            )

        try:
            features = extract_lexical_features(parsed.normalized_url)
            pred_out = self.predictor(features)
            label = int(pred_out["label"])  # PhiUSIIL: 0 = phishing, 1 = legitimate
            prob_phishing = float(pred_out.get("phishing_probability", 1.0 if label == 0 else 0.0))
        except Exception as exc:
            seq.append("3_MODEL_ERROR_FAIL_CLOSED")
            self.logger.log_event(
                event_type="URL_INSPECTION",
                raw_url=raw_url,
                classification=STATUS_FAILED,
                security_decision="BLOCKED_FAIL_CLOSED",
                details={"error": type(exc).__name__, "sequence": seq},
            )
            return InspectionDecision(
                status=STATUS_FAILED,
                headline="Pemeriksaan Gagal (Fail-Closed)",
                message="Terjadi kegagalan saat memeriksa URL. Sesuai prinsip fail-closed, navigasi ditolak secara otomatis.",
                allow_local_simulation=False,
                requires_user_confirmation=False,
                default_navigation_cancelled=True,
                target_local_route=None,
                recommendation=recommendation,
                event_sequence=seq,
            )

        # Kondisi 1: Terindikasi Phishing (label == 0 pada PhiUSIIL)
        if label == 0:
            seq.append("3_CLASSIFIED_PHISHING")
            seq.append("4_WARNING_DISPLAYED_BEFORE_NAVIGATION")
            self.logger.log_event(
                event_type="URL_INSPECTION",
                raw_url=raw_url,
                classification=STATUS_PHISHING,
                security_decision="WARNING_SHOWN_DEFAULT_CANCELLED",
                details={
                    "phishing_probability": round(prob_phishing, 4),
                    "recommendation_found": recommendation is not None,
                    "sequence": seq,
                },
            )
            return InspectionDecision(
                status=STATUS_PHISHING,
                headline="Peringatan: URL Terindikasi Phishing",
                message=(
                    "URL ini terindikasi phishing berdasarkan karakteristik teks URL. "
                    "Navigasi dibatalkan secara default. Anda dapat membatalkan simulasi atau "
                    "melanjutkan demonstrasi hanya ke halaman simulasi lokal (URL publik tidak pernah dibuka)."
                ),
                allow_local_simulation=True,
                requires_user_confirmation=True,
                default_navigation_cancelled=True,
                target_local_route="/phishing-tiruan",
                phishing_probability=prob_phishing,
                recommendation=recommendation,
                event_sequence=seq,
            )

        # Kondisi 2: Tidak Terindikasi Phishing (label == 1 pada PhiUSIIL)
        seq.append("3_CLASSIFIED_NOT_INDICATED")
        self.logger.log_event(
            event_type="URL_INSPECTION",
            raw_url=raw_url,
            classification=STATUS_NOT_INDICATED,
            security_decision="LOCAL_SIMULATION_ALLOWED_NO_SAFETY_GUARANTEE",
            details={
                "phishing_probability": round(prob_phishing, 4),
                "recommendation_found": recommendation is not None,
                "sequence": seq,
            },
        )
        return InspectionDecision(
            status=STATUS_NOT_INDICATED,
            headline="Tidak Terindikasi Phishing (Bukan Jaminan Aman)",
            message=(
                "URL tidak terindikasi phishing berdasarkan analisis teks URL. "
                "Status ini merupakan indikasi awal dan bukan jaminan bahwa URL pasti aman. "
                "Navigasi demonstrasi tetap dibatasi pada halaman simulasi lokal."
            ),
            allow_local_simulation=True,
            requires_user_confirmation=False,
            default_navigation_cancelled=False,
            target_local_route="/resmi",
            phishing_probability=prob_phishing,
            recommendation=recommendation,
            event_sequence=seq,
        )

    def record_user_cancellation(self, raw_url: str) -> None:
        """Mencatat pembatalan oleh pengguna setelah peringatan (U05)."""
        self.logger.log_event(
            event_type="USER_DECISION",
            raw_url=raw_url,
            classification=STATUS_PHISHING,
            security_decision="USER_CANCELLED_SIMULATION",
            details={"navigation_executed": False},
        )
