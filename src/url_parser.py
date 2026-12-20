"""Validasi struktur URL, ekstraksi fitur leksikal teks URL, dan sanitasi log.

Sesuai proposal PhishGuard AI Kelompok 14:
- Hanya memproses teks URL tanpa mengakses situs tujuan.
- Ekstraksi fitur identik saat pelatihan dan prediksi (mencegah data leakage).
- Sanitasi parameter/token sensitif sebelum dicatat ke log audit (U09).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Dict, List, Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

SPECIAL_CHARS = set("@?=-_%&+#~!$*,;:'()")
SENSITIVE_QUERY_KEYS = {
    "token",
    "access_token",
    "auth",
    "apikey",
    "api_key",
    "key",
    "secret",
    "password",
    "pass",
    "pwd",
    "session",
    "session_id",
    "sid",
    "otp",
    "code",
    "credential",
    "email",
    "phone",
}

LEXICAL_FEATURE_NAMES: List[str] = [
    "url_length",
    "dot_count",
    "digit_count",
    "hyphen_count",
    "special_char_count",
    "has_ip_host",
    "subdomain_count",
    "path_length",
    "query_length",
    "is_https",
    "has_at_symbol",
    "host_length",
]


@dataclass(frozen=True)
class ParsedURLResult:
    is_valid: bool
    normalized_url: str
    scheme: str
    hostname: str
    registered_domain: str
    path: str
    query: str
    error_reason: Optional[str] = None


def _is_ip_address(host: str) -> bool:
    clean_host = host.strip("[]")
    try:
        ipaddress.ip_address(clean_host)
        return True
    except ValueError:
        return False


def extract_registered_domain(hostname: str) -> str:
    """Mengambil domain utama sederhana untuk kebutuhan pemisahan data berbasis domain."""
    host = hostname.lower().strip(".")
    if not host or _is_ip_address(host) or host == "localhost":
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    # Tangani akhiran dua tingkat umum di Indonesia dan internasional
    two_level_tlds = {"co.id", "ac.id", "go.id", "or.id", "sch.id", "web.id", "co.uk", "com.au"}
    last_two = ".".join(parts[-2:])
    if last_two in two_level_tlds and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def validate_and_parse_url(raw_url: str) -> ParsedURLResult:
    """Memvalidasi masukan URL sebagai teks tanpa melakukan koneksi jaringan (U01)."""
    if not isinstance(raw_url, str):
        return ParsedURLResult(False, "", "", "", "", "", "", "Masukan bukan teks.")

    candidate = raw_url.strip()
    if not candidate:
        return ParsedURLResult(False, "", "", "", "", "", "", "URL kosong.")

    if any(ch.isspace() for ch in candidate):
        return ParsedURLResult(False, "", "", "", "", "", "", "URL mengandung spasi yang tidak valid.")

    # Wajib memiliki skema http atau https agar jelas dan aman
    parsed = urlparse(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return ParsedURLResult(
            False, "", scheme, "", "", "", "",
            "Skema URL tidak valid. Gunakan awalan http:// atau https://."
        )

    hostname = (parsed.hostname or "").lower().strip()
    if not hostname:
        return ParsedURLResult(False, "", scheme, "", "", "", "", "Host atau domain URL tidak ditemukan.")

    if hostname != "localhost" and not _is_ip_address(hostname):
        if "." not in hostname or hostname.startswith(".") or hostname.endswith("."):
            return ParsedURLResult(False, "", scheme, hostname, "", "", "", "Format domain tidak valid.")
        if not re.match(r"^[a-z0-9.-]+$", hostname):
            return ParsedURLResult(False, "", scheme, hostname, "", "", "", "Host mengandung karakter tidak valid.")

    reg_domain = extract_registered_domain(hostname)
    return ParsedURLResult(
        is_valid=True,
        normalized_url=candidate,
        scheme=scheme,
        hostname=hostname,
        registered_domain=reg_domain,
        path=parsed.path or "",
        query=parsed.query or "",
        error_reason=None,
    )


def extract_lexical_features(url: str) -> Dict[str, float]:
    """Mengekstrak fitur leksikal murni dari teks URL (konsisten untuk train dan predict)."""
    parsed = urlparse(url.strip())
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    has_ip = 1.0 if (hostname and _is_ip_address(hostname)) else 0.0
    if has_ip or hostname in ("", "localhost"):
        subdomain_count = 0.0
    else:
        reg_domain = extract_registered_domain(hostname)
        if hostname == reg_domain:
            subdomain_count = 0.0
        else:
            prefix = hostname[: -(len(reg_domain) + 1)]
            subdomain_count = float(len([p for p in prefix.split(".") if p]))

    return {
        "url_length": float(len(url)),
        "dot_count": float(url.count(".")),
        "digit_count": float(sum(ch.isdigit() for ch in url)),
        "hyphen_count": float(url.count("-")),
        "special_char_count": float(sum(ch in SPECIAL_CHARS for ch in url)),
        "has_ip_host": has_ip,
        "subdomain_count": subdomain_count,
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "is_https": 1.0 if parsed.scheme.lower() == "https" else 0.0,
        "has_at_symbol": 1.0 if "@" in url else 0.0,
        "host_length": float(len(hostname)),
    }


def sanitize_url_for_log(raw_url: str) -> str:
    """Menyamarkan query atau token sensitif serta userinfo pada URL sebelum disimpan ke log (U09)."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        return "[EMPTY_OR_INVALID]"

    parsed = urlparse(raw_url.strip())
    # Hapus kredensial user:pass@ bila ada di netloc
    netloc = parsed.netloc
    if "@" in netloc:
        netloc = "[REDACTED_CRED]@" + netloc.split("@", 1)[1]

    sanitized_query = ""
    if parsed.query:
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        redacted_pairs = []
        for k, v in pairs:
            k_low = k.lower()
            is_sensitive_key = (
                k_low in SENSITIVE_QUERY_KEYS
                or any(tok in k_low for tok in ("token", "pass", "secret", "key", "auth", "sess", "otp"))
            )
            if is_sensitive_key or len(v) >= 16:
                redacted_pairs.append((k, "[REDACTED]"))
            else:
                redacted_pairs.append((k, "[MASKED_PARAM]"))
        sanitized_query = urlencode(redacted_pairs, safe="[]_")

    # Hapus fragment (#...) karena sering membawa access_token pada OAuth
    sanitized_fragment = "[REDACTED]" if parsed.fragment else ""
    return urlunparse((parsed.scheme, netloc, parsed.path, "", sanitized_query, sanitized_fragment))
