"""Isolasi Browser Simulasi berbasis Playwright BrowserContext dan Intersepsi Rute.

Menerapkan 7 lapisan mekanisme keamanan browser sesuai proposal PhishGuard AI Kelompok 14:
1. Menjalankan sesi uji pada Playwright BrowserContext terisolasi.
2. Intersepsi seluruh permintaan jaringan melalui context.route("**/*", ...).
3. Whitelist ketat hanya untuk origin Flask lokal (127.0.0.1 / localhost) dan rute yang diizinkan.
4. Memblokir seluruh permintaan eksternal via route.abort().
5. Menangani pengalihan halaman (HTTP redirect) dan subresource eksternal.
6. Prinsip fail-closed bila izin navigasi tidak valid.
7. Mencatat secara terpisah jumlah permintaan eksternal yang dicoba, diblokir, dan berhasil keluar (U06).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple
from urllib.parse import urljoin, urlparse

from src.audit_logger import AuditLogger

DEFAULT_ALLOWED_ORIGINS: Set[Tuple[str, str, int]] = {
    ("http", "127.0.0.1", 5050),
    ("http", "localhost", 5050),
}
DEFAULT_ALLOWED_PATHS: Set[str] = {
    "/",
    "/resmi",
    "/phishing-tiruan",
    "/uji-eksternal",
    "/redirect-eksternal",
}


@dataclass
class BrowserNavigationReport:
    allowed_local_requests: int = 0
    external_requests_attempted: int = 0
    external_requests_blocked: int = 0
    external_requests_succeeded: int = 0
    blocked_urls: List[str] = field(default_factory=list)
    allowed_urls: List[str] = field(default_factory=list)
    final_page_title: str = ""
    status: str = "COMPLETED"


class LocalhostNavigationPolicy:
    """Kebijakan whitelist ketat origin dan rute Flask lokal (dapat diuji secara independen)."""

    def __init__(
        self,
        allowed_origins: Set[Tuple[str, str, int]] = DEFAULT_ALLOWED_ORIGINS,
        allowed_paths: Set[str] = DEFAULT_ALLOWED_PATHS,
    ) -> None:
        self.allowed_origins = set(allowed_origins)
        self.allowed_paths = set(allowed_paths)

    def is_allowed(self, request_url: str) -> bool:
        parsed = urlparse(request_url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"

        if (scheme, host, port) not in self.allowed_origins:
            return False
        if path not in self.allowed_paths:
            return False
        return True


def launch_isolated_local_simulation(
    local_route: str,
    raw_inspected_url: str,
    logger: AuditLogger,
    base_url: str = "http://127.0.0.1:5050",
    headless: bool = False,
    wait_ms: int = 4000,
    policy: LocalhostNavigationPolicy | None = None,
) -> BrowserNavigationReport:
    """Membuka halaman simulasi Flask lokal di Chromium yang dikendalikan Playwright.

    URL publik yang dimasukkan pengguna TIDAK PERNAH dibuka; browser hanya diarahkan ke
    rute lokal terverifikasi dengan intersepsi aktif pada seluruh permintaan dan subresource.
    """
    policy = policy or LocalhostNavigationPolicy()
    target_url = f"{base_url.rstrip('/')}/{local_route.lstrip('/')}"
    report = BrowserNavigationReport()

    # Fail-closed sebelum meluncurkan browser jika rute target melanggar whitelist
    if not policy.is_allowed(target_url):
        report.status = "BLOCKED_FAIL_CLOSED"
        report.external_requests_attempted += 1
        report.external_requests_blocked += 1
        logger.log_event(
            event_type="BROWSER_NAVIGATION",
            raw_url=raw_inspected_url,
            classification="POLICY_VIOLATION",
            security_decision="BLOCKED_BEFORE_LAUNCH_FAIL_CLOSED",
            details={"attempted_target": target_url},
        )
        return report

    from playwright.sync_api import sync_playwright

    def handle_route(route) -> None:
        req_url = route.request.url
        if not policy.is_allowed(req_url):
            report.external_requests_attempted += 1
            report.external_requests_blocked += 1
            report.blocked_urls.append(req_url)
            route.abort("blockedbyclient")
            return

        # Inspect redirect hop before Chromium follows Location.
        response = route.fetch(max_redirects=0)
        location = response.headers.get("location")
        if response.status in {301, 302, 303, 307, 308} and location:
            destination = urljoin(req_url, location)
            if not policy.is_allowed(destination):
                report.external_requests_attempted += 1
                report.external_requests_blocked += 1
                report.blocked_urls.append(destination)
                route.fulfill(status=403, body="Blocked external redirect")
                return

        report.allowed_local_requests += 1
        report.allowed_urls.append(req_url)
        route.fulfill(response=response)

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=headless)
        context = browser.new_context(ignore_https_errors=False)
        context.route("**/*", handle_route)
        page = context.new_page()

        def on_response(response) -> None:
            # Verifikasi independen: jika ada respons sukses dari luar whitelist, catat sebagai lolos
            if not policy.is_allowed(response.url):
                report.external_requests_succeeded += 1

        page.on("response", on_response)

        try:
            page.goto(target_url, wait_until="domcontentloaded", timeout=10000)
            report.final_page_title = page.title()
            page.wait_for_timeout(wait_ms)
        except Exception as exc:
            report.status = f"NAVIGATION_STOPPED ({type(exc).__name__})"
        finally:
            context.close()
            browser.close()

    logger.log_event(
        event_type="BROWSER_NAVIGATION",
        raw_url=raw_inspected_url,
        classification="LOCAL_SIMULATION",
        security_decision="ISOLATED_SESSION_COMPLETED",
        details={
            "target_local_route": local_route,
            "allowed_local_requests": report.allowed_local_requests,
            "external_requests_attempted": report.external_requests_attempted,
            "external_requests_blocked": report.external_requests_blocked,
            "external_requests_succeeded": report.external_requests_succeeded,
        },
    )
    return report
