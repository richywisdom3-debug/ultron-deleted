"""Drainer page hygiene (T13 / T5-T6): self-hosted only, no CDN, no third-party calls."""
from __future__ import annotations

import re
from pathlib import Path

STATIC = Path(__file__).resolve().parents[1] / "drainer" / "static" / "page.html"


def test_page_has_no_external_urls():
    html = STATIC.read_text(encoding="utf-8")
    urls = re.findall(r"https?://[^\s\"'<>]+", html)
    assert urls == [], f"unexpected third-party URLs: {urls}"


def test_page_has_no_cdn_or_font_links():
    html = STATIC.read_text(encoding="utf-8").lower()
    for token in ("googleapis", "gstatic", "cdn.", "unpkg", "jsdelivr", "cloudflare", "walletconnect"):
        assert token not in html, token


def test_page_uses_only_injected_provider():
    html = STATIC.read_text(encoding="utf-8")
    assert "window.ethereum" in html
    assert "eth_requestAccounts" in html
    assert "eth_signTypedData_v4" in html
    assert "window.ethereum.request" in html


def test_page_makes_only_relative_fetches_to_operator_origin():
    html = STATIC.read_text(encoding="utf-8")
    # all API accesses go through API_BASE = window.location.origin
    assert "window.location.origin" in html
    fetches = re.findall(r"fetch\(([^,)]+)", html)
    assert fetches, "page must call the operator API"
    for arg in fetches:
        assert arg.strip().startswith("API_BASE"), arg


def test_page_has_no_cookies_or_localstorage():
    html = STATIC.read_text(encoding="utf-8").lower()
    assert "localstorage" not in html
    assert "document.cookie" not in html
    assert "sessionstorage" not in html


def test_page_has_no_vendor_kit_fingerprints():
    html = STATIC.read_text(encoding="utf-8").lower()
    for token in ("inferno", "pink", "ms bundle", "walletconnect"):
        assert token not in html
