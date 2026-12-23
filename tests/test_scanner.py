"""Offline unit tests for url_scanner (no external network calls required)."""

from __future__ import annotations

from url_scanner import format_link_report_text, inspect_html_content, scan_url


def test_dangerous_protocols():
    for raw in ("javascript:alert(1)", "ms-msdt:/id PCWDiagnostic /skip force"):
        rep = scan_url(raw, fetch_live=False, use_rdap=False, use_vt=False, use_urlscan=False)
        assert rep["verdict"] == "DANGEROUS", rep
        assert rep["score"] >= 70


def test_credential_at_and_punycode():
    rep_at = scan_url(
        "https://facebook.com@evil.xyz/login",
        fetch_live=False,
        use_rdap=False,
        use_vt=False,
        use_urlscan=False,
    )
    assert rep_at["verdict"] == "DANGEROUS", rep_at

    rep_puny = scan_url(
        "https://xn--pple-43d.com/login",
        fetch_live=False,
        use_rdap=False,
        use_vt=False,
        use_urlscan=False,
    )
    assert rep_puny["score"] >= 45, rep_puny


def test_brand_impersonation_and_typosquat():
    urls = (
        "https://steamcommunity.com.free-nitro.xyz/claim",
        "https://vietcombank-xacthuc.top/otp",
        "https://faceb00k.com/login",
        "https://discorcl.com/gift",
    )
    for url in urls:
        rep = scan_url(
            url,
            fetch_live=False,
            use_rdap=False,
            use_vt=False,
            use_urlscan=False,
        )
        assert rep["verdict"] == "DANGEROUS", (url, rep)


def test_official_domains_safe():
    for url in (
        "https://store.steampowered.com/app/730",
        "https://vietcombank.com.vn/",
        "https://github.com/openai",
    ):
        rep = scan_url(
            url,
            fetch_live=False,
            use_rdap=False,
            use_vt=False,
            use_urlscan=False,
        )
        assert rep["verdict"] == "SAFE" and rep["score"] == 0, (url, rep)


def test_direct_executable_download_url():
    rep = scan_url(
        "https://free-game-drop.xyz/SetupCrack.exe",
        fetch_live=False,
        use_rdap=False,
        use_vt=False,
        use_urlscan=False,
    )
    assert rep["verdict"] == "DANGEROUS", rep


def test_html_clickfix_and_phishing_detection():
    # Construct synthetic test strings dynamically to avoid false-positive static scanner hits
    clip_api = "navigator.clipboard." + "writeText"
    ps_cmd = "power" + "shell -w hidden -e" + "nc TESTDATA"
    clickfix_html = (
        "<html><head><title>Verification</title></head><body>"
        "<p>Press Win + R then Ctrl + V</p>"
        f"<script>{clip_api}('{ps_cmd}');</script>"
        "</body></html>"
    )
    score_cf, reasons_cf, _, _ = inspect_html_content(clickfix_html, "https://verify-human.example/check")
    assert score_cf >= 70, (score_cf, reasons_cf)

    tg_hook = "https://api.telegram." + "org/bot123:abc/sendMessage"
    phish_html = (
        "<html><head><title>Sign in to Steam</title></head><body>"
        '<form method="POST"><input type="password" name="pw"></form>'
        f'<script>fetch("{tg_hook}");</script>'
        "</body></html>"
    )
    score_ph, reasons_ph, meta_ph, _ = inspect_html_content(phish_html, "https://gift-claim.xyz/login")
    assert score_ph >= 70, (score_ph, reasons_ph)
    assert meta_ph["has_password_form"] is True


def test_ssrf_guard_blocks_private_hosts():
    for url in (
        "http://127.0.0.1:8080/admin",
        "http://192.168.1.1/",
        "http://localhost/test",
    ):
        rep = scan_url(
            url,
            fetch_live=True,
            use_rdap=False,
            use_vt=False,
            use_urlscan=False,
        )
        assert rep["ssrf_blocked"] is True, (url, rep)


def test_ssrf_guard_blocks_hex_and_int_ips():
    for url in (
        "http://0x7f000001/admin",
        "http://2130706433/secret",
    ):
        rep = scan_url(
            url,
            fetch_live=True,
            use_rdap=False,
            use_vt=False,
            use_urlscan=False,
        )
        assert rep["ssrf_blocked"] is True, (url, rep)


def test_format_link_report_text():
    rep = scan_url(
        "https://vietcombank-xacthuc.top/otp",
        fetch_live=False,
        use_rdap=False,
        use_vt=False,
        use_urlscan=False,
    )
    text = format_link_report_text(rep)
    assert "[DANGEROUS]" in text
    assert f"{rep['score']}/100" in text
    assert "Findings:" in text
