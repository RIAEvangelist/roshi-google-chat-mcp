"""WAI-ARIA, keyboard navigation, responsive overflow, and auto-locale tests."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from gchat_mcp import exporter, hosting, lan_share

ROOT = Path(__file__).resolve().parent.parent
SITE_DIR = ROOT / "site"
HTML_PAGES = (
    "index.html",
    "capabilities.html",
    "workflows.html",
    "privacy.html",
    "tools.html",
    "cli.html",
)


def _extract_script_blocks(html_text: str) -> list[str]:
    return re.findall(r"<script[^>]*>(.*?)</script>", html_text, flags=re.S | re.I)


def test_site_pages_have_skip_links_landmarks_and_i18n_hooks() -> None:
    for name in HTML_PAGES:
        text = (SITE_DIR / name).read_text(encoding="utf-8")
        assert 'class="skip-link" href="#main-content"' in text, f"{name} missing skip-link"
        assert '<main id="main-content" tabindex="-1">' in text, f"{name} missing main landmark"
        assert 'data-i18n="nav_overview"' in text, f"{name} missing nav_overview i18n key"
        assert 'src="app.js"' in text, f"{name} missing app.js script"


def test_index_install_tabs_have_aria_controls_and_labelledby() -> None:
    text = (SITE_DIR / "index.html").read_text(encoding="utf-8")
    assert 'aria-label="Quick install clients"' in text
    for client in ("antigravity", "hermes", "uvx", "codex"):
        assert f'id="tab-{client}"' in text
        assert f'aria-controls="panel-{client}"' in text
        assert f'id="panel-{client}" role="tabpanel" aria-labelledby="tab-{client}"' in text


def test_table_pages_wrap_tables_and_tools_filter_is_labeled() -> None:
    for name in ("privacy.html", "tools.html"):
        text = (SITE_DIR / name).read_text(encoding="utf-8")
        assert '<div class="table-wrap" role="region"' in text, f"{name} missing .table-wrap"
        assert text.count("<table") == text.count('<div class="table-wrap"')

    tools_text = (SITE_DIR / "tools.html").read_text(encoding="utf-8")
    assert '<label class="sr-only" for="tool-filter"' in tools_text
    assert 'id="filter-status" class="sr-only" role="status" aria-live="polite"' in tools_text


def test_site_css_has_focus_overflow_and_rtl_rules() -> None:
    css = (SITE_DIR / "styles.css").read_text(encoding="utf-8")
    for token in (
        ":focus-visible",
        ".skip-link",
        ".sr-only",
        ".site-lang-select",
        ".table-wrap",
        "overflow-wrap: anywhere;",
        "min-width: 0;",
        "max-inline-size: 100%;",
        "text-align: start;",
    ):
        assert token in css, f"Missing CSS safeguard: {token}"


def test_site_app_js_uses_no_innerhtml_and_supports_10_locales(tmp_path: Path) -> None:
    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")
    assert "innerHTML" not in app_js
    assert "navigator.languages" in app_js
    assert "Intl.Locale" in app_js
    assert "ArrowRight" in app_js and "ArrowLeft" in app_js

    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js not installed")

    syntax = subprocess.run([node, "--check", str(SITE_DIR / "app.js")], capture_output=True, text=True)
    assert syntax.returncode == 0, syntax.stderr

    probe = tmp_path / "probe_i18n.js"
    probe.write_text(
        "const fs = require('fs');\n"
        "const listeners = {};\n"
        "global.window = { location: { search: '' }, localStorage: { getItem: () => null, setItem: () => {} }, setTimeout };\n"
        "global.navigator = { languages: ['es-MX', 'en-US'], language: 'es-MX' };\n"
        "global.document = {\n"
        "  documentElement: { lang: 'en', dir: 'ltr' },\n"
        "  addEventListener: (ev, fn) => { listeners[ev] = fn; },\n"
        "  querySelector: () => null,\n"
        "  querySelectorAll: () => [],\n"
        "  getElementById: () => null,\n"
        "  createElement: () => ({ setAttribute: () => {}, appendChild: () => {}, addEventListener: () => {} }),\n"
        "};\n"
        f"eval(fs.readFileSync({json.dumps(str(SITE_DIR / 'app.js'))}, 'utf8'));\n"
        "const i18n = global.window.RoshiGoogleChatSiteI18n;\n"
        "if (i18n.locales.length !== 10) throw new Error('expected 10 locales, got ' + i18n.locales.length);\n"
        "if (i18n.resolveLocale(['es-MX', 'en']) !== 'es') throw new Error('es-MX mismatch');\n"
        "if (i18n.resolveLocale(['zh-TW']) !== 'zh-Hans') throw new Error('zh-TW mismatch');\n"
        "if (i18n.resolveLocale(['ar-SA']) !== 'ar') throw new Error('ar-SA mismatch');\n"
        "i18n.applyLocale('ar', false);\n"
        "if (global.document.documentElement.dir !== 'rtl') throw new Error('rtl mismatch');\n"
        "console.log(JSON.stringify(i18n.locales));\n",
        encoding="utf-8",
    )
    res = subprocess.run([node, str(probe)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    assert json.loads(res.stdout.strip()) == [
        "en", "es", "zh-Hans", "hi", "ar", "pt", "fr", "ja", "ko", "de"
    ]


def test_rendered_ui_templates_have_landmarks_locale_init_and_valid_scripts(tmp_path: Path) -> None:
    setup_html = hosting.render_setup_html(
        {"hosting_mode": "local_only", "canonical_url": "https://roshi.chat.local/"},
        state_dir=tmp_path,
    )
    dash_html = hosting.render_dashboard_html(
        {
            "hosting_mode": "local_only",
            "bind_host": "127.0.0.1",
            "canonical_url": "https://roshi.chat.local/",
            "server_manager_url": "https://roshi.servers.local/",
        }
    )
    pairing_html = lan_share.render_lan_signin_gate_html(
        "Roshi Google Chat", canonical_hostname="roshi.chat.local"
    ).decode("utf-8")
    export_html = exporter._render_html(
        {"display_name": "Sangha QA"},
        [{"thread_id": "threads/1", "sender_name": "Roshi", "text": "Hello", "timestamp": "2026-12-25T00:00:00Z"}],
        [],
    )

    for label, html_doc, main_id in (
        ("setup", setup_html, "setup-main"),
        ("dashboard", dash_html, "dashboard-main"),
        ("pairing", pairing_html, "main-content"),
        ("export", export_html, "main-content"),
    ):
        assert f'href="#{main_id}"' in html_doc, f"{label} missing skip-link"
        assert f'id="{main_id}" tabindex="-1"' in html_doc, f"{label} missing main landmark"
        assert "Intl.Locale" in html_doc, f"{label} missing auto-locale init"

    node = shutil.which("node")
    if node:
        combined = setup_html + "\n" + dash_html + "\n" + pairing_html + "\n" + export_html
        for idx, block in enumerate(_extract_script_blocks(combined)):
            script_file = tmp_path / f"ui_block_{idx}.js"
            script_file.write_text(block, encoding="utf-8")
            chk = subprocess.run([node, "--check", str(script_file)], capture_output=True, text=True)
            assert chk.returncode == 0, f"Script block {idx} failed node --check: {chk.stderr}"
