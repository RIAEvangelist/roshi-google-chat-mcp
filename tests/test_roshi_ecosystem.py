from __future__ import annotations

import ssl
import urllib.parse
import urllib.request
from unittest import mock

from gchat_mcp import roshi_ecosystem as eco


def test_canonical_https_defaults() -> None:
    assert eco.SERVER_MANAGER_URL == "https://roshi.servers.local"
    assert eco.MODEL_MANAGER_URL == "https://roshi.models.local"
    assert eco.SPEECH_DAEMON_URL == "https://roshi.speech.local"
    assert eco.AGENT_BOARD_URL == "https://roshi.board.local"
    assert eco.CANONICAL_HOSTNAMES["roshi-google-chat-mcp"] == "roshi.chat.local"


def test_local_opener_bypasses_proxies_and_uses_ssl_context(monkeypatch) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:8080")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:8080")
    eco._CACHED_OPENER = None
    eco._CACHED_CA_MTIME = None
    opener = eco._get_local_opener()
    proxy_handlers = [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)]
    https_handlers = [h for h in opener.handlers if isinstance(h, urllib.request.HTTPSHandler)]
    assert all(not h.proxies for h in proxy_handlers)
    assert https_handlers and isinstance(https_handlers[0]._context, ssl.SSLContext)


def test_http_json_prefers_https_and_falls_back_silently_only_on_failure() -> None:
    seen_urls: list[str] = []

    def _ok_https(_opener, _method, url, _data, _headers, _timeout):
        seen_urls.append(url)
        return {"status": "ok"}

    with mock.patch.object(eco, "_http_json_once", side_effect=_ok_https):
        res = eco._http_json("GET", "https://roshi.servers.local/api/v1/health")
    assert res == {"status": "ok"}
    assert seen_urls == ["https://roshi.servers.local/api/v1/health"]

    seen_urls.clear()

    def _fail_https_then_loopback(_opener, _method, url, _data, _headers, _timeout):
        seen_urls.append(url)
        if url.startswith("https://"):
            return None
        return {"status": "ok"}

    with mock.patch.object(eco, "_http_json_once", side_effect=_fail_https_then_loopback):
        res = eco._http_json("GET", "https://roshi.servers.local/api/v1/health")
    assert res == {"status": "ok"}
    assert len(seen_urls) == 2
    assert seen_urls[0] == "https://roshi.servers.local/api/v1/health"
    fb = urllib.parse.urlsplit(seen_urls[1])
    assert fb.scheme == "http"
    assert fb.hostname == "127.0.0.1"
    assert fb.port == 8790
    assert fb.path == "/api/v1/health"
