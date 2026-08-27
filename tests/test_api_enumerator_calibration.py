"""Regression tests for the api_enumerator soft-404/catch-all calibration and the
POST-probe + body-based auth-comparison fixes.

Simulates the oky target: a default-vhost catch-all that answers every GET (and
most methods) with one uniform page, while the real /oky/open-service/exchange
handler only responds to POST and enforces auth (distinct body for a valid token).
"""

import httpx
import pytest

from redblade.core.api_enumerator import ApiEnumerator

CATCHALL = b"<html><body>catch-all front controller default page padding</body></html>"
VALID = "realtoken123"


def _handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    auth = request.headers.get("authorization", "")
    if path == "/oky/open-service/exchange" and request.method == "POST":
        if auth == f"Bearer {VALID}":
            return httpx.Response(200, content=b'{"ok":true,"txid":42,"balance":1000}')
        return httpx.Response(401, content=b'{"error":"unauthorized"}')
    return httpx.Response(200, content=CATCHALL)


@pytest.fixture
def enumerator(monkeypatch):
    def fake_client(self):
        return httpx.Client(transport=httpx.MockTransport(_handler), follow_redirects=False)
    monkeypatch.setattr(ApiEnumerator, "_client", fake_client)
    return ApiEnumerator("https://apimaster.oky.app", auth_token=VALID)


def test_calibration_and_post_auth(enumerator):
    res = enumerator.run_full(
        known_endpoints=["/oky/open-service/exchange", "/oky/open-service/status"],
        max_fuzz_paths=10,
    )
    eps = {x["path"]: x for x in res["endpoints"]}

    # Fix 1: baseline captured, and catch-all fuzz paths discarded.
    assert res["baseline"]["get"] is not None
    junk = [p for p in eps if p.startswith(("/api", "/v1", "/v2", "/rest"))]
    assert junk == [], f"catch-all paths were not filtered: {junk}"

    # Fix 2 + 4: POST reaches the real handler -> requires_post; GET-only catch-all -> is_catch_all.
    exch = eps["/oky/open-service/exchange"]
    assert exch["requires_post"] is True
    assert exch["is_catch_all"] is False
    stat = eps["/oky/open-service/status"]
    assert stat["requires_post"] is False
    assert stat["is_catch_all"] is True

    # Fix 3: auth tested with POST and enforcement detected via body difference.
    a = res["auth"]["/oky/open-service/exchange"]
    assert a["method"] == "POST"
    assert a["auth_enforced"] is True
    assert a["auth_differentiates"] is True

    # A pure catch-all endpoint (even WITH a valid token) is reported as
    # indeterminate (auth_enforced=None), NOT as auth_enforced=False — otherwise the
    # phase re-emits the graybox false "no enforced authentication" HIGH finding.
    s = res["auth"]["/oky/open-service/status"]
    assert s["matches_baseline"] is True
    assert s["auth_enforced"] is None
    assert s["auth_enforced"] is not False
