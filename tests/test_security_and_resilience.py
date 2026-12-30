"""Regression tests for HTML escaping (Tabs 3 & 4), handoff badges, transient network retry,
and graceful degradation inside SecurityEnrichers.
"""
from __future__ import annotations

import ast
import html
import json
from pathlib import Path
from typing import Any

import httpx

from patchproof.audit import AuditLedger
from patchproof.enrichers import SecurityEnrichers
from patchproof.models import HealingEvent


def _load_app_html_helpers() -> dict[str, Any]:
    """Load pure HTML formatting functions from app.py without executing Streamlit top-level UI."""
    app_path = Path(__file__).resolve().parent.parent / "app.py"
    tree = ast.parse(app_path.read_text(encoding="utf-8"))
    wanted = {"_format_healing_card_html", "_format_execute_card_html"}
    ns: dict[str, Any] = {"html": html, "json": json, "Any": Any}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in wanted:
            mod = ast.Module(body=[node], type_ignores=[])
            exec(compile(mod, str(app_path), "exec"), ns)
    return ns


def test_healing_card_escapes_xss_and_renders_handoff_badge():
    ns = _load_app_html_helpers()
    fmt = ns["_format_healing_card_html"]
    ev = HealingEvent(
        step="github_release_lookup",
        target='pkg<img src=x onerror=alert(1)>',
        error_class="HTTP_403_RATE_LIMIT",
        failure_summary="<script>evil()</script>",
        attempt_number=1,
        diagnosis="bad <b>msg</b>",
        repair_action='retry "x" <svg onload=1>',
        before_query="before<script>1</script>",
        after_query="after<img src=y>",
        recovered=False,
        recovery_evidence="Fallback returned HTTP 404; attempting Git tags fallback.",
    )
    card_html, before_html, after_html = fmt(6, ev, handoff_to=7)
    combined = card_html + before_html + after_html
    assert "<script>" not in combined
    assert "<img " not in combined
    assert "<svg " not in combined
    assert "&lt;script&gt;evil()&lt;/script&gt;" in card_html
    assert "&lt;img src=x onerror=alert(1)&gt;" in card_html
    assert "HANDED OFF → #7 (/tags)" in card_html


def test_execute_card_escapes_untrusted_hn_headlines():
    ns = _load_app_html_helpers()
    fmt = ns["_format_execute_card_html"]
    sample = {
        "label": "hackernews_pulse <b>x</b>",
        "route_id": "hackernews:get:/topstories.json",
        "http_status": 200,
        "latency_ms": 112.4,
        "items": [{"top_headline": "<img src=x onerror=alert(2)>"}],
    }
    card_html = fmt(sample)
    assert "<img " not in card_html
    assert "<b>x</b>" not in card_html
    assert "&lt;img src=x onerror=alert(2)&gt;" in card_html
    assert "HTTP 200" in card_html


def test_timeout_retries_once_and_recovers_with_receipt_lineage():
    ledger = AuditLedger(run_id="timeout-recover")
    enrichers = SecurityEnrichers(ledger=ledger, retry_backoff_s=0.0, max_transient_retries=1)
    calls = {"n": 0}

    def fake_get(url, headers=None):
        calls["n"] += 1
        if calls["n"] == 1:
            raise httpx.ReadTimeout("timed out after 20s")
        return httpx.Response(200, json={"info": {"name": "requests", "version": "2.33.0"}, "releases": {"2.33.0": []}})

    enrichers._client.get = fake_get  # type: ignore[method-assign]
    st, data = enrichers.lookup_registry("requests", "PyPI")
    assert calls["n"] == 2
    assert st == 200
    assert data["canonical_name"] == "requests"
    assert len(ledger.receipts) == 2
    assert ledger.receipts[0].status == "error"
    assert ledger.receipts[0].http_status is None
    assert "ReadTimeout" in ledger.receipts[0].response_summary
    assert ledger.receipts[1].status == "ok"
    assert ledger.receipts[1].retry_of_seq == ledger.receipts[0].seq
    assert ledger.verify()[0] is True
    enrichers.close()


def test_persistent_connect_error_degrades_gracefully():
    ledger = AuditLedger(run_id="conn-fail")
    enrichers = SecurityEnrichers(ledger=ledger, retry_backoff_s=0.0, max_transient_retries=1)

    def always_fail(url, headers=None):
        raise httpx.ConnectError("DNS lookup failed")

    enrichers._client.get = always_fail  # type: ignore[method-assign]

    kev_map, kev_date, kev_count = enrichers.fetch_cisa_kev()
    assert kev_map == {} and kev_date is None and kev_count == 0
    assert enrichers.fetch_epss_batch(["CVE-2023-4863"]) == {}
    g = enrichers.fetch_deps_dev_graph("requests", "PyPI", "2.28.0")
    assert g["nodes"] == [] and g["edges"] == [] and g["status"] == 0
    assert all(r.status == "error" for r in ledger.receipts)
    assert len(ledger.receipts) == 6  # 2 attempts each across 3 feeds
    assert ledger.verify()[0] is True
    enrichers.close()


def test_http_429_and_503_retry_once_and_record_honest_status():
    ledger = AuditLedger(run_id="transient-http")
    enrichers = SecurityEnrichers(ledger=ledger, retry_backoff_s=0.0, max_transient_retries=1)
    seq = {"n": 0}

    def fake_post(url, json=None, headers=None):
        seq["n"] += 1
        if seq["n"] == 1:
            return httpx.Response(429, headers={"Retry-After": "0"}, json={"error": "rate limited"})
        return httpx.Response(200, json={"vulns": [{"id": "GHSA-ok"}]})

    enrichers._client.post = fake_post  # type: ignore[method-assign]
    st, data = enrichers.osv_query("requests", "PyPI", "2.28.0")
    assert seq["n"] == 2
    assert st == 200 and len(data["vulns"]) == 1
    assert ledger.receipts[0].http_status == 429
    assert ledger.receipts[1].retry_of_seq == ledger.receipts[0].seq

    # Persistent 503 returns 503 honestly without fabricating success
    def always_503(url, headers=None):
        return httpx.Response(503, json={"error": "service unavailable"})

    enrichers._client.get = always_503  # type: ignore[method-assign]
    st2, meta = enrichers.lookup_registry("pillow", "PyPI")
    assert st2 == 503 and meta == {}
    assert ledger.receipts[-1].http_status == 503
    assert ledger.receipts[-1].status == "error"
    assert ledger.verify()[0] is True
    enrichers.close()
