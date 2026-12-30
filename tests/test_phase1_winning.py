"""Regression tests for Phase 1 Winning Improvements:
- Phase A: Produck MCP _rpc() bounded retry, JSON-RPC ID preservation, receipt lineage, no retry on 4xx/notifications.
- Phase B: HackerNews pulse dynamic keywords, specific vs ecosystem classification, URL deduplication, HTML escaping.
- Phase C: Bounded transitive extraction (shared-first, cap=12), deduplication preserving direct scope, remediation safeguard.
"""
from __future__ import annotations

import ast
import html
from pathlib import Path
from typing import Any

import httpx
import pytest

from patchproof.audit import AuditLedger
from patchproof.blast_radius import build_blast_radius
from patchproof.config import Settings
from patchproof.models import DependencyItem, VulnerabilityFinding
from patchproof.orchestrator import (
    _attach_hn_pulse_matches,
    _build_hn_keywords,
    _dedupe_findings,
    _extract_transitive_candidates,
)
from patchproof.produck_mcp import ProduckMCPClient
from patchproof.remediation import compute_remediations, generate_unified_diff


def _settings() -> Settings:
    return Settings(
        produck_mcp_url="https://agentic.tryproduck.com/mcp",
        produck_rest_url="https://agentic.tryproduck.com/api/v1",
        produck_api_key="dummy_unit_test_key_123",
        gemini_api_key="",
        groq_api_key="",
        github_token="",
        nvd_api_key="",
    )


def _load_hn_html_helper():
    app_path = Path(__file__).resolve().parent.parent / "app.py"
    tree = ast.parse(app_path.read_text(encoding="utf-8"))
    ns: dict[str, Any] = {"html": html, "Any": Any}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_format_hn_pulse_html":
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(app_path), "exec"), ns)
    return ns["_format_hn_pulse_html"]


# ── Phase A: Produck MCP _rpc() resilience ───────────────────────────────────
def test_mcp_rpc_timeout_retries_once_preserves_id_and_lineage():
    ledger = AuditLedger(run_id="rpc-timeout")
    client = ProduckMCPClient(_settings(), ledger=ledger, retry_backoff_s=0.0, max_transient_retries=1)
    seen_ids: list[Any] = []

    def fake_post(url, json=None, headers=None):
        seen_ids.append(json.get("id"))
        if len(seen_ids) == 1:
            raise httpx.ReadTimeout("timeout on attempt 1")
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": json["id"], "result": {"content": [{"type": "text", "text": "{}"}]}})

    client._client.post = fake_post  # type: ignore[method-assign]
    client.connected = True
    payload, _, st = client.search_code("async () => ({})", label="test")
    assert st == 200
    assert payload == {}
    assert len(seen_ids) == 2
    assert seen_ids[0] == seen_ids[1]  # exact same JSON-RPC ID preserved!
    assert len(ledger.receipts) == 2
    assert ledger.receipts[0].status == "error"
    assert ledger.receipts[0].http_status is None
    assert ledger.receipts[1].status == "ok"
    assert ledger.receipts[1].retry_of_seq == ledger.receipts[0].seq
    assert ledger.verify()[0] is True
    client.close()


@pytest.mark.parametrize("status_code", [429, 503])
def test_mcp_rpc_retries_transient_http_429_and_503(status_code: int):
    ledger = AuditLedger(run_id=f"rpc-{status_code}")
    client = ProduckMCPClient(_settings(), ledger=ledger, retry_backoff_s=0.0, max_transient_retries=1)
    calls = {"n": 0}

    def fake_post(url, json=None, headers=None):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(status_code, headers={"Retry-After": "0"}, json={"error": "transient"})
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": json["id"], "result": {"tools": []}})

    client._client.post = fake_post  # type: ignore[method-assign]
    st, data, _ = client._rpc("tools/list", {})
    assert calls["n"] == 2
    assert st == 200 and "result" in data
    assert ledger.receipts[0].http_status == status_code
    assert client._last_retry_of_seq == ledger.receipts[0].seq
    assert ledger.verify()[0] is True
    client.close()


def test_mcp_rpc_exhausted_connect_error_raises_and_logs():
    ledger = AuditLedger(run_id="rpc-exhaust")
    client = ProduckMCPClient(_settings(), ledger=ledger, retry_backoff_s=0.0, max_transient_retries=1)
    calls = {"n": 0}

    def always_fail(url, json=None, headers=None):
        calls["n"] += 1
        raise httpx.ConnectError("connection refused")

    client._client.post = always_fail  # type: ignore[method-assign]
    with pytest.raises(httpx.ConnectError):
        client._rpc("tools/call", {"name": "search", "arguments": {"code": "async () => 1"}})
    assert calls["n"] == 2
    assert len(ledger.receipts) == 2
    assert ledger.receipts[1].retry_of_seq == ledger.receipts[0].seq
    assert ledger.verify()[0] is True
    client.close()


@pytest.mark.parametrize("status_code", [400, 401, 403, 404])
def test_mcp_rpc_never_retries_permanent_client_errors(status_code: int):
    ledger = AuditLedger(run_id=f"rpc-perm-{status_code}")
    client = ProduckMCPClient(_settings(), ledger=ledger, retry_backoff_s=0.0, max_transient_retries=1)
    calls = {"n": 0}

    def perm_err(url, json=None, headers=None):
        calls["n"] += 1
        return httpx.Response(status_code, json={"error": "client error"})

    client._client.post = perm_err  # type: ignore[method-assign]
    st, _, _ = client._rpc("tools/list", {})
    assert st == status_code
    assert calls["n"] == 1
    assert len(ledger.receipts) == 0
    client.close()


def test_mcp_rpc_never_retries_notifications():
    ledger = AuditLedger(run_id="rpc-notif")
    client = ProduckMCPClient(_settings(), ledger=ledger, retry_backoff_s=0.0, max_transient_retries=1)
    calls = {"n": 0}

    def fail_notif(url, json=None, headers=None):
        calls["n"] += 1
        return httpx.Response(503, json={"error": "down"})

    client._client.post = fail_notif  # type: ignore[method-assign]
    st, _, _ = client._rpc("notifications/initialized", is_notification=True)
    assert st == 503
    assert calls["n"] == 1
    client.close()


# ── Phase B: HackerNews security pulse ───────────────────────────────────────
def test_hn_keywords_and_specific_vs_ecosystem_matching_dedup():
    f_pillow = VulnerabilityFinding(
        osv_id="GHSA-pil", cve_ids=["CVE-2023-4863"], package_name="pillow", ecosystem="PyPI", installed_version="9.0.0"
    )
    f_req = VulnerabilityFinding(
        osv_id="GHSA-req", cve_ids=["CVE-2023-32681"], package_name="requests", ecosystem="PyPI", installed_version="2.28.0"
    )
    kws = _build_hn_keywords([f_pillow, f_req], "PyPI")
    assert "cve-2023-4863" in kws
    assert "pillow" in kws
    assert "python" in kws

    matches = [
        {"id": 1, "title": "Exploit details for CVE-2023-4863 in Pillow WebP", "url": "https://example.com/a", "score": 250},
        {"id": 1, "title": "Duplicate URL for Pillow", "url": "https://example.com/a", "score": 250},
        {"id": 2, "title": "Show HN: New Python security checklist", "url": "https://example.com/b", "score": 80},
    ]
    pulse = _attach_hn_pulse_matches(matches, [f_pillow, f_req], "PyPI")
    assert len(pulse) == 2  # URL deduplicated!
    assert pulse[0]["match_scope"] == "specific"
    assert pulse[1]["match_scope"] == "ecosystem"
    assert f_pillow.hn_top_urls == ["https://example.com/a"]
    assert f_pillow.hn_mentions == 1
    assert "hackernews_produck_mcp" in f_pillow.sources_used
    assert f_req.hn_mentions == 0  # ecosystem story did NOT falsely attach to requests!


def test_hn_pulse_html_escapes_malicious_title_and_url():
    fmt = _load_hn_html_helper()
    rendered = fmt([
        {
            "title": "<script>alert(1)</script> Pillow <img src=x onerror=1>",
            "url": "javascript:alert(1)",
            "score": 42,
            "match_scope": "specific",
            "matched_terms": ["pillow<b>"],
        }
    ])
    assert "<script>" not in rendered
    assert "<img " not in rendered
    assert "javascript:" not in rendered
    assert 'href="#"' in rendered
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered


# ── Phase C: Bounded transitive vulnerability scanning ───────────────────────
def test_extract_transitive_candidates_shared_first_and_cap_12():
    deps = [
        DependencyItem(raw_line="app-a==1.0.0", name="app-a", canonical_name="app-a", ecosystem="PyPI", version="1.0.0"),
        DependencyItem(raw_line="app-b==1.0.0", name="app-b", canonical_name="app-b", ecosystem="PyPI", version="1.0.0"),
    ]
    shared_node = {"versionKey": {"name": "shared-lib", "version": "1.2.3"}}
    invalid_node = {"versionKey": {"name": "bad-ver", "version": "latest"}}
    raw_graphs = {
        "app-a": {"nodes": [shared_node, invalid_node] + [{"versionKey": {"name": f"lib-{i:02d}", "version": "0.1.0"}} for i in range(10)]},
        "app-b": {"nodes": [shared_node] + [{"versionKey": {"name": f"mod-{i:02d}", "version": "0.2.0"}} for i in range(10)]},
    }
    selected, total = _extract_transitive_candidates(deps, raw_graphs, max_transitive=12)
    assert total == 21  # invalid 'latest' skipped!
    assert len(selected) == 12
    assert selected[0]["package"] == "shared-lib"
    assert selected[0]["pulled_in_by"] == ["app-a", "app-b"]


def test_dedupe_preserves_direct_scope_and_remediation_excludes_transitive():
    direct_f = VulnerabilityFinding(
        osv_id="GHSA-1", cve_ids=["CVE-2024-0001"], package_name="shared", ecosystem="PyPI",
        installed_version="1.0.0", fixed_versions=["1.0.1"], minimal_safe_version="1.0.1", dependency_scope="direct",
    )
    trans_dup = VulnerabilityFinding(
        osv_id="PYSEC-1", cve_ids=["CVE-2024-0001"], package_name="shared", ecosystem="PyPI",
        installed_version="1.0.0", fixed_versions=["1.0.1"], dependency_scope="transitive", pulled_in_by=["app-a"],
    )
    trans_only = VulnerabilityFinding(
        osv_id="GHSA-t", cve_ids=["CVE-2025-9999"], package_name="deep-trans", ecosystem="PyPI",
        installed_version="2.0.0", fixed_versions=["2.0.1"], minimal_safe_version="2.0.1",
        dependency_scope="transitive", pulled_in_by=["app-a"],
    )
    merged = _dedupe_findings([trans_dup, direct_f, trans_only])
    by_pkg = {f.package_name: f for f in merged}
    assert by_pkg["shared"].dependency_scope == "direct"  # never downgraded!
    assert by_pkg["shared"].pulled_in_by == ["app-a"]
    assert by_pkg["deep-trans"].dependency_scope == "transitive"

    deps = [DependencyItem(raw_line="app-a==1.0.0", name="app-a", canonical_name="app-a", ecosystem="PyPI", version="1.0.0")]
    rems = compute_remediations(deps, merged)
    # Only 'shared' (direct) may produce a remediation; 'deep-trans' MUST be excluded!
    assert [r.package_name for r in rems] == ["shared"]
    diff = generate_unified_diff("app-a==1.0.0\n", "requirements.txt", rems)
    assert "deep-trans" not in diff

    # Blast-radius graph still highlights 'deep-trans' as vulnerable pulled by clean 'app-a'
    graphs = {
        "app-a": {
            "nodes": [
                {"versionKey": {"name": "app-a", "version": "1.0.0"}},
                {"versionKey": {"name": "deep-trans", "version": "2.0.0"}},
            ],
            "edges": [{"fromNode": 0, "toNode": 1, "requirement": ">=2.0.0"}],
        }
    }
    nodes, edges = build_blast_radius(deps, graphs, [by_pkg["deep-trans"]])
    nmap = {n["id"]: n for n in nodes}
    assert nmap["deep-trans"]["vulnerable"] is True
    assert "app-a → deep-trans" in nmap["deep-trans"]["exposure_path"]
    assert any(e.vulnerable and e.target == "deep-trans" for e in edges)
