"""Tests for Produck MCP Code Mode client, GitHub 403 handling, secret redaction & audit integrity.

Note: Unit tests isolate transport deterministically; live end-to-end verification
against https://agentic.tryproduck.com/mcp is run separately via scripts/verify_live_mcp.py.
"""
from __future__ import annotations

import json

import pytest

from patchproof.audit import AuditLedger, verify_receipt_chain
from patchproof.config import Settings
from patchproof.orchestrator import _extract_github_owner_repo
from patchproof.produck_mcp import ProduckMCPClient
from patchproof.self_healing import classify_error


def _make_settings(api_key: str = "pdk_unit_test_secret_987654") -> Settings:
    return Settings(
        produck_mcp_url="https://agentic.tryproduck.com/mcp",
        produck_rest_url="https://agentic.tryproduck.com/api/v1",
        produck_api_key=api_key,
        gemini_api_key="",
        groq_api_key="",
        github_token="",
        nvd_api_key="",
    )


def test_discover_security_routes_success_and_receipt():
    secret = "pdk_unit_test_secret_987654"
    ledger = AuditLedger(run_id="mcp-disc", extra_secrets=[secret])
    client = ProduckMCPClient(_make_settings(secret), ledger=ledger)
    client.connected = True
    client.tool_names = ["search", "execute"]

    def fake_rpc(method, params=None, *, is_notification=False):
        assert method == "tools/call"
        assert params["name"] == "search"
        assert "produck.search" in params["arguments"]["code"]
        return (
            200,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "structuredContent": {
                        "result": {
                            "totalServices": 55,
                            "matchedServices": [{"id": "osv", "routes": 1}],
                            "osv": [{"routeId": "osv:post:/v1/query", "method": "POST", "path": "/v1/query", "auth_status": "public"}],
                            "osvQuirks": [],
                            "githubPublic": [{"routeId": "github:get:/repos/{owner}/{repo}/releases/latest", "auth_status": "public"}],
                            "githubTotalCandidates": 15,
                            "githubQuirks": [],
                            "hackernews": [{"routeId": "hackernews:get:/topstories.json", "auth_status": "public"}],
                        },
                        "error": None,
                        "logs": [],
                        "latency_ms": 412,
                    }
                },
            },
            412.0,
        )

    client._rpc = fake_rpc  # type: ignore[method-assign]
    disc, code, lat, st = client.discover_security_routes("PyPI")
    assert st == 200
    assert lat == 412.0
    assert disc["totalServices"] == 55
    assert disc["osv"][0]["routeId"] == "osv:post:/v1/query"
    assert "async () =>" in code
    assert len(ledger.receipts) == 1
    assert ledger.receipts[0].channel == "produck_mcp"
    assert ledger.receipts[0].status == "ok"
    assert secret not in ledger.receipts[0].request_summary
    assert verify_receipt_chain(ledger.receipts)[0] is True
    client.close()


def test_execute_osv_batch_success_and_secret_redaction():
    secret = "pdk_live_secret_token_abcdef"
    ledger = AuditLedger(run_id="mcp-exec", extra_secrets=[secret])
    client = ProduckMCPClient(_make_settings(secret), ledger=ledger)
    client.connected = True

    def fake_rpc(method, params=None, *, is_notification=False):
        assert params["name"] == "execute"
        assert "produck.call" in params["arguments"]["code"]
        return (
            200,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "result": {
                    "structuredContent": {
                        "result": [
                            {
                                "package": "pillow",
                                "ecosystem": "PyPI",
                                "version": "9.0.0",
                                "status": 200,
                                "latency_ms": 300,
                                "body_truncated": False,
                                "error_msg": "",
                                "vuln_count": 1,
                                "vulns": [{"id": "GHSA-test", "aliases": ["CVE-2023-4863"]}],
                            }
                        ],
                        "error": None,
                        "logs": [f"debug Authorization: Bearer {secret}"],
                        "latency_ms": 320,
                    }
                },
            },
            320.0,
        )

    client._rpc = fake_rpc  # type: ignore[method-assign]
    res, samples = client.execute_osv_batch([{"package": "pillow", "ecosystem": "PyPI", "version": "9.0.0"}])
    assert len(res) == 1
    assert res[0]["vuln_count"] == 1
    assert samples[0]["channel"] == "produck_mcp"
    assert ledger.receipts[0].channel == "produck_mcp"
    assert secret not in json.dumps(ledger.receipts[0].model_dump())
    client.close()


def test_execute_sandbox_error_propagates_and_logs():
    ledger = AuditLedger(run_id="mcp-err")
    client = ProduckMCPClient(_make_settings(), ledger=ledger)
    client.connected = True

    def fake_rpc(method, params=None, *, is_notification=False):
        return (
            200,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "result": {
                    "structuredContent": {
                        "result": None,
                        "error": "ReferenceError: badVar is not defined",
                        "logs": [],
                        "latency_ms": 15,
                    }
                },
            },
            15.0,
        )

    client._rpc = fake_rpc  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="Produck execute sandbox error"):
        client.execute_osv_batch([{"package": "requests", "ecosystem": "PyPI", "version": "2.28.0"}])
    assert len(ledger.receipts) == 1
    assert ledger.receipts[0].channel == "produck_mcp"
    client.close()


def test_github_403_transparent_logging_and_recovery_linkage():
    ledger = AuditLedger(run_id="gh-403")
    client = ProduckMCPClient(_make_settings(), ledger=ledger)
    client.connected = True

    def fake_rpc(method, params=None, *, is_notification=False):
        return (
            200,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "result": {
                    "structuredContent": {
                        "result": {
                            "status": 403,
                            "latency_ms": 68,
                            "tag_name": None,
                            "html_url": None,
                            "published_at": None,
                            "message": "API rate limit exceeded for 24.199.122.213",
                        },
                        "error": None,
                        "logs": [],
                        "latency_ms": 70,
                    }
                },
            },
            70.0,
        )

    client._rpc = fake_rpc  # type: ignore[method-assign]
    out, _, fail_seq = client.execute_github_latest_release("python-pillow", "Pillow")
    assert out["status"] == 403
    assert classify_error(out["status"], out["message"]) == "HTTP_403_RATE_LIMIT"
    assert fail_seq == 1
    assert ledger.receipts[0].channel == "produck_mcp"
    assert ledger.receipts[0].status == "error"
    assert ledger.receipts[0].http_status == 403

    # Record transparent direct fallback linked to fail_seq
    rec_fb = ledger.record(
        action="github.release_latest:python-pillow/Pillow",
        channel="direct_public_api",
        provider="github",
        request_summary="GET https://api.github.com/repos/python-pillow/Pillow/releases/latest",
        status="ok",
        http_status=200,
        latency_ms=190.0,
        response_summary='{"tag_name":"12.2.0"}',
        retry_of_seq=fail_seq,
    )
    assert rec_fb.retry_of_seq == 1
    assert rec_fb.channel == "direct_public_api"

    ok, _ = ledger.verify()
    assert ok is True

    # Confirm tampering breaks verification
    tampered = [r.model_dump() for r in ledger.receipts]
    tampered[0]["http_status"] = 200  # trying to hide the 403!
    t_ok, t_msg = verify_receipt_chain(tampered)
    assert t_ok is False
    assert "Tampered" in t_msg
    client.close()


def test_github_403_iserror_envelope_recovers_cleanly():
    """Real produck-api-router v0.2.0 quirk: sets isError=true when inner produck.call returns HTTP 403."""
    ledger = AuditLedger(run_id="gh-403-iserror")
    client = ProduckMCPClient(_make_settings(), ledger=ledger)
    client.connected = True

    inner_json = json.dumps(
        {
            "result": {
                "status": 403,
                "latency_ms": 89,
                "tag_name": None,
                "html_url": None,
                "published_at": None,
                "message": "API rate limit exceeded for 24.199.122.213",
            },
            "error": None,
            "logs": [],
            "latency_ms": 144,
        }
    )

    def fake_rpc(method, params=None, *, is_notification=False):
        return (
            200,
            {
                "jsonrpc": "2.0",
                "id": 5,
                "result": {
                    "isError": True,
                    "content": [{"type": "text", "text": inner_json}],
                },
            },
            144.0,
        )

    client._rpc = fake_rpc  # type: ignore[method-assign]
    out, _, fail_seq = client.execute_github_latest_release("python-pillow", "Pillow")
    assert out["status"] == 403
    assert "rate limit" in out["message"].lower()
    assert fail_seq == 1
    assert ledger.receipts[0].http_status == 403
    assert ledger.receipts[0].status == "error"
    assert ledger.receipts[0].channel == "produck_mcp"
    client.close()


def test_extract_github_owner_repo():
    assert _extract_github_owner_repo({"project_urls": {"Source": "https://github.com/python-pillow/Pillow"}}) == (
        "python-pillow",
        "Pillow",
    )
    assert _extract_github_owner_repo({"repository": {"url": "git+https://github.com/lodash/lodash.git"}}) == (
        "lodash",
        "lodash",
    )
    assert _extract_github_owner_repo({"project_urls": {"Homepage": "https://example.org"}}) is None
