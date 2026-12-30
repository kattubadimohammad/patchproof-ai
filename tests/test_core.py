"""Core unit & integrity tests for PatchProof AI (zero mocks of vulnerability data)."""
from __future__ import annotations

import json

from patchproof.audit import AuditLedger, sanitize_text, verify_receipt_chain
from patchproof.models import DependencyItem, VulnerabilityFinding
from patchproof.parsers import detect_and_parse, parse_github_repo
from patchproof.remediation import compute_remediations, generate_unified_diff, pick_minimal_fixed_version
from patchproof.self_healing import (
    classify_error,
    detect_stub_or_version_mismatch,
    generate_candidate_names,
    normalize_version_for_retry,
)


def test_parse_requirements_and_messy_aliases():
    sample = """
    # Production web stack
    PIL==9.0.0
    sklearn==1.0.2
    requests==2.31.0  # HTTP client
    PyYAML>=5.4.1
    """
    itype, eco, deps, cves = detect_and_parse(sample, "requirements.txt")
    assert itype == "requirements.txt"
    assert eco == "PyPI"
    assert [d.name for d in deps] == ["PIL", "sklearn", "requests", "PyYAML"]
    assert deps[0].version == "9.0.0"
    assert deps[2].version == "2.31.0"
    assert cves == []


def test_parse_package_json():
    pkg = json.dumps({"dependencies": {"lodash": "^4.17.15", "@scope/pkg": "~1.2.3"}, "devDependencies": {"jest": "29.0.0"}})
    itype, eco, deps, _ = detect_and_parse(pkg, "package.json")
    assert itype == "package.json"
    assert eco == "npm"
    assert deps[0].name == "lodash"
    assert deps[0].version is None
    assert deps[0].specifier == "^4.17.15"
    assert deps[0].version_is_exact is False
    assert deps[1].version is None
    assert deps[1].specifier == "~1.2.3"
    assert deps[1].version_is_exact is False
    assert deps[2].source == "dev"
    assert deps[2].version == "29.0.0"
    assert deps[2].version_is_exact is True


def test_parse_github_repo():
    assert parse_github_repo("https://github.com/octocat/Hello-World") == ("octocat", "Hello-World")
    assert parse_github_repo("pallets/flask") == ("pallets", "flask")
    assert parse_github_repo("not a repo") is None


def test_audit_sanitization_and_tamper_detection():
    secret = "pdk_live_supersecret123456"
    clean, redactions = sanitize_text(
        f'Authorization: Bearer {secret} path=C:\\Users\\Alice\\project?api_key=abcdef123456',
        extra_secrets=[secret],
    )
    assert secret not in clean
    assert "Alice" not in clean
    assert "abcdef123456" not in clean
    assert redactions >= 3

    ledger = AuditLedger(run_id="test-run", extra_secrets=[secret])
    ledger.record(
        action="mcp.search",
        channel="produck_mcp",
        provider="produck",
        request_summary=f"Bearer {secret}",
        status="ok",
        response_summary="found 1 route",
    )
    ledger.record(
        action="cisa_kev.catalog",
        channel="direct_public_api",
        provider="cisa_kev",
        request_summary="GET cisa.gov",
        status="ok",
        response_summary="loaded",
    )
    ok, _ = ledger.verify()
    assert ok is True

    # Tamper with receipt #1 and confirm chain verification CATCHES IT
    tampered = [r.model_dump() for r in ledger.receipts]
    tampered[0]["response_summary"] = "fake altered output"
    ok_after, msg = verify_receipt_chain(tampered)
    assert ok_after is False
    assert "Tampered" in msg


def test_self_healing_candidates_and_version_norm():
    cands = dict(generate_candidate_names("PIL", "PyPI"))
    assert "Pillow" in cands
    cands2 = dict(generate_candidate_names("my_pkg", "PyPI"))
    assert "my-pkg" in cands2
    assert normalize_version_for_retry("^4.17.20") == "4.17.20"
    assert normalize_version_for_retry("9.0.*") == "9.0"
    assert classify_error(429, "Too Many Requests") == "HTTP_429_RATE_LIMIT"
    assert classify_error(404, "Not Found") == "HTTP_404_NOT_FOUND"


def test_minimal_remediation_and_diff():
    ver, bump = pick_minimal_fixed_version("2.28.0", ["2.31.0", "3.0.0", "2.32.4"])
    assert ver == "2.31.0"
    assert bump == "minor"

    deps = [DependencyItem(raw_line="requests==2.28.0", name="requests", ecosystem="PyPI", version="2.28.0")]
    findings = [
        VulnerabilityFinding(
            osv_id="GHSA-xxxx",
            cve_ids=["CVE-2023-32681"],
            package_name="requests",
            ecosystem="PyPI",
            installed_version="2.28.0",
            minimal_safe_version="2.31.0",
            bump_type="minor",
            in_cisa_kev=False,
            epss_score=0.05,
            blast_radius_count=3,
        )
    ]
    rems = compute_remediations(deps, findings)
    assert len(rems) == 1
    assert rems[0].to_version == "2.31.0"
    diff = generate_unified_diff("requests==2.28.0\n", "requirements.txt", rems)
    assert "-requests==2.28.0" in diff
    assert "+requests==2.31.0" in diff


def test_detect_stub_and_version_mismatch_and_alias_diff():
    err, sug, _ = detect_stub_or_version_mismatch(
        "sklearn",
        "1.0.2",
        {"summary": "deprecated sklearn package, use scikit-learn instead", "releases": ["0.0.post12"]},
        "PyPI",
    )
    assert err == "DEPRECATED_STUB_PACKAGE"
    assert sug == "scikit-learn"

    err2, sug2, _ = detect_stub_or_version_mismatch(
        "PIL",
        "9.0.0",
        {"summary": "Python Imaging Library", "latest_version": "1.1.6", "releases": ["1.1.6"]},
        "PyPI",
    )
    assert err2 == "VERSION_NOT_IN_RELEASES"
    assert sug2 == "Pillow"

    deps = [DependencyItem(raw_line="PIL==9.0.0", name="PIL", canonical_name="Pillow", ecosystem="PyPI", version="9.0.0")]
    findings = [
        VulnerabilityFinding(
            osv_id="GHSA-pil",
            cve_ids=["CVE-2022-22817"],
            package_name="Pillow",
            ecosystem="PyPI",
            installed_version="9.0.0",
            minimal_safe_version="9.0.1",
            bump_type="patch",
        )
    ]
    rems = compute_remediations(deps, findings)
    diff = generate_unified_diff("PIL==9.0.0\n", "requirements.txt", rems, alias_map={"PIL": "Pillow"})
    assert "-PIL==9.0.0" in diff
    assert "+Pillow==9.0.1" in diff
