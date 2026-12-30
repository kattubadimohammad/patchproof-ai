"""Focused AppSec regression tests for CVSS v3.0/3.1 parsing and exact-only version constraints."""
from __future__ import annotations

import json

from patchproof.models import VulnerabilityFinding
from patchproof.orchestrator import (
    _compute_cvss3_base_score,
    _dedupe_findings,
    _extract_cvss_details,
)
from patchproof.parsers import clean_npm_version, parse_package_json, parse_pyproject_toml, parse_requirements_txt


# ── CVSS 3.0 / 3.1 vector parsing ────────────────────────────────────────────
def test_cvss3_base_score_known_first_org_vectors():
    assert _compute_cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H") == 8.8
    assert _compute_cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert _compute_cvss3_base_score("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N") == 1.8
    # Scope changed (Log4Shell-style)
    assert _compute_cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    # CVSS 3.0 supported identically
    assert _compute_cvss3_base_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8


def test_cvss_precedence_v4_graceful_and_estimate_label():
    # 1. Numeric score takes precedence over vector string
    score, label, src = _extract_cvss_details(
        {
            "database_specific": {"cvss_score": 8.2, "severity": "HIGH"},
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"}],
        }
    )
    assert (score, label, src) == (8.2, "HIGH", "numeric")

    # 2. Vector parsed when no numeric score exists (even with NO severity label!)
    score2, label2, src2 = _extract_cvss_details(
        {
            "database_specific": {},
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        }
    )
    assert (score2, label2, src2) == (9.8, "CRITICAL", "cvss_v3_vector")

    # 3. CVSS 4.0 handled gracefully without applying v3 math
    assert _compute_cvss3_base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") is None
    score4, label4, src4 = _extract_cvss_details(
        {
            "database_specific": {"severity": "HIGH"},
            "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}],
        }
    )
    assert (score4, label4, src4) == (7.8, "HIGH", "severity_estimate")


def test_dedupe_prefers_higher_trust_cvss_source():
    est = VulnerabilityFinding(
        osv_id="PYSEC-1", cve_ids=["CVE-2024-1111"], package_name="pkg", ecosystem="PyPI",
        severity_label="HIGH", cvss_score=7.8, cvss_source="severity_estimate",
    )
    vec = VulnerabilityFinding(
        osv_id="GHSA-1", cve_ids=["CVE-2024-1111"], package_name="pkg", ecosystem="PyPI",
        severity_label="HIGH", cvss_score=7.5, cvss_source="cvss_v3_vector",
    )
    merged = _dedupe_findings([est, vec])
    assert len(merged) == 1
    assert merged[0].cvss_source == "cvss_v3_vector"
    assert merged[0].cvss_score == 7.5  # trusts parsed vector over higher bucket estimate!


# ── Exact-only version constraint handling ───────────────────────────────────
def test_python_only_double_and_triple_equals_are_exact():
    reqs = """
    requests==2.28.0
    exact3===1.2.3
    wild==2.3.*
    urllib3>=2.0.0
    flask<=2.2.2
    django~=4.2.0
    click!=8.1.0
    boto3<1.30.0
    numpy>1.24.0
    barepkg
    """
    by_name = {d.name: d for d in parse_requirements_txt(reqs)}

    assert by_name["requests"].version == "2.28.0" and by_name["requests"].version_is_exact is True
    assert by_name["exact3"].version == "1.2.3" and by_name["exact3"].version_is_exact is True

    for non_exact in ("wild", "urllib3", "flask", "django", "click", "boto3", "numpy", "barepkg"):
        assert by_name[non_exact].version is None, f"{non_exact} must not expose guessed version"
        assert by_name[non_exact].version_is_exact is False
        assert by_name[non_exact].constraint_note != ""


def test_npm_only_exact_semver_is_confirmed():
    for bad in ("^4.17.15", "~4.17.15", ">=4.17.15", "<=4.17.15", "<4.17.21", ">1.0.0", "1.2.0 || 2.0.0", "*", "latest", "workspace:*", "4.17"):
        assert clean_npm_version(bad) is None, f"{bad!r} must resolve to None"

    assert clean_npm_version("4.17.15") == "4.17.15"
    assert clean_npm_version("v0.21.1") == "0.21.1"
    assert clean_npm_version("1.2.3-beta.1") == "1.2.3-beta.1"

    manifest = json.dumps({
        "dependencies": {
            "exact-pkg": "0.21.1",
            "caret-pkg": "^4.17.15",
            "tilde-pkg": "~7.12.0",
            "or-pkg": "1.2.0 || 2.0.0",
            "lt-pkg": "<4.17.21",
        }
    })
    by_name = {d.name: d for d in parse_package_json(manifest)}
    assert by_name["exact-pkg"].version == "0.21.1" and by_name["exact-pkg"].version_is_exact is True
    for name in ("caret-pkg", "tilde-pkg", "or-pkg", "lt-pkg"):
        assert by_name[name].version is None
        assert by_name[name].version_is_exact is False
        assert by_name[name].constraint_note != ""


def test_pyproject_poetry_preserves_constraints_and_rejects_non_exact():
    toml_text = """
[project]
dependencies = [
    "jinja2==3.1.2",
    "click>=8.0.0",
]

[tool.poetry.dependencies]
python = "^3.11"
requests = "^2.28.0"
flask = "~2.2.2"
urllib3 = ">=1.26.0,<2.0.0"
cryptography = { version = "^39.0.0", extras = ["ssh"] }
wild = "1.2.*"
star = "*"
localpkg = { path = "../localpkg" }
exact_bare = "2.1.0"
exact_eq = "==5.4"
exact_tri = "===1.0.0"
"""
    by_name = {d.name: d for d in parse_pyproject_toml(toml_text)}

    assert "python" not in by_name
    assert by_name["jinja2"].version == "3.1.2" and by_name["jinja2"].version_is_exact is True
    assert by_name["exact_bare"].version == "2.1.0" and by_name["exact_bare"].version_is_exact is True
    assert by_name["exact_eq"].version == "5.4" and by_name["exact_eq"].version_is_exact is True
    assert by_name["exact_tri"].version == "1.0.0" and by_name["exact_tri"].version_is_exact is True

    expected_unresolved = {
        "click": ">=8.0.0",
        "requests": "^2.28.0",
        "flask": "~2.2.2",
        "urllib3": ">=1.26.0,<2.0.0",
        "cryptography": "^39.0.0",
        "wild": "1.2.*",
        "star": "*",
        "localpkg": "",
    }
    for name, expected_spec in expected_unresolved.items():
        dep = by_name[name]
        assert dep.version is None, f"{name} must not expose assumed exact version"
        assert dep.version_is_exact is False
        assert dep.specifier == expected_spec
        assert dep.constraint_note != ""


def test_unresolved_warning_has_single_trailing_period():
    from patchproof.config import Settings
    from patchproof.orchestrator import run_patchproof

    settings = Settings(
        produck_mcp_url="https://example.invalid/mcp",
        produck_rest_url="https://example.invalid/api",
        produck_api_key="",
        gemini_api_key="",
        groq_api_key="",
        github_token="",
        nvd_api_key="",
    )
    manifest = json.dumps({"dependencies": {"lodash": "^4.17.15"}})
    rep = run_patchproof(manifest, filename="package.json", settings=settings, enable_hn=False, enable_gh_advisory=False)
    assert rep.findings == []
    skip_warnings = [w for w in rep.warnings if w.startswith("Skipped OSV exact-version scan")]
    assert len(skip_warnings) == 1
    assert "lodash" in skip_warnings[0]
    assert not skip_warnings[0].endswith("..")
    assert skip_warnings[0].endswith(".")
    # Confirm OSV was never queried for the unresolved range dependency
    assert not any(r.provider == "osv" for r in rep.receipts)
