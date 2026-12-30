"""Regression tests for GitHub tags fallback, release-notes analysis, package.json workflow,
hierarchical blast-radius graph, and unified-diff formatting.
"""
from __future__ import annotations

import json

from patchproof.audit import AuditLedger
from patchproof.blast_radius import build_blast_radius
from patchproof.enrichers import SecurityEnrichers
from patchproof.models import DependencyItem, RemediationAction, VulnerabilityFinding
from patchproof.parsers import clean_npm_version, detect_and_parse
from patchproof.release_notes import analyze_breaking_changes, clean_release_notes
from patchproof.remediation import generate_unified_diff


def test_clean_release_notes_and_breaking_changes():
    raw_high = (
        "<!-- auto-generated -->\n"
        "![banner](https://example.com/img.png)\n"
        "## Highlights\n"
        "- BREAKING CHANGE: Removed deprecated `Image.ANTIALIAS` constant.\n"
        "- Dropped Python 3.8 support.\n"
        "- See [migration guide](https://example.com/migrate).\n"
    )
    cleaned = clean_release_notes(raw_high)
    assert "<!--" not in cleaned
    assert "![banner]" not in cleaned
    assert "migration guide" in cleaned
    assert "https://example.com/migrate" not in cleaned

    risk, signals, _ = analyze_breaking_changes(raw_high, bump_type="major")
    assert risk == "HIGH"
    assert any("breaking change" in s.lower() or "removed" in s.lower() for s in signals)

    risk_low, _, _ = analyze_breaking_changes("Fixed minor typo in documentation and improved test speed.", bump_type="patch")
    assert risk_low == "LOW"

    risk_mod, mod_signals, _ = analyze_breaking_changes("", bump_type="major")
    assert risk_mod == "MODERATE"
    assert mod_signals

    risk_unk, _, _ = analyze_breaking_changes("", bump_type="patch")
    assert risk_unk == "UNKNOWN"


def test_github_latest_tag_fallback_parses_and_links_retry():
    ledger = AuditLedger(run_id="tags-test")
    enrichers = SecurityEnrichers(ledger=ledger)
    prior = ledger.record(
        action="github.release_latest:pyca/cryptography",
        channel="direct_public_api",
        provider="github",
        request_summary="GET .../releases/latest",
        status="error",
        http_status=404,
    )

    def fake_get_json(url, *, provider, action, headers=None, retry_of_seq=None):
        assert "/tags?per_page=1" in url
        assert retry_of_seq == prior.seq
        rec = ledger.record(
            action=action,
            channel="direct_public_api",
            provider=provider,
            request_summary=f"GET {url}",
            status="ok",
            http_status=200,
            retry_of_seq=retry_of_seq,
        )
        assert rec.retry_of_seq == prior.seq
        return 200, [{"name": "46.0.0", "commit": {"sha": "abc123def"}}], 45.0

    enrichers._get_json = fake_get_json  # type: ignore[method-assign]
    st, data = enrichers.github_latest_tag("pyca", "cryptography", retry_of_seq=prior.seq)
    assert st == 200
    assert data["tag_name"] == "46.0.0"
    assert data["html_url"] == "https://github.com/pyca/cryptography/releases/tag/46.0.0"
    assert data["source_kind"] == "git_tag"
    assert ledger.verify()[0] is True
    enrichers.close()


def test_package_json_optional_scoped_and_range_rejection():
    assert clean_npm_version("1.2.0 || 2.0.0") is None
    assert clean_npm_version("^4.17.15") is None
    assert clean_npm_version("~7.12.0") is None
    assert clean_npm_version("workspace:*") is None
    assert clean_npm_version("4.17.15") == "4.17.15"

    manifest = json.dumps(
        {
            "name": "svc",
            "dependencies": {"lodash": "^4.17.15", "@babel/core": "~7.12.0"},
            "optionalDependencies": {"tar": "6.1.0"},
        },
        indent=2,
    )
    itype, eco, deps, _ = detect_and_parse(manifest, "package.json")
    assert itype == "package.json"
    assert eco == "npm"
    by_name = {d.name: d for d in deps}
    assert by_name["tar"].source == "optional"
    assert by_name["tar"].version == "6.1.0"
    assert by_name["tar"].version_is_exact is True
    assert by_name["lodash"].version is None
    assert by_name["lodash"].specifier == "^4.17.15"
    assert by_name["lodash"].version_is_exact is False
    assert by_name["@babel/core"].version is None
    assert by_name["@babel/core"].specifier == "~7.12.0"
    assert by_name["@babel/core"].version_is_exact is False


def test_package_json_diff_preserves_range_prefix_and_exact_pin():
    manifest = json.dumps(
        {
            "name": "svc",
            "dependencies": {"lodash": "^4.17.15"},
            "optionalDependencies": {"tar": "6.1.0"},
        },
        indent=2,
    )
    rems = [
        RemediationAction(package_name="lodash", ecosystem="npm", from_version="4.17.15", to_version="4.17.21", bump_type="patch"),
        RemediationAction(package_name="tar", ecosystem="npm", from_version="6.1.0", to_version="6.2.1", bump_type="minor"),
    ]
    diff = generate_unified_diff(manifest, "package.json", rems)
    assert '+    "lodash": "^4.17.21"' in diff  # caret preserved
    assert '+    "tar": "6.2.1"' in diff  # exact pin preserved


def test_unified_diff_preserves_leading_blank_line():
    raw = "\nPIL==9.0.0\nrequests==2.28.0\n"
    rems = [
        RemediationAction(package_name="pillow", ecosystem="PyPI", from_version="9.0.0", to_version="13.0.0", bump_type="major"),
    ]
    diff = generate_unified_diff(raw, "requirements.txt", rems, alias_map={"PIL": "pillow"})
    assert "-PIL==9.0.0" in diff
    assert "+pillow==13.0.0" in diff
    # Ensure leading blank line was NOT stripped
    assert not any(line == "-" for line in diff.splitlines())


def test_hierarchical_blast_radius_layout_and_metadata():
    deps = [
        DependencyItem(raw_line="flask==2.2.2", name="flask", canonical_name="flask", ecosystem="PyPI", version="2.2.2"),
    ]
    raw_graphs = {
        "flask": {
            "nodes": [
                {"versionKey": {"name": "flask", "version": "2.2.2"}},
                {"versionKey": {"name": "Werkzeug", "version": "2.2.2"}},
            ],
            "edges": [{"fromNode": 0, "toNode": 1, "requirement": ">=2.2.2"}],
        }
    }
    findings = [
        VulnerabilityFinding(
            osv_id="GHSA-werk",
            cve_ids=["CVE-2023-46136"],
            package_name="Werkzeug",
            ecosystem="PyPI",
            installed_version="2.2.2",
            in_cisa_kev=True,
            epss_score=0.42,
        )
    ]
    nodes, edges = build_blast_radius(deps, raw_graphs, findings)
    nmap = {n["id"]: n for n in nodes}
    assert nmap["your-app"]["x"] == 0.0
    assert nmap["flask"]["x"] == 1.0
    assert nmap["werkzeug"]["x"] >= 2.0
    assert nmap["werkzeug"]["label"] == "Werkzeug"
    assert nmap["werkzeug"]["kev"] is True
    assert nmap["werkzeug"]["epss"] == 0.42
    assert nmap["werkzeug"]["vuln_count"] == 1
    assert any(e.vulnerable for e in edges)


def test_blast_radius_deduplicates_case_variant_packages():
    """Direct 'Werkzeug' and deps.dev lowercase 'werkzeug' must collapse into ONE graph node."""
    deps = [
        DependencyItem(raw_line="Werkzeug==2.2.2", name="Werkzeug", canonical_name="Werkzeug", ecosystem="PyPI", version="2.2.2"),
        DependencyItem(raw_line="flask==2.2.2", name="flask", canonical_name="flask", ecosystem="PyPI", version="2.2.2"),
    ]
    raw_graphs = {
        "flask": {
            "nodes": [
                {"versionKey": {"name": "flask", "version": "2.2.2"}},
                {"versionKey": {"name": "werkzeug", "version": "2.2.2"}},
                {"versionKey": {"name": "markupsafe", "version": "2.1.1"}},
            ],
            "edges": [
                {"fromNode": 0, "toNode": 1, "requirement": ">=2.2.2"},
                {"fromNode": 1, "toNode": 2, "requirement": ">=2.1.0"},
            ],
        }
    }
    findings = [
        VulnerabilityFinding(
            osv_id="GHSA-werk",
            cve_ids=["CVE-2023-46136"],
            package_name="Werkzeug",
            ecosystem="PyPI",
            installed_version="2.2.2",
        )
    ]
    nodes, edges = build_blast_radius(deps, raw_graphs, findings)
    werk_nodes = [n for n in nodes if n["id"].lower() == "werkzeug"]
    assert len(werk_nodes) == 1
    assert werk_nodes[0]["id"] == "werkzeug"
    assert werk_nodes[0]["label"] == "Werkzeug"  # preserves direct manifest casing
    assert werk_nodes[0]["kind"] == "direct"
    assert werk_nodes[0]["vulnerable"] is True
    # Edge from flask -> werkzeug preserved AND transitive edge werkzeug -> markupsafe preserved!
    assert any(e.source == "flask" and e.target == "werkzeug" for e in edges)
    assert any(e.source == "werkzeug" and e.target == "markupsafe" for e in edges)
    assert findings[0].exposure_paths[0] == "your-app → Werkzeug"
    assert findings[0].blast_radius_count >= 2
