"""Regression tests for the multi-advisory interval remediation solver."""
from __future__ import annotations

from patchproof.models import DependencyItem, VulnerabilityFinding
from patchproof.remediation import compute_remediations, extract_affected_intervals, version_in_interval


def test_tar_style_forces_major_and_explains_earlier_line_fixes():
    deps = [DependencyItem(raw_line='"tar": "6.1.0"', name="tar", canonical_name="tar", ecosystem="npm", version="6.1.0")]
    findings = [
        VulnerabilityFinding(
            osv_id="GHSA-3jfq-g458-7qm9",
            cve_ids=["CVE-2021-32804"],
            package_name="tar",
            ecosystem="npm",
            installed_version="6.1.0",
            fixed_versions=["3.2.2", "4.4.14", "5.0.6", "6.1.1"],
            affected_ranges=[
                {"range_type": "SEMVER", "introduced": "6.0.0", "fixed": "6.1.1", "last_affected": None},
            ],
            minimal_safe_version="6.1.1",
            bump_type="patch",
        ),
        VulnerabilityFinding(
            osv_id="GHSA-f5x3-32g6-xq36",
            cve_ids=["CVE-2024-28863"],
            package_name="tar",
            ecosystem="npm",
            installed_version="6.1.0",
            fixed_versions=["6.2.1"],
            affected_ranges=[
                {"range_type": "SEMVER", "introduced": "0", "fixed": "6.2.1", "last_affected": None},
            ],
            minimal_safe_version="6.2.1",
            bump_type="minor",
        ),
        VulnerabilityFinding(
            osv_id="GHSA-q375-c72j-q2hj",
            cve_ids=["CVE-2026-161970"],
            package_name="tar",
            ecosystem="npm",
            installed_version="6.1.0",
            fixed_versions=["8.2.1"],
            affected_ranges=[
                {"range_type": "SEMVER", "introduced": "0", "fixed": "8.2.1", "last_affected": None},
            ],
            minimal_safe_version="8.2.1",
            bump_type="major",
        ),
    ]
    reg = {"tar": ["6.1.0", "6.1.1", "6.1.9", "6.2.1", "7.5.21", "8.0.0", "8.2.1", "8.2.3"]}
    rems = compute_remediations(deps, findings, registry_releases=reg)
    assert len(rems) == 1
    r = rems[0]
    assert r.to_version == "8.2.1"
    assert r.bump_type == "major"
    assert r.verified_in_registry is True
    assert r.blocking_advisory_id == "CVE-2026-161970"
    assert any("6.1.1" in s for s in r.earlier_line_fixes)
    assert any("6.2.1" in s for s in r.earlier_line_fixes)
    assert "no safe fix below 8.2.1" in r.solver_reasoning.lower()


def test_axios_style_prefers_same_major_over_higher_branch():
    deps = [DependencyItem(raw_line='"axios": "0.21.1"', name="axios", canonical_name="axios", ecosystem="npm", version="0.21.1")]
    findings = [
        VulnerabilityFinding(
            osv_id="GHSA-old",
            cve_ids=["CVE-2023-45857"],
            package_name="axios",
            ecosystem="npm",
            installed_version="0.21.1",
            fixed_versions=["0.28.0", "1.6.0"],
            affected_ranges=[
                {"range_type": "SEMVER", "introduced": "0.8.1", "fixed": "0.28.0", "last_affected": None},
                {"range_type": "SEMVER", "introduced": "1.0.0", "fixed": "1.6.0", "last_affected": None},
            ],
            minimal_safe_version="0.28.0",
            bump_type="minor",
        ),
        VulnerabilityFinding(
            osv_id="GHSA-new",
            cve_ids=["CVE-2026-144616"],
            package_name="axios",
            ecosystem="npm",
            installed_version="0.21.1",
            fixed_versions=["0.36.0", "1.22.0"],
            affected_ranges=[
                {"range_type": "SEMVER", "introduced": "0", "fixed": "0.36.0", "last_affected": None},
                {"range_type": "SEMVER", "introduced": "1.0.0", "fixed": "1.22.0", "last_affected": None},
            ],
            minimal_safe_version="0.36.0",
            bump_type="minor",
        ),
    ]
    reg = {"axios": ["0.21.1", "0.28.0", "0.31.1", "0.36.0", "1.6.0", "1.22.0"]}
    rems = compute_remediations(deps, findings, registry_releases=reg)
    assert len(rems) == 1
    assert rems[0].to_version == "0.36.0"  # stays on 0.x branch instead of jumping to 1.22.0!
    assert rems[0].bump_type == "minor"
    assert rems[0].blocking_advisory_id == "CVE-2026-144616"


def test_unfixed_last_affected_advisory_is_reported_honestly():
    deps = [DependencyItem(raw_line="pillow==9.0.0", name="pillow", canonical_name="pillow", ecosystem="PyPI", version="9.0.0")]
    findings = [
        VulnerabilityFinding(
            osv_id="GHSA-fixed",
            cve_ids=["CVE-2023-4863"],
            package_name="pillow",
            ecosystem="PyPI",
            installed_version="9.0.0",
            fixed_versions=["10.0.1"],
            affected_ranges=[{"range_type": "ECOSYSTEM", "introduced": "0", "fixed": "10.0.1", "last_affected": None}],
            minimal_safe_version="10.0.1",
            in_cisa_kev=True,
        ),
        VulnerabilityFinding(
            osv_id="GHSA-rr9w-vmjp-9cg9",
            cve_ids=["CVE-2026-137940"],
            package_name="pillow",
            ecosystem="PyPI",
            installed_version="9.0.0",
            fixed_versions=[],
            affected_ranges=[{"range_type": "ECOSYSTEM", "introduced": "0", "fixed": None, "last_affected": "13.0.0"}],
            minimal_safe_version=None,
        ),
    ]
    reg = {"pillow": ["9.0.0", "10.0.1", "12.3.0", "13.0.0"]}
    rems = compute_remediations(deps, findings, registry_releases=reg)
    assert len(rems) == 1
    r = rems[0]
    assert r.to_version == "10.0.1"  # min fixable version
    assert len(r.unfixed_advisories) == 1
    assert "CVE-2026-137940" in r.unfixed_advisories[0]
    assert "not 100% clear" in r.solver_reasoning.lower()


def test_registry_verification_skips_prerelease_and_picks_next_real_release():
    deps = [DependencyItem(raw_line='"lodash": "4.17.15"', name="lodash", canonical_name="lodash", ecosystem="npm", version="4.17.15")]
    findings = [
        VulnerabilityFinding(
            osv_id="GHSA-x",
            cve_ids=["CVE-2025-13465"],
            package_name="lodash",
            ecosystem="npm",
            installed_version="4.17.15",
            fixed_versions=["4.17.21"],
            affected_ranges=[{"range_type": "SEMVER", "introduced": "0", "fixed": "4.17.21", "last_affected": None}],
            minimal_safe_version="4.17.21",
        )
    ]
    # Pretend 4.17.21 isn't published and 4.17.22-rc.1 is a prerelease
    reg = {"lodash": ["4.17.15", "4.17.22-rc.1", "4.17.22", "4.18.0"]}
    rems = compute_remediations(deps, findings, registry_releases=reg)
    assert rems[0].to_version == "4.17.22"
    assert rems[0].verified_in_registry is True


def test_conflicting_chained_ranges_and_zero_fixable():
    # Chained conflict: advisory A affects <2.0.0; advisory B affects [2.0.0, 2.5.0)
    deps = [DependencyItem(raw_line="pkg==1.0.0", name="pkg", canonical_name="pkg", ecosystem="PyPI", version="1.0.0")]
    chained = [
        VulnerabilityFinding(
            osv_id="A",
            cve_ids=["CVE-2025-0001"],
            package_name="pkg",
            ecosystem="PyPI",
            installed_version="1.0.0",
            fixed_versions=["2.0.0"],
            affected_ranges=[{"range_type": "ECOSYSTEM", "introduced": "0", "fixed": "2.0.0", "last_affected": None}],
            minimal_safe_version="2.0.0",
        ),
        VulnerabilityFinding(
            osv_id="B",
            cve_ids=["CVE-2025-0002"],
            package_name="pkg",
            ecosystem="PyPI",
            installed_version="1.0.0",
            fixed_versions=["2.5.0"],
            affected_ranges=[{"range_type": "ECOSYSTEM", "introduced": "2.0.0", "fixed": "2.5.0", "last_affected": None}],
            minimal_safe_version="2.5.0",
        ),
    ]
    rems = compute_remediations(deps, chained, registry_releases={"pkg": ["1.0.0", "2.0.0", "2.4.0", "2.5.0"]})
    assert rems[0].to_version == "2.5.0"

    # Zero fixable advisories -> never invent a fixed version!
    unfixable = [
        VulnerabilityFinding(
            osv_id="U1",
            cve_ids=["CVE-2026-9999"],
            package_name="pkg",
            ecosystem="PyPI",
            installed_version="1.0.0",
            fixed_versions=[],
            affected_ranges=[{"range_type": "ECOSYSTEM", "introduced": "0", "fixed": None, "last_affected": "1.0.0"}],
        )
    ]
    assert compute_remediations(deps, unfixable, registry_releases={"pkg": ["1.0.0", "1.1.0"]}) == []


def test_pep440_prerelease_54b1_is_skipped_in_favor_of_stable_54():
    from patchproof.remediation import is_prerelease

    assert is_prerelease("5.4b1") is True
    assert is_prerelease("1.0a2") is True
    assert is_prerelease("2.0rc1") is True
    assert is_prerelease("5.4") is False
    assert is_prerelease("4.18.0") is False

    deps = [DependencyItem(raw_line="PyYAML==5.3.1", name="PyYAML", canonical_name="PyYAML", ecosystem="PyPI", version="5.3.1")]
    findings = [
        VulnerabilityFinding(
            osv_id="GHSA-yaml",
            cve_ids=["CVE-2020-14343"],
            package_name="PyYAML",
            ecosystem="PyPI",
            installed_version="5.3.1",
            fixed_versions=["5.4"],
            affected_ranges=[{"range_type": "ECOSYSTEM", "introduced": "0", "fixed": "5.4", "last_affected": None}],
            minimal_safe_version="5.4",
        )
    ]
    rems = compute_remediations(deps, findings, registry_releases={"pyyaml": ["5.3.1", "5.4b1", "5.4", "6.0.5"]})
    assert rems[0].to_version == "5.4"
    assert rems[0].verified_in_registry is True


def test_extract_affected_intervals_handles_packed_pysec_events():
    vuln = {
        "affected": [
            {
                "package": {"name": "urllib3", "ecosystem": "PyPI"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "2.0.0"},
                            {"fixed": "2.0.7"},
                            {"introduced": "0"},
                            {"fixed": "1.26.18"},
                        ],
                    }
                ],
            }
        ]
    }
    ivs = extract_affected_intervals(vuln, "urllib3")
    assert len(ivs) == 2
    assert version_in_interval("1.26.5", ivs[1]) is True
    assert version_in_interval("1.26.18", ivs[1]) is False
    assert version_in_interval("2.0.5", ivs[0]) is True
    assert version_in_interval("2.0.7", ivs[0]) is False
