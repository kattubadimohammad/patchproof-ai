"""Authoritative multi-advisory interval solver & copy-paste unified diff generator.

Evaluates ALL applicable OSV affected/fixed/last_affected ranges for each installed
package, verifies candidate versions against live PyPI/npm registry releases, prefers
same-major minimal bumps when safe, flags unfixed advisories honestly, and explains
exactly which blocking advisory forces any minor/major upgrade.
"""
from __future__ import annotations

import difflib
import re
from collections import defaultdict
from typing import Any

from patchproof.models import DependencyItem, RemediationAction, VulnerabilityFinding

_SEMVER_RE = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:[-+.]?(.*))?$")
_PRERELEASE_RE = re.compile(
    r"(?:^|[\-.\d])(?:alpha|beta|rc|dev|pre|canary|next|nightly|snapshot)(?:[\-.\d]|$)|(?:^|[\-.\d])[ab]\d+(?:$|[.\-])",
    re.I,
)


def is_prerelease(ver: str | None) -> bool:
    if not ver:
        return False
    return bool(_PRERELEASE_RE.search(ver.strip()))


def parse_ver_tuple(ver: str | None) -> tuple[int, int, int, int] | None:
    if not ver:
        return None
    s = ver.strip()
    if s == "0":
        return (0, 0, 0, 0)
    m = _SEMVER_RE.match(s)
    if not m:
        return None
    return (
        int(m.group(1)),
        int(m.group(2) or 0),
        int(m.group(3) or 0),
        int(m.group(4) or 0),
    )


def compare_versions(a: str | None, b: str | None) -> int | None:
    ta, tb = parse_ver_tuple(a), parse_ver_tuple(b)
    if ta is None or tb is None:
        return None
    if ta < tb:
        return -1
    if ta > tb:
        return 1
    return 0


def classify_bump(from_ver: str | None, to_ver: str | None) -> str:
    ft = parse_ver_tuple(from_ver)
    tt = parse_ver_tuple(to_ver)
    if not ft or not tt:
        return "unknown"
    if tt[0] != ft[0]:
        return "major"
    if tt[1] != ft[1]:
        return "minor"
    if tt[2] != ft[2] or tt[3] != ft[3]:
        return "patch"
    return "same"


def extract_affected_intervals(vuln: dict[str, Any], package_name: str) -> list[dict[str, Any]]:
    """Parse OSV SEMVER/ECOSYSTEM range events into explicit [introduced, fixed) / [introduced, last_affected] intervals.

    Handles both well-formed single-pair ranges and packed PYSEC event arrays.
    """
    intervals: list[dict[str, Any]] = []
    affected_list = vuln.get("affected") or []
    for aff in affected_list:
        if not isinstance(aff, dict):
            continue
        pkg = (aff.get("package") or {}).get("name", "")
        if pkg and pkg.lower() != package_name.lower() and len(affected_list) > 1:
            continue
        for rng in aff.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            rtype = str(rng.get("type") or "").upper()
            if rtype == "GIT":
                continue
            events = rng.get("events") or []
            cur_intro: str | None = None
            for ev in events:
                if not isinstance(ev, dict):
                    continue
                if "introduced" in ev:
                    # Flush any unclosed prior interval before starting a new one
                    if cur_intro is not None:
                        intervals.append({"range_type": rtype, "introduced": cur_intro, "fixed": None, "last_affected": None})
                    cur_intro = str(ev["introduced"])
                elif "fixed" in ev:
                    intervals.append({
                        "range_type": rtype,
                        "introduced": cur_intro if cur_intro is not None else "0",
                        "fixed": str(ev["fixed"]),
                        "last_affected": None,
                    })
                    cur_intro = None
                elif "last_affected" in ev:
                    intervals.append({
                        "range_type": rtype,
                        "introduced": cur_intro if cur_intro is not None else "0",
                        "fixed": None,
                        "last_affected": str(ev["last_affected"]),
                    })
                    cur_intro = None
            if cur_intro is not None:
                intervals.append({"range_type": rtype, "introduced": cur_intro, "fixed": None, "last_affected": None})
    return intervals


def version_in_interval(version: str, interval: dict[str, Any]) -> bool:
    """Return True if version falls inside [introduced, fixed) or [introduced, last_affected]."""
    vt = parse_ver_tuple(version)
    if vt is None:
        return False
    intro = str(interval.get("introduced") or "0")
    it = parse_ver_tuple(intro)
    if it is not None and vt < it:
        return False
    fixed = interval.get("fixed")
    if fixed is not None:
        ft = parse_ver_tuple(str(fixed))
        if ft is not None:
            return vt < ft
        return False
    last_aff = interval.get("last_affected")
    if last_aff is not None:
        lt = parse_ver_tuple(str(last_aff))
        if lt is not None:
            return vt <= lt
    # Open-ended introduced with no fix or last_affected -> conservatively vulnerable
    return True


def version_affected_by_finding(version: str, finding: VulnerabilityFinding) -> bool:
    """Evaluate whether candidate version is vulnerable under a finding's parsed intervals."""
    if finding.affected_ranges:
        return any(version_in_interval(version, iv) for iv in finding.affected_ranges)
    # Fallback when only fixed_versions list is present (e.g., compact test fixtures)
    if finding.fixed_versions:
        vt = parse_ver_tuple(version)
        if vt is None:
            return False
        inst_t = parse_ver_tuple(finding.installed_version)
        # Match same-major fix if one exists; otherwise require >= smallest fix > installed
        same_major_fixes = [
            f for f in finding.fixed_versions
            if inst_t is not None and (parse_ver_tuple(f) or (-1, 0, 0, 0))[0] == inst_t[0]
        ]
        if same_major_fixes:
            return all(vt < (parse_ver_tuple(f) or (0, 0, 0, 0)) for f in same_major_fixes)
        return all(vt < (parse_ver_tuple(f) or (0, 0, 0, 0)) for f in finding.fixed_versions)
    return False


def pick_minimal_fixed_version(
    installed: str | None,
    candidates: list[str],
    intervals: list[dict[str, Any]] | None = None,
) -> tuple[str | None, str]:
    """Choose the lowest semver fix resolving THIS single advisory on the installed branch first."""
    uniq = sorted({c.strip() for c in candidates if c and c.strip()}, key=lambda v: parse_ver_tuple(v) or (999999, 0, 0, 0))
    if not uniq:
        return None, "unknown"
    inst_t = parse_ver_tuple(installed)
    if inst_t is None:
        return uniq[-1], "unknown"

    # If exact intervals are available, prefer the fixed event of the interval actually matching installed!
    if intervals:
        matching_fixes = [
            str(iv["fixed"])
            for iv in intervals
            if iv.get("fixed") and version_in_interval(installed or "", iv)
        ]
        if matching_fixes:
            matching_fixes.sort(key=lambda v: parse_ver_tuple(v) or (999999, 0, 0, 0))
            same_major = [v for v in matching_fixes if (parse_ver_tuple(v) or (-1, 0, 0, 0))[0] == inst_t[0]]
            chosen = same_major[0] if same_major else matching_fixes[0]
            return chosen, classify_bump(installed, chosen)

    higher = [v for v in uniq if (parse_ver_tuple(v) or (-1, 0, 0, 0)) > inst_t]
    if higher:
        same_major = [v for v in higher if (parse_ver_tuple(v) or (999999, 0, 0, 0))[0] == inst_t[0]]
        chosen = same_major[0] if same_major else higher[0]
        return chosen, classify_bump(installed, chosen)
    return uniq[-1], classify_bump(installed, uniq[-1])


def _finding_label(f: VulnerabilityFinding) -> str:
    return f.cve_ids[0] if f.cve_ids else f.osv_id


def _finding_is_fixable(f: VulnerabilityFinding) -> bool:
    if f.affected_ranges:
        return any(iv.get("fixed") for iv in f.affected_ranges)
    return bool(f.fixed_versions or f.minimal_safe_version)


def compute_remediations(
    dependencies: list[DependencyItem],
    findings: list[VulnerabilityFinding],
    *,
    registry_releases: dict[str, list[str]] | None = None,
) -> list[RemediationAction]:
    """Solve for the minimum registry-verified version resolving ALL fixable advisories per DIRECT package.

    Transitive-only findings are intentionally excluded from direct manifest edits so
    PatchProof never invents patch lines for packages absent from the user's manifest.
    """
    by_pkg: dict[str, list[VulnerabilityFinding]] = defaultdict(list)
    for f in findings:
        if getattr(f, "dependency_scope", "direct") != "direct":
            continue
        by_pkg[f.package_name.lower()].append(f)

    dep_map = {(d.canonical_name or d.name).lower(): d for d in dependencies}
    for d in dependencies:
        dep_map.setdefault(d.name.lower(), d)

    reg_map = {k.lower(): v for k, v in (registry_releases or {}).items()}
    actions: list[RemediationAction] = []

    for pkg_key, pkg_findings in by_pkg.items():
        sample = pkg_findings[0]
        dep = dep_map.get(pkg_key)
        inst_ver = sample.installed_version or (dep.version if dep else None)
        inst_t = parse_ver_tuple(inst_ver)
        allow_pre = is_prerelease(inst_ver)

        # Split advisories into fixable vs unfixed (e.g., last_affected with no published fix yet)
        fixable = [f for f in pkg_findings if _finding_is_fixable(f)]
        unfixed = [f for f in pkg_findings if not _finding_is_fixable(f)]

        if not fixable:
            # Never invent a fixed version when zero advisories have a published fix!
            continue

        # Collect authoritative registry releases strictly newer than installed version
        raw_reg = reg_map.get(pkg_key) or []
        reg_set = {str(r).strip() for r in raw_reg if str(r).strip()}
        advisory_fixes = {
            fv
            for f in fixable
            for fv in (f.fixed_versions + ([f.minimal_safe_version] if f.minimal_safe_version else []))
            if fv and parse_ver_tuple(fv) is not None
        }

        # Prefer authoritative published releases when available; union advisory fixes so we never miss a version
        candidate_pool: set[str] = set(advisory_fixes)
        for rv in reg_set:
            if parse_ver_tuple(rv) is None:
                continue
            if not allow_pre and is_prerelease(rv):
                continue
            candidate_pool.add(rv)

        if inst_t is not None:
            sorted_candidates = sorted(
                [c for c in candidate_pool if (parse_ver_tuple(c) or (-1, 0, 0, 0)) > inst_t],
                key=lambda v: parse_ver_tuple(v) or (999999, 0, 0, 0),
            )
        else:
            sorted_candidates = sorted(candidate_pool, key=lambda v: parse_ver_tuple(v) or (999999, 0, 0, 0))

        # Find the MINIMUM candidate version leaving 0 fixable advisories vulnerable!
        # If registry releases exist, prefer a version verified in the registry first.
        def _is_safe_for_all(cand: str) -> bool:
            return not any(version_affected_by_finding(cand, f) for f in fixable)

        chosen_ver: str | None = None
        verified_in_reg = False

        # First pass: lowest registry-verified safe release (preferring same major automatically because sorted!)
        if reg_set:
            for cand in sorted_candidates:
                if cand in reg_set and _is_safe_for_all(cand):
                    chosen_ver = cand
                    verified_in_reg = True
                    break

        # Second pass: fallback to advisory-listed fixed version if registry list wasn't fetched or lacked exact tag
        if chosen_ver is None:
            for cand in sorted_candidates:
                if _is_safe_for_all(cand):
                    chosen_ver = cand
                    verified_in_reg = cand in reg_set
                    break

        # If conflicting ranges prevent a single version clearing everything, pick the highest fix that minimizes remaining CVEs
        if chosen_ver is None and sorted_candidates:
            best = max(
                sorted_candidates,
                key=lambda c: (
                    -sum(1 for f in fixable if version_affected_by_finding(c, f)),
                    1 if c in reg_set else 0,
                    -(parse_ver_tuple(c)[0] if parse_ver_tuple(c) else 9999),
                ),
            )
            chosen_ver = best
            verified_in_reg = best in reg_set

        if chosen_ver is None:
            continue

        bump = classify_bump(inst_ver, chosen_ver)
        target_t = parse_ver_tuple(chosen_ver)
        ver_source = ("pypi" if sample.ecosystem == "PyPI" else "npm") if verified_in_reg else "osv_unverified"

        # Identify which advisories STILL affect the highest earlier same-major/same-minor fix (explains WHY jump is needed!)
        earlier_line_fixes: list[str] = []
        blocking_id: str | None = None
        if inst_t is not None and target_t is not None:
            same_major_fixes: list[tuple[str, str]] = []
            for f in fixable:
                mf = f.minimal_safe_version
                if mf and parse_ver_tuple(mf) is not None and (parse_ver_tuple(mf)[0] == inst_t[0]) and compare_versions(mf, chosen_ver) == -1:
                    same_major_fixes.append((mf, _finding_label(f)))
            same_major_fixes.sort(key=lambda x: parse_ver_tuple(x[0]) or (0, 0, 0, 0))
            earlier_line_fixes = [f"{lbl} ({ver})" for ver, lbl in same_major_fixes[:4]]

            # Blocking advisory = advisory requiring >= chosen_ver (specifically highest min fix driving target_ver)
            drivers = [
                f for f in fixable
                if f.minimal_safe_version and compare_versions(f.minimal_safe_version, chosen_ver) == 0
            ]
            if not drivers:
                drivers = [
                    f for f in fixable
                    if inst_ver and not version_affected_by_finding(chosen_ver, f)
                ]
            if drivers:
                drivers.sort(key=lambda f: (not f.in_cisa_kev, -(f.epss_score or 0.0), _finding_label(f)))
                blocking_id = _finding_label(drivers[0])

        # Check unfixed advisories (e.g., last_affected >= chosen_ver with no fixed release!)
        unfixed_list: list[str] = []
        for uf in unfixed:
            if version_affected_by_finding(chosen_ver, uf) or not uf.affected_ranges:
                last_vals = [str(iv["last_affected"]) for iv in uf.affected_ranges if iv.get("last_affected")]
                suffix = f" (last_affected={last_vals[0]})" if last_vals else " (no published fix)"
                unfixed_list.append(f"{_finding_label(uf)}{suffix}")

        # Build clear, honest solver reasoning
        reasons = [
            f"Evaluated {len(pkg_findings)} advisory(ies) ({len(fixable)} fixable, {len(unfixed)} unfixed) against "
            f"{'live ' + ver_source + ' release metadata' if verified_in_reg else 'OSV ranges (version not confirmed in registry)'}."
        ]
        if bump == "major" and blocking_id:
            if earlier_line_fixes:
                reasons.append(
                    f"Earlier {inst_t[0] if inst_t else '?'}.x fixes exist ({', '.join(earlier_line_fixes)}), "
                    f"but {blocking_id} has no safe fix below {chosen_ver} — forcing a major upgrade."
                )
            else:
                reasons.append(f"Major upgrade required because {blocking_id} has no safe fix below {chosen_ver}.")
        elif bump in ("minor", "patch") and blocking_id:
            if earlier_line_fixes:
                reasons.append(
                    f"Earlier partial fixes ({', '.join(earlier_line_fixes)}) leave newer advisory(ies) open; "
                    f"{blocking_id} requires {chosen_ver} (minimum compatible {bump} bump)."
                )
            else:
                reasons.append(f"{chosen_ver} is the minimum {bump} version clearing all fixable advisories (driven by {blocking_id}).")
        if unfixed_list:
            reasons.append(
                f"WARNING — NOT 100% clear: {len(unfixed_list)} advisory(ies) still lack a published fix above {chosen_ver}: "
                f"{', '.join(unfixed_list[:3])}."
            )

        urgent = any(f.in_cisa_kev for f in pkg_findings)
        max_epss = max((f.epss_score or 0.0) for f in pkg_findings)
        max_blast = max(f.blast_radius_count for f in pkg_findings)
        resolves = sorted({_finding_label(f) for f in fixable if not version_affected_by_finding(chosen_ver, f)})

        rationale_parts = [f"Clears {len(resolves)}/{len(pkg_findings)} advisory(ies)"]
        if urgent:
            rationale_parts.append("CISA KEV active exploit")
        if max_epss >= 0.2:
            rationale_parts.append(f"peak EPSS {max_epss:.1%}")
        if unfixed_list:
            rationale_parts.append(f"{len(unfixed_list)} unfixed remaining")
        rationale_parts.append(f"minimal {bump} bump")

        actions.append(
            RemediationAction(
                package_name=sample.package_name,
                ecosystem=sample.ecosystem,
                from_version=inst_ver,
                to_version=chosen_ver,
                bump_type=bump,
                resolves_ids=resolves,
                advisories_evaluated=len(pkg_findings),
                blocking_advisory_id=blocking_id,
                earlier_line_fixes=earlier_line_fixes,
                unfixed_advisories=unfixed_list,
                verified_in_registry=verified_in_reg,
                verification_source=ver_source,
                solver_reasoning=" ".join(reasons),
                urgent_kev=urgent,
                max_epss=max_epss,
                blast_radius_count=max_blast,
                rationale="; ".join(rationale_parts),
            )
        )

    actions.sort(key=lambda a: (not a.urgent_kev, -a.max_epss, -a.blast_radius_count, a.package_name.lower()))
    return actions


def generate_unified_diff(
    raw_manifest: str,
    input_type: str,
    remediations: list[RemediationAction],
    alias_map: dict[str, str] | None = None,
) -> str:
    if not raw_manifest.strip() or not remediations:
        return ""
    before_lines = raw_manifest.splitlines(keepends=True)
    updated = raw_manifest
    reverse_alias: dict[str, list[str]] = {}
    for orig, canon in (alias_map or {}).items():
        if orig.lower() != canon.lower():
            reverse_alias.setdefault(canon.lower(), []).append(orig)

    for rem in remediations:
        names_to_try = [rem.package_name] + reverse_alias.get(rem.package_name.lower(), [])
        for target_name in names_to_try:
            pkg_esc = re.escape(target_name)
            if input_type == "package.json":
                # Preserve existing ^ or ~ prefix if present; otherwise pin cleanly
                pattern = re.compile(rf'("{pkg_esc}"\s*:\s*")([\^~]?)([^"]+)(")', re.I)
                new_updated = pattern.sub(rf"\g<1>\g<2>{rem.to_version}\g<4>", updated, count=1)
            else:
                # Match horizontal whitespace only ([ \t]*) so leading newlines are NEVER consumed!
                pattern = re.compile(
                    rf"^([ \t]*{pkg_esc}(?:\[[^\]]*\])?[ \t]*)(?:==|~=|>=|<=|>|<)?[ \t]*[A-Za-z0-9.*+\-_]*",
                    re.I | re.M,
                )
                new_updated = pattern.sub(rf"{rem.package_name}=={rem.to_version}", updated, count=1)
            if new_updated != updated:
                updated = new_updated
                break

    after_lines = updated.splitlines(keepends=True)
    diff = list(
        difflib.unified_diff(
            before_lines,
            after_lines,
            fromfile=f"a/{input_type}",
            tofile=f"b/{input_type}",
        )
    )
    return "".join(diff)
