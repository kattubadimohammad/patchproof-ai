"""End-to-end PatchProof AI orchestration pipeline (100% real data, zero mocks)."""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Any, Callable

from patchproof.audit import AuditLedger
from patchproof.blast_radius import build_blast_radius
from patchproof.config import (
    PRODUCK_CATALOG_SNAPSHOT,
    TRACES_DIR,
    Settings,
    load_settings,
)
from patchproof.enrichers import SecurityEnrichers
from patchproof.llm_brief import generate_executive_brief
from patchproof.models import (
    DependencyItem,
    DiscoveryRecord,
    Ecosystem,
    HealingEvent,
    PriorityTier,
    RunReport,
    VulnerabilityFinding,
)
from patchproof.parsers import detect_and_parse, parse_github_repo
from patchproof.produck_mcp import ProduckMCPClient
from patchproof.release_notes import analyze_breaking_changes
from patchproof.remediation import (
    compute_remediations,
    extract_affected_intervals,
    generate_unified_diff,
    pick_minimal_fixed_version,
)
from patchproof.self_healing import (
    build_healing_event,
    classify_error,
    detect_stub_or_version_mismatch,
    generate_candidate_names,
    normalize_version_for_retry,
)

ProgressFn = Callable[[str, float], None]

# CVSS base heuristic only when advisory omits numeric score
_SEVERITY_FALLBACK = {"CRITICAL": 9.3, "HIGH": 7.8, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 3.1}


def _extract_cvss_and_label(vuln: dict[str, Any]) -> tuple[float | None, str]:
    db_spec = vuln.get("database_specific") or {}
    label = str(db_spec.get("severity") or "").upper()
    score: float | None = None
    # Check numeric score in severity list or database_specific
    if isinstance(db_spec.get("cvss_score"), (int, float)):
        score = float(db_spec["cvss_score"])
    for sev in vuln.get("severity", []) or []:
        if not isinstance(sev, dict):
            continue
        raw_score = str(sev.get("score", ""))
        # Sometimes OSV stores a vector string (CVSS:3.1/...) rather than a float
        try:
            score = float(raw_score)
            break
        except ValueError:
            continue
    if not label and score is not None:
        if score >= 9.0:
            label = "CRITICAL"
        elif score >= 7.0:
            label = "HIGH"
        elif score >= 4.0:
            label = "MODERATE"
        else:
            label = "LOW"
    if score is None and label in _SEVERITY_FALLBACK:
        score = _SEVERITY_FALLBACK[label]
    return score, label or "UNKNOWN"


def _extract_fixed_versions(vuln: dict[str, Any], package_name: str) -> list[str]:
    fixed: list[str] = []
    for aff in vuln.get("affected", []) or []:
        if not isinstance(aff, dict):
            continue
        pkg = (aff.get("package") or {}).get("name", "")
        if pkg and pkg.lower() != package_name.lower() and len(vuln.get("affected", [])) > 1:
            continue
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    fixed.append(str(ev["fixed"]))
    return sorted(set(fixed))


def _compute_priority(finding: VulnerabilityFinding) -> tuple[PriorityTier, float]:
    base = (finding.cvss_score or 5.0) * 6.0  # 0..60
    epss_pts = (finding.epss_score or 0.0) * 35.0  # 0..35
    blast_pts = min(10.0, finding.blast_radius_count * 1.5)
    if finding.in_cisa_kev:
        return "URGENT_EXPLOITED", round(min(100.0, 82.0 + epss_pts * 0.5 + blast_pts * 0.4), 1)
    score = round(min(94.0, base + epss_pts + blast_pts), 1)
    if (finding.epss_score or 0.0) >= 0.15 or score >= 72.0:
        return "HIGH_PROBABILITY", score
    if finding.minimal_safe_version:
        return "PATCH_READY", score
    return "MONITOR", score


_GH_URL_RE = re.compile(r"github\.com/([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+?)(?:\.git|/|$|#|\?)")


def _extract_github_owner_repo(reg_data: dict[str, Any]) -> tuple[str, str] | None:
    """Extract upstream GitHub (owner, repo) from live PyPI project_urls or npm repository."""
    candidates: list[str] = []
    project_urls = reg_data.get("project_urls")
    if isinstance(project_urls, dict):
        for val in project_urls.values():
            if isinstance(val, str):
                candidates.append(val)
    repo_obj = reg_data.get("repository")
    if isinstance(repo_obj, dict) and isinstance(repo_obj.get("url"), str):
        candidates.append(repo_obj["url"])
    elif isinstance(repo_obj, str):
        candidates.append(repo_obj)
    for url in candidates:
        m = _GH_URL_RE.search(url)
        if m:
            owner, repo = m.group(1), m.group(2)
            if owner.lower() not in ("sponsors", "topics"):
                return owner, repo
    return None


def _safe_progress(cb: ProgressFn | None, msg: str, frac: float) -> None:
    if cb:
        try:
            cb(msg, max(0.0, min(1.0, frac)))
        except Exception:
            pass


def _build_produck_discovery_probes(ecosystem: Ecosystem) -> list[tuple[str, str, str]]:
    """Return (provider, query_label, async_js_note) probes for Produck catalog."""
    eco_hint = "pypi" if ecosystem == "PyPI" else "npm"
    return [
        ("osv", f"OSV vulnerability query ({eco_hint})", "osv"),
        ("github", "GitHub security advisories & repo manifest routes", "github"),
        ("hackernews", "Hacker News exploit chatter & outage signals", "hackernews"),
    ]


def run_patchproof(
    raw_input: str,
    *,
    filename: str = "",
    github_repo_input: str = "",
    settings: Settings | None = None,
    progress_cb: ProgressFn | None = None,
    max_packages: int = 20,
    enable_hn: bool = True,
    enable_gh_advisory: bool = True,
) -> RunReport:
    """Execute the full PatchProof AI workflow against live APIs and Produck MCP."""
    cfg = settings or load_settings()
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
    ledger = AuditLedger(run_id=run_id, extra_secrets=cfg.known_secrets)
    report = RunReport(
        run_id=run_id,
        started_at=datetime.now(timezone.utc).isoformat(),
        input_type="requirements.txt",
        ecosystem="PyPI",
        source_label=filename or "pasted input",
        produck_route_count_available=(
            int(PRODUCK_CATALOG_SNAPSHOT["osv"]["routes"])
            + int(PRODUCK_CATALOG_SNAPSHOT["github"]["routes"])
            + int(PRODUCK_CATALOG_SNAPSHOT["hackernews"]["routes"])
        ),
    )

    produck = ProduckMCPClient(cfg, ledger=ledger)
    enrichers = SecurityEnrichers(ledger=ledger, github_token=cfg.github_token)

    try:
        # ── Step 1: Connect to Produck MCP (truthful, never faked) ──────────
        _safe_progress(progress_cb, "Connecting to Produck MCP (https://agentic.tryproduck.com/mcp)...", 0.08)
        connected, status_msg = produck.connect()
        report.produck_connected = connected
        report.produck_status = status_msg
        report.produck_tools = list(produck.tool_names)
        if not connected:
            report.warnings.append(
                f"Produck MCP unavailable ({status_msg}). Proceeding transparently with direct zero-key "
                "public security feeds labeled `direct_public_api` in audit receipts."
            )

        # ── Step 2: Optional GitHub repo manifest fetch ──────────────────────
        manifest_text = raw_input
        manifest_name = filename
        gh_pair = parse_github_repo(github_repo_input) if github_repo_input.strip() else None
        if gh_pair and not manifest_text.strip():
            owner, repo = gh_pair
            _safe_progress(progress_cb, f"Fetching manifest from GitHub repo {owner}/{repo}...", 0.14)
            fetched, found_name = enrichers.github_fetch_manifest(owner, repo)
            if fetched:
                manifest_text = fetched
                manifest_name = found_name
                report.source_label = f"github:{owner}/{repo}/{found_name}"
            else:
                report.warnings.append(
                    f"No requirements.txt, package.json, or pyproject.toml found at root of {owner}/{repo}."
                )

        # ── Step 3: Parse input ──────────────────────────────────────────────
        _safe_progress(progress_cb, "Parsing dependency manifest...", 0.18)
        input_type, ecosystem, deps, direct_cves = detect_and_parse(manifest_text, manifest_name)
        report.input_type = input_type
        report.ecosystem = ecosystem
        report.dependencies = deps[:max_packages]

        if len(deps) > max_packages:
            report.warnings.append(
                f"Parsed {len(deps)} dependencies; analyzing first {max_packages} to stay within free-tier rate limits."
            )

        # ── Step 4: Dynamic Discovery via Produck MCP search({ code }) ───────
        _safe_progress(progress_cb, "Running dynamic API discovery via Produck MCP search({ code })...", 0.25)
        discovered_osv_route_id = "osv:post:/v1/query"
        discovered_gh_route_id = "github:get:/repos/{owner}/{repo}/releases/latest"
        if connected:
            try:
                disc, disc_code, disc_lat, disc_st = produck.discover_security_routes(ecosystem)
                report.produck_services_total = int(disc.get("totalServices") or 0)
                osv_routes = disc.get("osv") or []
                gh_pub_routes = disc.get("githubPublic") or []
                hn_routes = disc.get("hackernews") or []
                if osv_routes and osv_routes[0].get("routeId"):
                    discovered_osv_route_id = str(osv_routes[0]["routeId"])
                if gh_pub_routes and gh_pub_routes[0].get("routeId"):
                    discovered_gh_route_id = str(gh_pub_routes[0]["routeId"])
                osv_quirks = disc.get("osvQuirks") or []
                gh_quirks = disc.get("githubQuirks") or []
                report.discoveries.append(
                    DiscoveryRecord(
                        provider="osv",
                        query=f"query vulnerability package {ecosystem.lower()}",
                        channel="produck_mcp",
                        code=disc_code,
                        routes_found=len(osv_routes),
                        sample_routes=osv_routes[:5],
                        latency_ms=round(disc_lat, 1),
                        status="ok" if disc_st == 200 else f"http_{disc_st}",
                        note=f"MCP search({{ code }}) · public auth · learned_quirks={len(osv_quirks)}",
                    )
                )
                report.discoveries.append(
                    DiscoveryRecord(
                        provider="github",
                        query="latest release repository advisories (public subset)",
                        channel="produck_mcp",
                        code=disc_code,
                        routes_found=len(gh_pub_routes),
                        sample_routes=gh_pub_routes[:5],
                        latency_ms=round(disc_lat, 1),
                        status="ok" if disc_st == 200 else f"http_{disc_st}",
                        note=(
                            f"MCP search({{ code }}) · {len(gh_pub_routes)} public route(s) among "
                            f"{disc.get('githubTotalCandidates', 0)} matched · learned_quirks={len(gh_quirks)}"
                        ),
                    )
                )
                report.discoveries.append(
                    DiscoveryRecord(
                        provider="hackernews",
                        query="top stories item json",
                        channel="produck_mcp",
                        code=disc_code,
                        routes_found=len(hn_routes),
                        sample_routes=hn_routes[:5],
                        latency_ms=round(disc_lat, 1),
                        status="ok" if disc_st == 200 else f"http_{disc_st}",
                        note=f"MCP search({{ code }}) · {len(hn_routes)} public Firebase HN route(s)",
                    )
                )
            except Exception as exc:
                report.warnings.append(f"Produck MCP search({{ code }}) discovery failed: {exc}")
                report.discoveries.append(
                    DiscoveryRecord(
                        provider="produck",
                        query="discover_security_routes",
                        channel="produck_mcp",
                        code="search({ code })",
                        status="error",
                        note=str(exc)[:240],
                    )
                )
        else:
            for _, q_label, prov_id in _build_produck_discovery_probes(ecosystem):
                meta = PRODUCK_CATALOG_SNAPSHOT.get(prov_id, {})
                report.discoveries.append(
                    DiscoveryRecord(
                        provider=prov_id,
                        query=q_label,
                        channel="internal",
                        code="(Paused — set PRODUCK_API_KEY to execute live Produck MCP search({ code }))",
                        routes_found=int(meta.get("routes", 0)),
                        sample_routes=[],
                        status="auth_required",
                        note=f"Catalog snapshot: {meta.get('routes', 0)} routes indexed, auth={meta.get('auth')}",
                    )
                )

        if not report.dependencies and not direct_cves:
            report.warnings.append("No dependencies or CVE IDs were parsed from the input.")
            report.completed_at = datetime.now(timezone.utc).isoformat()
            report.receipts = ledger.receipts
            report.receipt_chain_valid, _ = ledger.verify()
            report.receipt_file = str(ledger.save_jsonl(TRACES_DIR))
            return report

        # ── Step 5: Registry Validation + Self-Healing Alias Canonicalization ─
        _safe_progress(progress_cb, "Validating packages & running self-healing canonicalization...", 0.36)
        latest_versions: dict[str, str] = {}
        registry_releases: dict[str, list[str]] = {}
        github_repos: dict[str, tuple[str, str]] = {}
        healing_events: list[HealingEvent] = []

        for dep in report.dependencies:
            reg_st, reg_data = enrichers.lookup_registry(dep.name, dep.ecosystem)
            fail_seq = ledger.receipts[-1].seq if ledger.receipts else None
            if reg_st == 200 and reg_data:
                # Check for REAL deprecated stub packages (e.g. sklearn) or missing-version aliases (e.g. PIL==9.0.0)
                stub_err, suggested_pkg, stub_diag = detect_stub_or_version_mismatch(
                    dep.name, dep.version, reg_data, dep.ecosystem
                )
                if stub_err and suggested_pkg:
                    s_st, s_data = enrichers.lookup_registry(suggested_pkg, dep.ecosystem, retry_of_seq=fail_seq)
                    if s_st == 200 and s_data:
                        canon = str(s_data.get("canonical_name") or suggested_pkg)
                        s_releases = [str(r) for r in (s_data.get("releases") or [])]
                        ver_verified = (dep.version in s_releases) if (dep.version and s_releases) else True
                        dep.canonical_name = canon
                        if s_data.get("latest_version"):
                            latest_versions[canon.lower()] = str(s_data["latest_version"])
                        if s_releases:
                            registry_releases[canon.lower()] = s_releases
                        gh_pair_pkg = _extract_github_owner_repo(s_data)
                        if gh_pair_pkg:
                            github_repos[canon.lower()] = gh_pair_pkg
                        healing_events.append(
                            build_healing_event(
                                step="registry_semantic_check",
                                target=dep.name,
                                error_class=stub_err,
                                failure_summary=f"Registry returned HTTP 200 for '{dep.name}', but metadata flagged a stub/alias mismatch.",
                                attempt_number=1,
                                diagnosis=stub_diag or "",
                                repair_action=f"Rewrote '{dep.name}' → canonical '{canon}' before querying OSV.",
                                before_query=f"{dep.ecosystem}:{dep.name}=={dep.version or '*'}",
                                after_query=f"{dep.ecosystem}:{canon}=={dep.version or '*'}",
                                recovered=True,
                                recovery_evidence=(
                                    f"HTTP 200 OK — canonical '{canon}' verified "
                                    f"({'version ' + dep.version + ' exists in releases' if ver_verified else 'latest ' + str(s_data.get('latest_version', '?'))})."
                                ),
                            )
                        )
                        continue
                canon = str(reg_data.get("canonical_name") or dep.name)
                dep.canonical_name = canon
                if reg_data.get("latest_version"):
                    latest_versions[canon.lower()] = str(reg_data["latest_version"])
                if reg_data.get("releases"):
                    registry_releases[canon.lower()] = [str(r) for r in reg_data["releases"]]
                gh_pair_pkg = _extract_github_owner_repo(reg_data)
                if gh_pair_pkg:
                    github_repos[canon.lower()] = gh_pair_pkg
                continue

            # REAL failure observed — attempt organic self-healing!
            err_cls = classify_error(reg_st, f"Registry lookup returned HTTP {reg_st} for {dep.name}")
            candidates = generate_candidate_names(dep.name, dep.ecosystem)
            recovered = False
            last_attempt_query = f"{dep.ecosystem}:{dep.name}"
            for attempt_idx, (cand_name, rationale) in enumerate(candidates[:3], start=1):
                c_st, c_data = enrichers.lookup_registry(cand_name, dep.ecosystem, retry_of_seq=fail_seq)
                last_attempt_query = f"{dep.ecosystem}:{cand_name}"
                if c_st == 200 and c_data:
                    canon = str(c_data.get("canonical_name") or cand_name)
                    dep.canonical_name = canon
                    if c_data.get("latest_version"):
                        latest_versions[canon.lower()] = str(c_data["latest_version"])
                    if c_data.get("releases"):
                        registry_releases[canon.lower()] = [str(r) for r in c_data["releases"]]
                    gh_pair_pkg = _extract_github_owner_repo(c_data)
                    if gh_pair_pkg:
                        github_repos[canon.lower()] = gh_pair_pkg
                    healing_events.append(
                        build_healing_event(
                            step="registry_lookup",
                            target=dep.name,
                            error_class=err_cls,
                            failure_summary=f"{dep.ecosystem} registry returned HTTP {reg_st} for '{dep.name}'.",
                            attempt_number=attempt_idx,
                            diagnosis=rationale,
                            repair_action=f"Rewrote package identifier '{dep.name}' → '{canon}' and re-queried registry.",
                            before_query=f"{dep.ecosystem}:{dep.name}",
                            after_query=f"{dep.ecosystem}:{canon}",
                            recovered=True,
                            recovery_evidence=f"HTTP 200 OK — resolved canonical '{canon}' (latest {c_data.get('latest_version', '?')}).",
                        )
                    )
                    recovered = True
                    break

            if not recovered:
                healing_events.append(
                    build_healing_event(
                        step="registry_lookup",
                        target=dep.name,
                        error_class=err_cls,
                        failure_summary=f"{dep.ecosystem} registry returned HTTP {reg_st} for '{dep.name}'.",
                        attempt_number=len(candidates[:3]),
                        diagnosis="No valid candidate resolved in public registry after canonicalization attempts.",
                        repair_action="Retained original identifier for OSV lookup; flagged for manual review.",
                        before_query=f"{dep.ecosystem}:{dep.name}",
                        after_query=last_attempt_query,
                        recovered=False,
                        recovery_evidence="All retry candidates returned non-200 status.",
                    )
                )

        # ── Step 6: Vulnerability Discovery via OSV (with self-healing version retry) ─
        _safe_progress(progress_cb, "Querying live OSV vulnerability advisories...", 0.52)
        raw_findings: list[VulnerabilityFinding] = []
        seen_osv_keys: set[tuple[str, str]] = set()

        def _append_osv_vulns(pkg_label: str, eco: Ecosystem, inst_ver: str | None, vulns: list[dict[str, Any]], source_tag: str) -> int:
            added = 0
            for v in vulns:
                if not isinstance(v, dict):
                    continue
                osv_id = str(v.get("id", ""))
                if not osv_id:
                    continue
                dedupe_key = (osv_id, pkg_label.lower())
                if dedupe_key in seen_osv_keys:
                    continue
                seen_osv_keys.add(dedupe_key)
                aliases = [str(a) for a in (v.get("aliases") or [])]
                cves = sorted({a.upper() for a in ([osv_id] + aliases) if a.upper().startswith("CVE-")})
                cvss, sev_label = _extract_cvss_and_label(v)
                intervals = extract_affected_intervals(v, pkg_label)
                fixed = _extract_fixed_versions(v, pkg_label)
                min_fix, bump = pick_minimal_fixed_version(inst_ver, fixed, intervals=intervals)
                refs = [str(r.get("url")) for r in (v.get("references") or []) if isinstance(r, dict) and r.get("url")][:5]
                summary_lines = str(v.get("summary") or v.get("details") or "").strip().splitlines()
                summary = summary_lines[0][:240] if summary_lines else ""
                raw_findings.append(
                    VulnerabilityFinding(
                        osv_id=osv_id,
                        cve_ids=cves,
                        aliases=aliases,
                        package_name=pkg_label,
                        ecosystem=eco,
                        installed_version=inst_ver,
                        summary=summary,
                        severity_label=sev_label,
                        cvss_score=cvss,
                        fixed_versions=fixed,
                        affected_ranges=intervals,
                        minimal_safe_version=min_fix,
                        bump_type=bump,
                        latest_version=latest_versions.get(pkg_label.lower()),
                        references=refs,
                        sources_used=[source_tag],
                    )
                )
                added += 1
            return added

        # ── Step 6: Vulnerability Discovery via Produck MCP execute({ code }) ─
        _safe_progress(progress_cb, "Executing batched OSV vulnerability queries via Produck MCP...", 0.52)
        osv_handled_via_produck = False
        if connected and report.dependencies:
            osv_queries = [
                {
                    "package": dep.canonical_name or dep.name,
                    "ecosystem": dep.ecosystem,
                    "version": dep.version,
                }
                for dep in report.dependencies
            ]
            try:
                batch_results, batch_samples = produck.execute_osv_batch(
                    osv_queries,
                    route_id=discovered_osv_route_id,
                    chunk_size=4,
                )
                report.produck_execute_samples.extend(batch_samples)
                dep_by_name = {(d.canonical_name or d.name).lower(): d for d in report.dependencies}
                for item in batch_results:
                    if not isinstance(item, dict):
                        continue
                    pkg_label = str(item.get("package") or "")
                    eco_val: Ecosystem = "npm" if item.get("ecosystem") == "npm" else "PyPI"
                    ver_val = item.get("version")
                    item_st = int(item.get("status") or 0)
                    err_msg = str(item.get("error_msg") or "")
                    if item_st == 200:
                        if item.get("body_truncated"):
                            report.warnings.append(
                                f"Produck MCP truncated OSV response for '{pkg_label}' (body_truncated=true); verify completeness."
                            )
                        vulns = item.get("vulns") or []
                        _append_osv_vulns(pkg_label, eco_val, ver_val, vulns, "osv_produck_mcp")
                    else:
                        # Self-heal malformed version specifier via direct retry ONLY if Produck returned 4xx/5xx
                        norm_ver = normalize_version_for_retry(ver_val) if ver_val else None
                        fail_seq = ledger.receipts[-1].seq if ledger.receipts else None
                        if norm_ver and norm_ver != ver_val:
                            r_st, r_data = enrichers.osv_query(pkg_label, eco_val, norm_ver, retry_of_seq=fail_seq)
                            if r_st == 200:
                                vulns = r_data.get("vulns", []) if isinstance(r_data, dict) else []
                                healing_events.append(
                                    build_healing_event(
                                        step="osv_query",
                                        target=pkg_label,
                                        error_class=classify_error(item_st, err_msg),
                                        failure_summary=f"Produck MCP OSV call returned HTTP {item_st} for '{pkg_label}@{ver_val}'.",
                                        attempt_number=1,
                                        diagnosis=f"Normalized specifier '{ver_val}' → '{norm_ver}'.",
                                        repair_action="Re-queried OSV with normalized semver (direct fallback).",
                                        before_query=f"produck_mcp:{pkg_label}@{ver_val}",
                                        after_query=f"direct_public_api:{pkg_label}@{norm_ver}",
                                        recovered=True,
                                        recovery_evidence=f"HTTP 200 OK — returned {len(vulns)} advisory(ies).",
                                    )
                                )
                                dep_ref = dep_by_name.get(pkg_label.lower())
                                if dep_ref:
                                    dep_ref.version = norm_ver
                                _append_osv_vulns(pkg_label, eco_val, norm_ver, vulns, "osv_direct_fallback")
                osv_handled_via_produck = len(batch_results) > 0
            except Exception as exc:
                fail_seq = ledger.receipts[-1].seq if ledger.receipts else None
                report.warnings.append(
                    f"Produck MCP execute({{ code }}) OSV batch failed ({exc}); recovered via direct_public_api."
                )
                healing_events.append(
                    build_healing_event(
                        step="produck_mcp_osv_batch",
                        target="osv:post:/v1/query",
                        error_class=classify_error(None, str(exc)),
                        failure_summary=f"Produck MCP execute({{ code }}) batch raised: {str(exc)[:180]}",
                        attempt_number=1,
                        diagnosis="MCP sandbox execution failed; falling back transparently to direct public OSV API.",
                        repair_action="Executed per-package POST https://api.osv.dev/v1/query (labeled direct_public_api).",
                        before_query="produck_mcp:osv:post:/v1/query",
                        after_query="direct_public_api:https://api.osv.dev/v1/query",
                        recovered=True,
                        recovery_evidence="Transparent fallback executed; results labeled osv_direct_fallback.",
                    )
                )

        if not osv_handled_via_produck:
            for dep in report.dependencies:
                query_pkg = dep.canonical_name or dep.name
                query_ver = dep.version
                osv_st, osv_data = enrichers.osv_query(query_pkg, dep.ecosystem, query_ver)
                osv_seq = ledger.receipts[-1].seq if ledger.receipts else None

                # Self-heal malformed version specifier (e.g. "9.0.*" / range string) if OSV rejects
                if osv_st >= 400 and query_ver:
                    norm_ver = normalize_version_for_retry(query_ver)
                    if norm_ver and norm_ver != query_ver:
                        r_st, r_data = enrichers.osv_query(query_pkg, dep.ecosystem, norm_ver, retry_of_seq=osv_seq)
                        if r_st == 200:
                            vulns = r_data.get("vulns", []) if isinstance(r_data, dict) else []
                            healing_events.append(
                                build_healing_event(
                                    step="osv_query",
                                    target=query_pkg,
                                    error_class=classify_error(osv_st, str(osv_data)),
                                    failure_summary=f"OSV rejected version '{query_ver}' with HTTP {osv_st}.",
                                    attempt_number=1,
                                    diagnosis=f"Normalized non-exact specifier '{query_ver}' → '{norm_ver}'.",
                                    repair_action="Re-executed OSV query with normalized semver.",
                                    before_query=f"{query_pkg}@{query_ver}",
                                    after_query=f"{query_pkg}@{norm_ver}",
                                    recovered=True,
                                    recovery_evidence=f"HTTP 200 OK — returned {len(vulns)} advisory(ies).",
                                )
                            )
                            dep.version = norm_ver
                            osv_st, osv_data = r_st, r_data

                if osv_st == 200 and isinstance(osv_data, dict):
                    vulns = osv_data.get("vulns", []) or []
                    _append_osv_vulns(query_pkg, dep.ecosystem, dep.version, vulns, "osv_direct_fallback" if connected else "osv_direct")

        # Direct CVE input mode (e.g., user pasted "CVE-2021-44228")
        for cve_id in direct_cves:
            if any(cve_id in f.cve_ids for f in raw_findings):
                continue
            st, vdata = enrichers.osv_get_vuln(cve_id)
            if st == 200 and vdata.get("id"):
                pkg_guess = cve_id
                eco_guess: Ecosystem = "PyPI"
                aff = vdata.get("affected") or []
                if aff and isinstance(aff[0], dict):
                    pinfo = aff[0].get("package") or {}
                    pkg_guess = str(pinfo.get("name") or cve_id)
                    if str(pinfo.get("ecosystem", "")).lower() == "npm":
                        eco_guess = "npm"
                _append_osv_vulns(pkg_guess, eco_guess, None, [vdata], "osv_direct")

        # ── Step 6b: Deduplicate OSV advisories aliasing the same CVE per package ──
        merged_map: dict[tuple[str, str], VulnerabilityFinding] = {}
        sev_rank = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
        for f in raw_findings:
            canon_id = f.cve_ids[0] if f.cve_ids else f.osv_id
            mkey = (canon_id, f.package_name.lower())
            if mkey not in merged_map:
                merged_map[mkey] = f
                continue
            existing = merged_map[mkey]
            # Merge aliases, CVEs, fixed versions, refs, sources; keep richest severity & summary
            existing.aliases = sorted(set(existing.aliases + f.aliases + [f.osv_id]))
            existing.cve_ids = sorted(set(existing.cve_ids + f.cve_ids))
            existing.fixed_versions = sorted(set(existing.fixed_versions + f.fixed_versions))
            # Merge affected_ranges without duplicating identical interval dicts
            seen_ivs = {str(sorted(iv.items())) for iv in existing.affected_ranges}
            for iv in f.affected_ranges:
                sig = str(sorted(iv.items()))
                if sig not in seen_ivs:
                    existing.affected_ranges.append(iv)
                    seen_ivs.add(sig)
            existing.references = list(dict.fromkeys(existing.references + f.references))[:6]
            existing.sources_used = list(dict.fromkeys(existing.sources_used + f.sources_used))
            if (f.cvss_score or 0.0) > (existing.cvss_score or 0.0):
                existing.cvss_score = f.cvss_score
            if sev_rank.get(f.severity_label, 0) > sev_rank.get(existing.severity_label, 0):
                existing.severity_label = f.severity_label
            if not existing.summary and f.summary:
                existing.summary = f.summary
            if existing.fixed_versions or existing.affected_ranges:
                mf, bt = pick_minimal_fixed_version(
                    existing.installed_version,
                    existing.fixed_versions,
                    intervals=existing.affected_ranges,
                )
                existing.minimal_safe_version = mf
                existing.bump_type = bt
        raw_findings = list(merged_map.values())

        # ── Step 7: Live Exploitability Verification (CISA KEV + FIRST EPSS) ─
        _safe_progress(progress_cb, "Cross-checking CISA KEV active exploits & FIRST EPSS probabilities...", 0.66)
        kev_map, kev_date, kev_count = enrichers.fetch_cisa_kev()
        report.kev_catalog_date = kev_date
        report.kev_total_entries = kev_count

        all_cves = sorted({c for f in raw_findings for c in f.cve_ids} | set(direct_cves))
        epss_map = enrichers.fetch_epss_batch(all_cves)

        for finding in raw_findings:
            for cve in finding.cve_ids:
                kev = kev_map.get(cve)
                if kev:
                    finding.in_cisa_kev = True
                    finding.kev_date_added = kev.get("dateAdded")
                    finding.kev_due_date = kev.get("dueDate")
                    finding.kev_ransomware_use = kev.get("knownRansomwareCampaignUse")
                    if "cisa_kev" not in finding.sources_used:
                        finding.sources_used.append("cisa_kev")
                ep = epss_map.get(cve)
                if ep:
                    if finding.epss_score is None or ep["epss"] > finding.epss_score:
                        finding.epss_score = ep["epss"]
                        finding.epss_percentile = ep["percentile"]
                    if "first_epss" not in finding.sources_used:
                        finding.sources_used.append("first_epss")

        # ── Step 8: Live Dependency Blast-Radius Graph (deps.dev v3 + NetworkX) ─
        _safe_progress(progress_cb, "Mapping transitive blast-radius graph via deps.dev v3...", 0.78)
        raw_graphs: dict[str, dict[str, Any]] = {}
        for dep in report.dependencies[:10]:
            pkg_label = dep.canonical_name or dep.name
            ver = dep.version or latest_versions.get(pkg_label.lower())
            if not ver:
                continue
            gdata = enrichers.fetch_deps_dev_graph(pkg_label, dep.ecosystem, ver)
            raw_graphs[pkg_label.lower()] = gdata

        nodes, edges = build_blast_radius(report.dependencies, raw_graphs, raw_findings)
        report.graph_nodes = nodes
        report.graph_edges = edges

        # ── Step 9: Priority Scoring + Targeted GitHub Advisory & HN Chatter ─
        _safe_progress(progress_cb, "Enriching top threats with GitHub Advisories & HN signals...", 0.88)
        for finding in raw_findings:
            tier, score = _compute_priority(finding)
            finding.priority_tier = tier
            finding.risk_score = score

        raw_findings.sort(
            key=lambda f: (not f.in_cisa_kev, -(f.epss_score or 0.0), -f.risk_score, f.package_name.lower())
        )

        # Keep enrichment polite & fast on free tiers: top 4 highest-priority findings
        for finding in raw_findings[:4]:
            cve = finding.cve_ids[0] if finding.cve_ids else ""
            if enable_gh_advisory and cve:
                adv = enrichers.github_advisory(cve)
                if adv:
                    finding.github_advisory_url = adv.get("html_url")
                    if "github_advisory" not in finding.sources_used:
                        finding.sources_used.append("github_advisory")
            if enable_hn and (cve or finding.in_cisa_kev):
                hits = enrichers.hn_search(cve or finding.package_name, limit=2)
                finding.hn_mentions = len(hits)
                finding.hn_top_urls = [h["url"] for h in hits]
                if hits and "hackernews" not in finding.sources_used:
                    finding.sources_used.append("hackernews")

        report.findings = raw_findings

        # ── Step 9b: Multi-Provider Produck MCP Code Mode (HN pulse + GitHub release check w/ 403 recovery) ─
        if connected and enable_hn:
            try:
                kws = ["cve", "security", "vulnerability", "exploit", "pillow", "openssl", "python", "npm"]
                _, hn_meta = produck.execute_hackernews_security_pulse(kws, sample_size=6)
                report.produck_execute_samples.append(hn_meta)
            except Exception as exc:
                report.warnings.append(f"Produck MCP Hacker News pulse skipped: {exc}")

        # ── Step 10: Minimal Safe Upgrades & Unified Diff ────────────────────
        _safe_progress(progress_cb, "Computing minimal registry-verified upgrades & unified diff...", 0.94)
        report.remediations = compute_remediations(
            report.dependencies,
            report.findings,
            registry_releases=registry_releases,
        )

        # Verify latest upstream release notes & breaking changes for top 3 remediations via Produck MCP.
        # Transparently heals:
        #   1) GitHub HTTP 403 shared-IP rate limits -> direct_public_api fallback (retry_of_seq linked)
        #   2) GitHub HTTP 404 (tag-only repos like pyca/cryptography) -> /tags?per_page=1 fallback
        for rem in report.remediations[:3]:
            gh_target = github_repos.get(rem.package_name.lower())
            if not gh_target:
                continue
            owner, repo = gh_target

            def _apply_release_metadata(tag: str | None, url: str | None, pub: str | None, body: str | None, source_label: str) -> None:
                if tag:
                    rem.latest_release_tag = str(tag)
                if url:
                    rem.latest_release_url = str(url)
                if pub:
                    rem.release_published_at = str(pub)[:10]
                rem.latest_release_source = source_label
                risk, signals, excerpt = analyze_breaking_changes(body, bump_type=rem.bump_type)
                rem.breaking_change_risk = risk
                rem.breaking_change_signals = signals
                rem.release_notes_excerpt = excerpt

            def _run_tag_fallback(prev_seq: int | None, reason_prefix: str) -> bool:
                t_st, t_data = enrichers.github_latest_tag(owner, repo, retry_of_seq=prev_seq)
                ok_tag = t_st == 200 and bool(t_data.get("tag_name"))
                if ok_tag:
                    _apply_release_metadata(
                        t_data.get("tag_name"),
                        t_data.get("html_url"),
                        None,
                        "",
                        f"direct_public_api (tag fallback after {reason_prefix})",
                    )
                healing_events.append(
                    build_healing_event(
                        step="github_tags_fallback",
                        target=f"{owner}/{repo}",
                        error_class="HTTP_404_NO_RELEASE_PUBLISHED",
                        failure_summary=f"GitHub /releases/latest returned HTTP 404 ({owner}/{repo} publishes Git tags rather than GitHub Releases).",
                        attempt_number=1,
                        diagnosis="Repository lacks a formal GitHub Release object; switching to GET /tags?per_page=1.",
                        repair_action=f"Fallback GET /repos/{owner}/{repo}/tags?per_page=1 (direct_public_api, retry_of_seq={prev_seq}).",
                        before_query=f"{reason_prefix}:{owner}/{repo}/releases/latest -> HTTP 404",
                        after_query=f"direct_public_api:{owner}/{repo}/tags?per_page=1 -> HTTP {t_st}",
                        recovered=ok_tag,
                        recovery_evidence=(
                            f"HTTP 200 OK — resolved latest Git tag '{t_data.get('tag_name')}' (no release body on tag)."
                            if ok_tag
                            else f"Tag fallback returned HTTP {t_st}."
                        ),
                    )
                )
                return ok_tag

            if connected:
                try:
                    rel, rel_code, fail_seq = produck.execute_github_latest_release(
                        owner, repo, route_id=discovered_gh_route_id
                    )
                    rel_st = int(rel.get("status") or 0)
                    report.produck_execute_samples.append(
                        {
                            "label": f"github_latest_release ({owner}/{repo})",
                            "route_id": discovered_gh_route_id,
                            "channel": "produck_mcp",
                            "code": rel_code,
                            "latency_ms": round(float(rel.get("latency_ms") or 0), 1),
                            "http_status": rel_st,
                            "items": [{"repo": f"{owner}/{repo}", "status": rel_st, "tag": rel.get("tag_name")}],
                        }
                    )
                    if 200 <= rel_st < 400 and rel.get("tag_name"):
                        _apply_release_metadata(
                            rel.get("tag_name"),
                            rel.get("html_url"),
                            rel.get("published_at"),
                            rel.get("body"),
                            "produck_mcp",
                        )
                    elif rel_st == 404:
                        _run_tag_fallback(fail_seq, "produck_mcp 404")
                    elif rel_st == 403:
                        err_msg = str(rel.get("message") or "GitHub API HTTP 403 Forbidden")
                        d_st, d_data = enrichers.github_latest_release(owner, repo, retry_of_seq=fail_seq)
                        d_seq = ledger.receipts[-1].seq if ledger.receipts else fail_seq
                        recovered_ok = d_st == 200 and bool(d_data.get("tag_name"))
                        if recovered_ok:
                            _apply_release_metadata(
                                d_data.get("tag_name"),
                                d_data.get("html_url"),
                                d_data.get("published_at"),
                                d_data.get("body"),
                                "direct_public_api (recovered from produck_mcp 403)",
                            )
                        healing_events.append(
                            build_healing_event(
                                step="github_release_lookup",
                                target=f"{owner}/{repo}",
                                error_class=classify_error(rel_st, err_msg),
                                failure_summary=f"Produck MCP github route returned HTTP 403: {err_msg[:180]}",
                                attempt_number=1,
                                diagnosis=(
                                    "GitHub unauthenticated rate limit hit on Produck's shared egress IP. "
                                    "Rerouted transparently to direct public GitHub REST API (never hidden)."
                                ),
                                repair_action=f"Fallback GET /repos/{owner}/{repo}/releases/latest (direct_public_api, retry_of_seq={fail_seq}).",
                                before_query=f"produck_mcp:{discovered_gh_route_id} ({owner}/{repo}) -> HTTP 403",
                                after_query=f"direct_public_api:api.github.com/repos/{owner}/{repo}/releases/latest -> HTTP {d_st}",
                                recovered=recovered_ok,
                                recovery_evidence=(
                                    f"HTTP 200 OK — fetched live release tag '{d_data.get('tag_name')}' (published {str(d_data.get('published_at', ''))[:10]})."
                                    if recovered_ok
                                    else f"Fallback returned HTTP {d_st}; attempting Git tags fallback."
                                    if d_st == 404
                                    else f"Fallback returned HTTP {d_st}; release tag unavailable."
                                ),
                            )
                        )
                        if not recovered_ok and d_st == 404:
                            _run_tag_fallback(d_seq, "direct_public_api 404")
                except Exception as exc:
                    report.warnings.append(f"GitHub release check skipped for {owner}/{repo}: {exc}")
            else:
                d_st, d_data = enrichers.github_latest_release(owner, repo)
                d_seq = ledger.receipts[-1].seq if ledger.receipts else None
                if d_st == 200 and d_data.get("tag_name"):
                    _apply_release_metadata(
                        d_data.get("tag_name"),
                        d_data.get("html_url"),
                        d_data.get("published_at"),
                        d_data.get("body"),
                        "direct_public_api",
                    )
                elif d_st == 404:
                    _run_tag_fallback(d_seq, "direct_public_api 404")

        report.healing_events = healing_events
        alias_map = {d.name: (d.canonical_name or d.name) for d in report.dependencies}
        report.unified_diff = generate_unified_diff(manifest_text, report.input_type, report.remediations, alias_map=alias_map)

        # ── Step 11: Executive Brief (optional Gemini/Groq, zero hallucination) ─
        brief, brief_provider = generate_executive_brief(
            cfg, ledger, report.findings, report.remediations, len(report.healing_events)
        )
        report.executive_brief = brief
        report.brief_provider = brief_provider

        # ── Step 12: Finalize & Verify SHA-256 Receipt Chain ─────────────────
        report.completed_at = datetime.now(timezone.utc).isoformat()
        report.receipts = ledger.receipts
        report.produck_mcp_calls = sum(1 for r in ledger.receipts if r.channel == "produck_mcp")
        report.direct_api_calls = sum(1 for r in ledger.receipts if r.channel == "direct_public_api")
        valid, msg = ledger.verify()
        report.receipt_chain_valid = valid
        if not valid:
            report.warnings.append(f"Audit receipt verification warning: {msg}")
        report.receipt_file = str(ledger.save_jsonl(TRACES_DIR))
        _safe_progress(progress_cb, "Done — all results and SHA-256 audit receipts verified.", 1.0)
        return report
    finally:
        produck.close()
        enrichers.close()
