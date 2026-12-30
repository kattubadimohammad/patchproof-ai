"""Typed Pydantic models shared across PatchProof AI."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

Ecosystem = Literal["PyPI", "npm"]
ExecutionChannel = Literal["produck_mcp", "direct_public_api", "llm_planner", "internal"]
PriorityTier = Literal["URGENT_EXPLOITED", "HIGH_PROBABILITY", "PATCH_READY", "MONITOR"]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class DependencyItem(BaseModel):
    raw_line: str
    name: str
    ecosystem: Ecosystem
    version: str | None = None
    specifier: str = ""
    version_is_exact: bool = True
    constraint_note: str = ""
    canonical_name: str | None = None
    source: str = "direct"


class DiscoveryRecord(BaseModel):
    provider: str
    query: str
    channel: ExecutionChannel
    code: str
    routes_found: int = 0
    sample_routes: list[dict[str, Any]] = Field(default_factory=list)
    latency_ms: float = 0.0
    status: str = "ok"
    note: str = ""


class HealingEvent(BaseModel):
    step: str
    target: str
    error_class: str
    failure_summary: str
    attempt_number: int
    diagnosis: str
    repair_action: str
    before_query: str
    after_query: str
    recovered: bool
    recovery_evidence: str
    timestamp: str = Field(default_factory=utc_now_iso)


class VulnerabilityFinding(BaseModel):
    osv_id: str
    cve_ids: list[str] = Field(default_factory=list)
    aliases: list[str] = Field(default_factory=list)
    package_name: str
    ecosystem: Ecosystem
    installed_version: str | None = None
    summary: str = ""
    severity_label: str = "UNKNOWN"
    cvss_score: float | None = None
    cvss_source: str = ""  # numeric | cvss_v3_vector | severity_estimate | ""
    in_cisa_kev: bool = False
    kev_date_added: str | None = None
    kev_ransomware_use: str | None = None
    kev_due_date: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    fixed_versions: list[str] = Field(default_factory=list)
    affected_ranges: list[dict[str, Any]] = Field(default_factory=list)
    minimal_safe_version: str | None = None
    bump_type: str | None = None  # patch | minor | major | unknown
    latest_version: str | None = None
    blast_radius_count: int = 0
    exposure_paths: list[str] = Field(default_factory=list)
    hn_mentions: int = 0
    hn_top_urls: list[str] = Field(default_factory=list)
    github_advisory_url: str | None = None
    release_notes_excerpt: str | None = None
    priority_tier: PriorityTier = "MONITOR"
    risk_score: float = 0.0
    references: list[str] = Field(default_factory=list)
    sources_used: list[str] = Field(default_factory=list)
    evidence_note: str = ""
    dependency_scope: Literal["direct", "transitive"] = "direct"
    pulled_in_by: list[str] = Field(default_factory=list)


class RemediationAction(BaseModel):
    package_name: str
    ecosystem: Ecosystem
    from_version: str | None
    to_version: str
    bump_type: str
    resolves_ids: list[str] = Field(default_factory=list)
    advisories_evaluated: int = 0
    blocking_advisory_id: str | None = None
    earlier_line_fixes: list[str] = Field(default_factory=list)
    unfixed_advisories: list[str] = Field(default_factory=list)
    verified_in_registry: bool = False
    verification_source: str = ""
    solver_reasoning: str = ""
    urgent_kev: bool = False
    max_epss: float = 0.0
    blast_radius_count: int = 0
    latest_release_tag: str | None = None
    latest_release_url: str | None = None
    latest_release_source: str = ""
    release_published_at: str | None = None
    release_notes_excerpt: str = ""
    breaking_change_risk: str = "UNKNOWN"  # HIGH | MODERATE | LOW | UNKNOWN
    breaking_change_signals: list[str] = Field(default_factory=list)
    rationale: str = ""


class GraphEdge(BaseModel):
    source: str
    target: str
    relation: str = "depends_on"
    vulnerable: bool = False


class AuditReceipt(BaseModel):
    seq: int
    timestamp: str
    action: str
    channel: ExecutionChannel
    provider: str
    request_summary: str
    status: str
    http_status: int | None = None
    latency_ms: float = 0.0
    response_summary: str = ""
    retry_of_seq: int | None = None
    redactions_applied: int = 0
    prev_hash: str
    entry_hash: str


class RunReport(BaseModel):
    run_id: str
    started_at: str
    completed_at: str = ""
    input_type: str
    ecosystem: Ecosystem
    source_label: str = ""
    produck_connected: bool = False
    produck_status: str = ""
    produck_tools: list[str] = Field(default_factory=list)
    produck_route_count_available: int = 0
    produck_services_total: int = 0
    produck_execute_samples: list[dict[str, Any]] = Field(default_factory=list)
    hn_security_pulse: list[dict[str, Any]] = Field(default_factory=list)
    transitive_total_discovered: int = 0
    transitive_scanned_count: int = 0
    transitive_findings_count: int = 0
    transitive_scan_cap: int = 12
    produck_mcp_calls: int = 0
    direct_api_calls: int = 0
    dependencies: list[DependencyItem] = Field(default_factory=list)
    discoveries: list[DiscoveryRecord] = Field(default_factory=list)
    findings: list[VulnerabilityFinding] = Field(default_factory=list)
    healing_events: list[HealingEvent] = Field(default_factory=list)
    remediations: list[RemediationAction] = Field(default_factory=list)
    unified_diff: str = ""
    graph_edges: list[GraphEdge] = Field(default_factory=list)
    graph_nodes: list[dict[str, Any]] = Field(default_factory=list)
    executive_brief: str = ""
    brief_provider: str = ""
    warnings: list[str] = Field(default_factory=list)
    receipts: list[AuditReceipt] = Field(default_factory=list)
    receipt_chain_valid: bool = False
    receipt_file: str = ""
    kev_catalog_date: str | None = None
    kev_total_entries: int = 0
