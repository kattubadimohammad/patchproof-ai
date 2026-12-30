"""Optional free-tier LLM executive brief (Gemini / Groq) grounded strictly in verified findings."""
from __future__ import annotations

import json
import time

import httpx

from patchproof.audit import AuditLedger
from patchproof.config import Settings
from patchproof.models import RemediationAction, VulnerabilityFinding


def _deterministic_brief(
    findings: list[VulnerabilityFinding],
    remediations: list[RemediationAction],
    healing_count: int,
    *,
    hn_specific_count: int = 0,
    transitive_count: int = 0,
) -> str:
    if not findings:
        return (
            "No known vulnerabilities were matched against the live OSV, CISA KEV, and EPSS feeds "
            "for the parsed dependency versions. Keep lockfiles pinned and re-check on release."
        )
    kev_hits = [f for f in findings if f.in_cisa_kev]
    high_epss = [f for f in findings if (f.epss_score or 0.0) >= 0.15]
    kev_verb = "is" if len(kev_hits) == 1 else "are"
    epss_verb = "carries" if len(high_epss) == 1 else "carry"
    scope_note = f" (including **{transitive_count}** transitive)" if transitive_count else ""
    lines = [
        f"**Triage Verdict:** Out of **{len(findings)}** live advisory matches{scope_note}, "
        f"**{len(kev_hits)}** {kev_verb} confirmed actively exploited in CISA KEV and "
        f"**{len(high_epss)}** {epss_verb} EPSS ≥ 15%."
    ]
    if remediations:
        top = remediations[:3]
        fixes = ", ".join(
            f"`{r.package_name} {r.from_version or '?'} → {r.to_version}` ({r.bump_type}"
            + (f", driven by {r.blocking_advisory_id}" if r.blocking_advisory_id else "")
            + (f", ⚠ {len(r.unfixed_advisories)} unfixed" if r.unfixed_advisories else "")
            + ")"
            for r in top
        )
        lines.append(f"**Immediate Minimal Upgrades:** {fixes}.")
        unfixed_any = [r for r in remediations if r.unfixed_advisories]
        if unfixed_any:
            details = "; ".join(f"`{r.package_name}`: {', '.join(r.unfixed_advisories[:2])}" for r in unfixed_any[:3])
            lines.append(f"**Open Unfixed Risk:** {details}. Do not treat these packages as 100% cleared yet.")
    else:
        lines.append("**Immediate Action:** Inspect upstream advisories for packages lacking a published fixed version.")
    if hn_specific_count:
        lines.append(f"**Community Signal:** **{hn_specific_count}** live Hacker News story(ies) matched specific scanned package(s)/CVE(s).")
    if healing_count:
        lines.append(f"**Resilience:** Recovered automatically from **{healing_count}** real runtime mismatch(es) / error(s).")
    lines.append("*Generated deterministically from verified API outputs (no LLM key configured).*")
    return "\n\n".join(lines)


def generate_executive_brief(
    settings: Settings,
    ledger: AuditLedger,
    findings: list[VulnerabilityFinding],
    remediations: list[RemediationAction],
    healing_count: int,
    *,
    hn_security_pulse: list[dict] | None = None,
) -> tuple[str, str]:
    """Return (markdown_brief, provider_label)."""
    hn_specific_count = sum(1 for item in (hn_security_pulse or []) if item.get("match_scope") == "specific")
    transitive_count = sum(1 for f in findings if getattr(f, "dependency_scope", "direct") == "transitive")
    if not findings:
        return (
            _deterministic_brief(
                findings, remediations, healing_count,
                hn_specific_count=hn_specific_count, transitive_count=transitive_count,
            ),
            "deterministic",
        )

    # Compact factual context only — zero hallucination room
    summary_payload = {
        "total_findings": len(findings),
        "kev_count": sum(1 for f in findings if f.in_cisa_kev),
        "high_epss_count": sum(1 for f in findings if (f.epss_score or 0.0) >= 0.2),
        "healing_events": healing_count,
        "top_findings": [
            {
                "id": f.cve_ids[0] if f.cve_ids else f.osv_id,
                "pkg": f.package_name,
                "ver": f.installed_version,
                "kev": f.in_cisa_kev,
                "epss": f.epss_score,
                "cvss": f.cvss_score,
                "fix": f.minimal_safe_version,
                "bump": f.bump_type,
                "blast": f.blast_radius_count,
            }
            for f in findings[:8]
        ],
        "remediations": [r.model_dump() for r in remediations[:6]],
    }
    prompt = (
        "You are PatchProof AI, a concise AppSec incident commander. "
        "Write a crisp 4-sentence executive remediation brief strictly using the JSON facts below. "
        "Do NOT invent CVEs, versions, or claims. Highlight which vulnerabilities require action NOW vs can wait.\n\n"
        f"{json.dumps(summary_payload)}"
    )

    # 1. Try Gemini free tier if configured
    if settings.has_gemini_key:
        t0 = time.perf_counter()
        try:
            from google import genai

            client = genai.Client(api_key=settings.gemini_api_key)
            resp = client.models.generate_content(model="gemini-2.5-flash", contents=prompt)
            lat = (time.perf_counter() - t0) * 1000.0
            text = (resp.text or "").strip()
            if text:
                ledger.record(
                    action="llm.executive_brief",
                    channel="llm_planner",
                    provider="gemini-2.5-flash",
                    request_summary=f"Summarize {len(findings)} verified findings",
                    status="ok",
                    latency_ms=lat,
                    response_summary=text[:300],
                )
                return text, "gemini-2.5-flash"
        except Exception as exc:
            lat = (time.perf_counter() - t0) * 1000.0
            ledger.record(
                action="llm.executive_brief",
                channel="llm_planner",
                provider="gemini-2.5-flash",
                request_summary=f"Summarize {len(findings)} verified findings",
                status="error",
                latency_ms=lat,
                response_summary=str(exc),
            )

    # 2. Try Groq free tier if configured
    if settings.has_groq_key:
        t0 = time.perf_counter()
        try:
            resp = httpx.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers={"Authorization": f"Bearer {settings.groq_api_key}", "Content-Type": "application/json"},
                json={
                    "model": "llama-3.3-70b-versatile",
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.1,
                    "max_tokens": 260,
                },
                timeout=20.0,
            )
            lat = (time.perf_counter() - t0) * 1000.0
            if resp.status_code == 200:
                text = resp.json()["choices"][0]["message"]["content"].strip()
                ledger.record(
                    action="llm.executive_brief",
                    channel="llm_planner",
                    provider="groq/llama-3.3-70b",
                    request_summary=f"Summarize {len(findings)} verified findings",
                    status="ok",
                    http_status=resp.status_code,
                    latency_ms=lat,
                    response_summary=text[:300],
                )
                return text, "groq/llama-3.3-70b"
        except Exception as exc:
            ledger.record(
                action="llm.executive_brief",
                channel="llm_planner",
                provider="groq/llama-3.3-70b",
                request_summary=f"Summarize {len(findings)} verified findings",
                status="error",
                response_summary=str(exc),
            )

    return (
        _deterministic_brief(
            findings, remediations, healing_count,
            hn_specific_count=hn_specific_count, transitive_count=transitive_count,
        ),
        "deterministic",
    )
