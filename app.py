"""PatchProof AI — Competition-Grade Streamlit Command Center.

Built solo for Produck Quackathon 2026. Zero mocks, zero fake vulnerabilities,
transparent execution provenance, and SHA-256 hash-linked audit receipts.
"""
from __future__ import annotations

import html
import json
import re
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from patchproof.audit import verify_receipt_chain
from patchproof.config import PRODUCK_CATALOG_SNAPSHOT, PRODUCK_TOTAL_PROVIDERS, load_settings
from patchproof.models import RunReport
from patchproof.orchestrator import run_patchproof

st.set_page_config(
    page_title="PatchProof AI · Supply-Chain Exploitability & Self-Healing Agent",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Editorial Dark Cyber Theme (far from default Streamlit) ──────────────────
st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');

    html, body, [class*="css"] { font-family: 'Inter', sans-serif; }
    code, pre, .mono { font-family: 'JetBrains Mono', monospace !important; }

    .stApp {
        background: radial-gradient(circle at 12% 8%, rgba(56,189,248,0.10), transparent 38%),
                    radial-gradient(circle at 88% 12%, rgba(16,185,129,0.08), transparent 36%),
                    #070B14;
        color: #E5E7EB;
    }
    .stApp a { color: #38BDF8 !important; text-decoration: none; }
    .stApp a:hover { text-decoration: underline; }
    section[data-testid="stSidebar"] {
        background: #0C1220;
        border-right: 1px solid rgba(148,163,184,0.14);
    }
    .pp-hero {
        background: linear-gradient(135deg, rgba(15,23,42,0.92) 0%, rgba(12,18,32,0.88) 100%);
        border: 1px solid rgba(56,189,248,0.22);
        border-radius: 16px;
        padding: 1.4rem 1.7rem;
        margin-bottom: 1.1rem;
        box-shadow: 0 18px 48px rgba(0,0,0,0.40);
    }
    .pp-hero-title {
        font-size: 2.05rem;
        font-weight: 800;
        letter-spacing: -0.03em;
        margin: 0;
        background: linear-gradient(90deg, #F8FAFC 0%, #38BDF8 55%, #10B981 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
    }
    .pp-hero-sub {
        color: #94A3B8;
        font-size: 0.98rem;
        margin: 0.35rem 0 0.85rem 0;
    }
    .pp-badge {
        display: inline-block;
        padding: 0.24rem 0.65rem;
        border-radius: 999px;
        font-size: 0.74rem;
        font-weight: 600;
        margin-right: 0.45rem;
        margin-bottom: 0.25rem;
        border: 1px solid rgba(148,163,184,0.22);
        background: rgba(15,23,42,0.75);
        color: #CBD5E1;
    }
    .pp-badge-ok { border-color: rgba(16,185,129,0.45); color: #34D399; background: rgba(16,185,129,0.10); }
    .pp-badge-warn { border-color: rgba(245,158,11,0.45); color: #FBBF24; background: rgba(245,158,11,0.10); }
    .pp-badge-crit { border-color: rgba(239,68,68,0.45); color: #F87171; background: rgba(239,68,68,0.10); }
    .pp-badge-cyan { border-color: rgba(56,189,248,0.45); color: #38BDF8; background: rgba(56,189,248,0.10); }

    .pp-kpi-grid {
        display: grid;
        grid-template-columns: repeat(6, minmax(0, 1fr));
        gap: 0.7rem;
        margin-bottom: 1rem;
    }
    @media (max-width: 1100px) {
        .pp-kpi-grid {
            grid-template-columns: repeat(3, minmax(0, 1fr));
        }
    }
    @media (max-width: 720px) {
        .pp-kpi-grid {
            grid-template-columns: repeat(2, minmax(0, 1fr));
        }
    }
    .pp-kpi {
        background: rgba(15,23,42,0.86);
        border: 1px solid rgba(148,163,184,0.15);
        border-radius: 12px;
        padding: 0.85rem 0.95rem;
        min-width: 0;
    }
    .pp-kpi-label {
        font-size: 0.72rem;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: #94A3B8;
        font-weight: 600;
    }
    .pp-kpi-val {
        font-size: 1.55rem;
        font-weight: 800;
        color: #F8FAFC;
        margin-top: 0.2rem;
        line-height: 1.1;
    }
    .pp-kpi-sub { font-size: 0.72rem; color: #64748B; margin-top: 0.25rem; }

    .pp-card {
        background: rgba(15,23,42,0.82);
        border: 1px solid rgba(148,163,184,0.16);
        border-radius: 12px;
        padding: 1rem 1.1rem;
        margin-bottom: 0.75rem;
    }
    .pp-card-kev { border-left: 4px solid #EF4444; }
    .pp-card-high { border-left: 4px solid #F59E0B; }
    .pp-card-ok { border-left: 4px solid #10B981; }
    .pp-card-heal { border-left: 4px solid #38BDF8; }
    .pp-diff-before {
        background: rgba(239,68,68,0.10);
        border: 1px solid rgba(239,68,68,0.28);
        border-radius: 8px;
        padding: 0.55rem 0.75rem;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.78rem;
        color: #FCA5A5;
    }
    .pp-diff-after {
        background: rgba(16,185,129,0.10);
        border: 1px solid rgba(16,185,129,0.28);
        border-radius: 8px;
        padding: 0.55rem 0.75rem;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.78rem;
        color: #6EE7B7;
    }
    .stTabs [data-baseweb="tab-list"] { gap: 0.4rem; }
    .stTabs [data-baseweb="tab"] {
        background: rgba(15,23,42,0.65);
        border: 1px solid rgba(148,163,184,0.15);
        border-radius: 10px 10px 0 0;
        padding: 0.45rem 0.95rem;
        font-weight: 600;
        color: #94A3B8;
    }
    .stTabs [aria-selected="true"] {
        background: rgba(56,189,248,0.14);
        border-color: rgba(56,189,248,0.45);
        color: #F8FAFC;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# ── Real Curated Input Presets (zero fake outputs — all hit live APIs!) ─────
PRESETS = {
    "Python Web + Real Alias Self-Heal": {
        "filename": "requirements.txt",
        "content": (
            "# Real-world messy manifest triggering 3 organic self-healing classes:\n"
            "# PIL (version mismatch), sklearn (deprecated stub), cv2/yaml (HTTP 404)\n"
            "PIL==9.0.0\n"
            "sklearn==1.0.2\n"
            "cv2==4.5.5.64\n"
            "yaml==5.3.1\n"
            "requests==2.28.0\n"
            "urllib3==1.26.5\n"
            "cryptography==39.0.0\n"
            "Jinja2==3.1.2\n"
            "Werkzeug==2.2.2\n"
        ),
    },
    "Node.js Legacy Stack (package.json)": {
        "filename": "package.json",
        "content": json.dumps(
            {
                "name": "demo-checkout-service",
                "version": "1.0.0",
                "dependencies": {
                    "lodash": "^4.17.15",
                    "axios": "0.21.1",
                    "express": "4.17.1",
                    "jsonwebtoken": "8.5.1",
                    "minimist": "1.2.5",
                    "semver": "7.3.5",
                },
                "optionalDependencies": {
                    "tar": "6.1.0"
                },
            },
            indent=2,
        ),
    },
    "Zero-Day Alert (CVE-2021-44228)": {
        "filename": "alert.txt",
        "content": "Urgent alert: verify exploitation status and remediation for CVE-2021-44228",
    },
}

settings = load_settings()

# ── Sidebar Controls ─────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("### 🛡️ PatchProof AI")
    st.caption("Produck Quackathon 2026 · Solo Build · ₹0 Budget")
    st.divider()

    st.markdown("#### Live Provider Readiness")
    if settings.has_produck_key:
        st.markdown('<span class="pp-badge pp-badge-ok">● PRODUCK_API_KEY SET</span>', unsafe_allow_html=True)
    else:
        st.markdown('<span class="pp-badge pp-badge-warn">○ PRODUCK_API_KEY MISSING</span>', unsafe_allow_html=True)
        st.caption("Add `PRODUCK_API_KEY` to `.env` for live Produck MCP `search({ code })` & `execute({ code })`.")

    if settings.has_gemini_key:
        st.markdown('<span class="pp-badge pp-badge-ok">● GEMINI_API_KEY SET</span>', unsafe_allow_html=True)
    elif settings.has_groq_key:
        st.markdown('<span class="pp-badge pp-badge-ok">● GROQ_API_KEY SET</span>', unsafe_allow_html=True)
    else:
        st.markdown('<span class="pp-badge pp-badge-cyan">○ Deterministic Brief Mode</span>', unsafe_allow_html=True)

    if settings.has_github_token:
        st.markdown('<span class="pp-badge pp-badge-ok">● GITHUB_TOKEN SET</span>', unsafe_allow_html=True)
    else:
        st.markdown('<span class="pp-badge">○ GitHub Unauth (60 req/hr)</span>', unsafe_allow_html=True)

    st.divider()
    st.markdown("#### Scan Options")
    max_pkgs = st.slider("Max dependencies analyzed", min_value=3, max_value=25, value=12)
    enable_gh_adv = st.checkbox("Enrich top threats via GitHub Advisories", value=True)
    enable_hn = st.checkbox("Check Hacker News exploit chatter", value=True)

    st.divider()
    st.markdown("#### Quick Real-World Presets")
    for preset_name, pdata in PRESETS.items():
        if st.button(preset_name, width="stretch"):
            st.session_state["manifest_text"] = pdata["content"]
            st.session_state["manifest_filename"] = pdata["filename"]
            st.session_state["gh_repo"] = ""

    st.divider()
    st.caption(
        "Zero mock responses. Zero fabricated CVEs. Every direct public feed is "
        "labeled `direct_public_api` separately from `produck_mcp`."
    )

def _md_inline_span(text: str) -> str:
    esc = html.escape(text or "")
    esc = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", esc)
    esc = re.sub(r"\*(.+?)\*", r"<i>\1</i>", esc)
    esc = re.sub(r"`([^`]+)`", r"<code>\1</code>", esc)
    return esc


def _md_inline_to_html(text: str) -> str:
    """Safely convert simple markdown (**bold**, *italic*, `code`, paragraphs) to clean HTML."""
    esc = _md_inline_span(text)
    paragraphs = [p.strip().replace("\n", "<br>") for p in esc.split("\n\n") if p.strip()]
    return "".join(f"<p style='margin:0.35rem 0;'>{p}</p>" for p in paragraphs)


def _format_healing_card_html(idx: int, h: Any, *, handoff_to: int | None = None) -> tuple[str, str, str]:
    """Return escaped (card_html, before_html, after_html) for a Self-Healing Lab event."""
    if h.recovered:
        badge = '<span class="pp-badge pp-badge-ok">RECOVERED ✓</span>'
    elif handoff_to is not None:
        badge = f'<span class="pp-badge pp-badge-warn">HANDED OFF → #{handoff_to} (/tags)</span>'
    else:
        badge = '<span class="pp-badge pp-badge-crit">UNRESOLVED</span>'
    card_html = (
        '<div class="pp-card pp-card-heal">'
        f'<b>#{idx} · {html.escape(str(h.target))}</b> &nbsp; {badge} '
        f'<span class="pp-badge pp-badge-warn">{html.escape(str(h.error_class))}</span> '
        f'<span class="pp-badge">step: {html.escape(str(h.step))} · attempt {int(h.attempt_number)}</span>'
        '<div style="color:#CBD5E1; font-size:0.86rem; margin:0.45rem 0;">'
        f'<b>Failure:</b> {html.escape(str(h.failure_summary))}<br>'
        f'<b>Diagnosis:</b> {html.escape(str(h.diagnosis))}<br>'
        f'<b>Repair:</b> {html.escape(str(h.repair_action))}'
        '</div></div>'
    )
    before_html = f'<div class="pp-diff-before"><b>BEFORE:</b> {html.escape(str(h.before_query))}</div>'
    after_html = (
        f'<div class="pp-diff-after"><b>AFTER:</b> {html.escape(str(h.after_query))}'
        f'<br>{html.escape(str(h.recovery_evidence))}</div>'
    )
    return card_html, before_html, after_html


def _format_hn_pulse_html(pulse_items: list[dict[str, Any]]) -> str:
    """Return escaped compact HTML list for live Produck MCP Hacker News pulse items."""
    rows: list[str] = []
    for item in pulse_items[:6]:
        title = html.escape(str(item.get("title") or ""))
        raw_url = str(item.get("url") or "")
        safe_url = html.escape(raw_url, quote=True) if raw_url.startswith(("http://", "https://")) else "#"
        score = int(item.get("score") or 0)
        scope = str(item.get("match_scope") or "ecosystem")
        terms = html.escape(", ".join(str(t) for t in (item.get("matched_terms") or [])))
        badge = (
            '<span class="pp-badge pp-badge-warn">Package/CVE Match</span>'
            if scope == "specific"
            else '<span class="pp-badge">Ecosystem Chatter</span>'
        )
        rows.append(
            f'<div style="margin:0.28rem 0; font-size:0.84rem;">'
            f'{badge} <a href="{safe_url}" target="_blank" rel="noopener noreferrer">{title}</a> '
            f'<span style="color:#94A3B8; font-size:0.74rem;">({score} pts · matched: {terms})</span>'
            f'</div>'
        )
    return '<div class="pp-card pp-card-heal">' + "".join(rows) + '</div>'


def _format_execute_card_html(sample: dict[str, Any]) -> str:
    """Return escaped HTML card for a Produck MCP execute({ code }) sample."""
    st_val = sample.get("http_status")
    st_safe = html.escape(str(st_val))
    ok_badge = (
        f'<span class="pp-badge pp-badge-ok">HTTP {st_safe}</span>'
        if isinstance(st_val, int) and 200 <= st_val < 400
        else f'<span class="pp-badge pp-badge-crit">HTTP {st_safe} (transparently logged)</span>'
    )
    items_json = json.dumps(sample.get("items", []), ensure_ascii=False)[:260]
    return (
        '<div class="pp-card pp-card-heal">'
        f'<b>{html.escape(str(sample.get("label", "")))}</b> &nbsp; '
        '<span class="pp-badge pp-badge-cyan">🦆 produck_mcp</span> '
        f'{ok_badge} '
        f'<span class="pp-badge">{html.escape(str(sample.get("latency_ms", "")))} ms</span>'
        '<div style="color:#94A3B8; font-size:0.78rem; margin-top:0.25rem;">'
        f'route_id: <code>{html.escape(str(sample.get("route_id", "")))}</code> · '
        f'result: <code>{html.escape(items_json)}</code>'
        '</div></div>'
    )


def _channel_badge(channel: str) -> str:
    if channel == "produck_mcp":
        return "🦆 produck_mcp"
    if channel == "direct_public_api":
        return "🌐 direct_public_api"
    return channel


def _build_markdown_summary(rep: RunReport) -> str:
    lines = [
        f"# PatchProof AI Report — `{rep.run_id}`",
        "",
        f"- **Input:** `{rep.input_type}` ({rep.ecosystem}) · Source: `{rep.source_label}`",
        f"- **Produck MCP:** `{rep.produck_status}` · Tools: `{rep.produck_tools}`",
        f"- **Calls:** `{rep.produck_mcp_calls}` `produck_mcp` / `{rep.direct_api_calls}` `direct_public_api`",
        f"- **Findings:** `{len(rep.findings)}` (CISA KEV: `{sum(1 for f in rep.findings if f.in_cisa_kev)}`)",
        f"- **Self-healing recoveries:** `{sum(1 for h in rep.healing_events if h.recovered)}/{len(rep.healing_events)}`",
        f"- **SHA-256 Receipt Chain Valid:** `{rep.receipt_chain_valid}` (`{len(rep.receipts)}` receipts)",
        "",
        "## Executive Brief",
        rep.executive_brief,
        "",
        "## Minimal Safe Upgrades",
    ]
    for r in rep.remediations:
        rel_info = f" · latest `{r.latest_release_tag}` ({r.latest_release_source})" if r.latest_release_tag else ""
        lines.append(
            f"- **`{r.package_name}`**: `{r.from_version or '?'}` → `{r.to_version}` ({r.bump_type}, breaking risk: `{r.breaking_change_risk}`){rel_info}"
        )
    if rep.unified_diff:
        lines += ["", "## Unified Patch Diff", "```diff", rep.unified_diff.rstrip(), "```"]
    return "\n".join(lines) + "\n"


# ── Hero Header ──────────────────────────────────────────────────────────────
produck_badge = (
    '<span class="pp-badge pp-badge-ok">Produck MCP Ready</span>'
    if settings.has_produck_key
    else '<span class="pp-badge pp-badge-warn">Produck Key Needed for MCP</span>'
)
st.markdown(
    f"""
    <div class="pp-hero">
        <div class="pp-hero-title">PatchProof AI</div>
        <div class="pp-hero-sub">
            Don't fix 40 fake-urgent CVEs. Prove which vulnerabilities are <b>actively exploited right now</b>,
            map the <b>transitive blast radius</b>, inspect <b>real breaking-change signals</b>, watch
            <b>organic self-healing recovery</b>, and ship a <b>minimal verified upgrade diff</b> with SHA-256 audit receipts.
        </div>
        {produck_badge}
        <span class="pp-badge pp-badge-cyan">1,277 Produck Security/Dev Routes Behind 2 Tools</span>
        <span class="pp-badge pp-badge-ok">Zero-Key CISA KEV + EPSS + deps.dev v3</span>
        <span class="pp-badge">SHA-256 Receipt Chain</span>
    </div>
    """,
    unsafe_allow_html=True,
)
with st.expander("🧭 30-Second Judge Walkthrough (How to verify everything live)"):
    st.markdown(
        "1. Click **Analyze & Verify Exploitability** on the default messy Python preset (or switch to **Node.js Legacy Stack `package.json`**).\n"
        "2. **Triage Command:** Filter down from dozens of advisories to the **CISA KEV active exploit** (`pillow==9.0.0`, EPSS `99.98%`).\n"
        "3. **Blast Radius & Diff:** Explore the 3-tier `deps.dev` exposure graph, inspect real **release-note breaking-change cards**, and copy the `.patch` diff.\n"
        "4. **Self-Healing Lab:** Inspect real `VERSION_NOT_IN_RELEASES`, `DEPRECATED_STUB_PACKAGE`, `HTTP_404_NOT_FOUND`, `HTTP_403_RATE_LIMIT`, and GitHub `/tags` fallbacks.\n"
        "5. **Produck Code Mode & Audit Receipts:** Inspect exact JS sent to `search({ code })` & `execute({ code })` and run the **in-memory tamper test** on the SHA-256 receipt chain."
    )

# ── Input Workspace ──────────────────────────────────────────────────────────
if "manifest_text" not in st.session_state:
    st.session_state["manifest_text"] = PRESETS["Python Web + Real Alias Self-Heal"]["content"]
    st.session_state["manifest_filename"] = "requirements.txt"

col_in, col_side = st.columns([2.2, 1.0])
with col_in:
    raw_manifest = st.text_area(
        "Paste requirements.txt, package.json, pyproject.toml, or a CVE ID",
        key="manifest_text",
        height=170,
        placeholder="PIL==9.0.0\nrequests==2.28.0\nurllib3==1.26.5",
    )
with col_side:
    uploaded = st.file_uploader(
        "Or upload a manifest file",
        type=["txt", "json", "toml"],
    )
    if uploaded is not None:
        raw_manifest = uploaded.getvalue().decode("utf-8", errors="replace")
        st.session_state["manifest_filename"] = uploaded.name
    gh_repo = st.text_input(
        "Or scan a public GitHub repo root",
        key="gh_repo",
        placeholder="owner/repo (leave paste box empty)",
    )
    run_btn = st.button("🚀 Analyze & Verify Exploitability", type="primary", width="stretch")

if run_btn:
    prog_bar = st.progress(0.0, text="Starting live PatchProof AI run...")

    def _on_progress(msg: str, frac: float) -> None:
        prog_bar.progress(frac, text=msg)

    try:
        report = run_patchproof(
            raw_manifest,
            filename=st.session_state.get("manifest_filename", ""),
            github_repo_input=gh_repo,
            settings=settings,
            progress_cb=_on_progress,
            max_packages=max_pkgs,
            enable_hn=enable_hn,
            enable_gh_advisory=enable_gh_adv,
        )
        st.session_state["last_report"] = report
        prog_bar.empty()
    except Exception as exc:
        prog_bar.empty()
        st.error(f"Run failed: {type(exc).__name__}: {exc}")

report: RunReport | None = st.session_state.get("last_report")

if report is None:
    st.info("Select a real preset in the sidebar or paste your own manifest above, then click **Analyze & Verify Exploitability**.")
    st.stop()

# ── Warnings Banner ──────────────────────────────────────────────────────────
for w in report.warnings:
    st.warning(w, icon="⚠️")

# ── KPI Summary Strip ────────────────────────────────────────────────────────
kev_count = sum(1 for f in report.findings if f.in_cisa_kev)
high_epss = sum(1 for f in report.findings if (f.epss_score or 0.0) >= 0.15)
healed_ok = sum(1 for h in report.healing_events if h.recovered)
chain_label = "INTACT ✓" if report.receipt_chain_valid else "BROKEN ✗"
chain_color = "#34D399" if report.receipt_chain_valid else "#F87171"
kev_color = "#F87171" if kev_count else "#34D399"

st.markdown(
    f"""
    <div class="pp-kpi-grid">
        <div class="pp-kpi">
            <div class="pp-kpi-label">Advisories Found</div>
            <div class="pp-kpi-val">{len(report.findings)}</div>
            <div class="pp-kpi-sub">{len(report.dependencies)} deps ({report.ecosystem})</div>
        </div>
        <div class="pp-kpi">
            <div class="pp-kpi-label">CISA KEV Exploited</div>
            <div class="pp-kpi-val" style="color:{kev_color}">{kev_count}</div>
            <div class="pp-kpi-sub">Active in wild</div>
        </div>
        <div class="pp-kpi">
            <div class="pp-kpi-label">High EPSS (≥15%)</div>
            <div class="pp-kpi-val" style="color:#FBBF24">{high_epss}</div>
            <div class="pp-kpi-sub">FIRST.org live</div>
        </div>
        <div class="pp-kpi">
            <div class="pp-kpi-label">Produck MCP Calls</div>
            <div class="pp-kpi-val" style="color:#38BDF8">{report.produck_mcp_calls}</div>
            <div class="pp-kpi-sub">vs {report.direct_api_calls} direct API</div>
        </div>
        <div class="pp-kpi">
            <div class="pp-kpi-label">Self-Healed Steps</div>
            <div class="pp-kpi-val" style="color:#34D399">{healed_ok}/{len(report.healing_events)}</div>
            <div class="pp-kpi-sub">Organic recoveries</div>
        </div>
        <div class="pp-kpi">
            <div class="pp-kpi-label">Audit Chain</div>
            <div class="pp-kpi-val" style="color:{chain_color}; font-size:1.15rem; padding-top:0.3rem;">{chain_label}</div>
            <div class="pp-kpi-sub">{len(report.receipts)} SHA-256 receipts</div>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

# ── Tabs ─────────────────────────────────────────────────────────────────────
t_triage, t_blast, t_heal, t_produck, t_audit = st.tabs(
    [
        "⚡ Triage Command",
        "🕸 Blast Radius & Diff",
        f"🩺 Self-Healing Lab ({len(report.healing_events)})",
        "🦆 Produck Code Mode",
        f"🔐 Audit Receipts ({len(report.receipts)})",
    ]
)

# ── Tab 1: Triage Command ────────────────────────────────────────────────────
with t_triage:
    st.markdown(f"#### Executive Verdict *(via `{report.brief_provider}`)*")
    st.markdown(
        f'<div class="pp-card pp-card-heal">{_md_inline_to_html(report.executive_brief)}</div>',
        unsafe_allow_html=True,
    )
    if report.hn_security_pulse:
        specific_n = sum(1 for item in report.hn_security_pulse if item.get("match_scope") == "specific")
        st.markdown(
            f"##### Live Hacker News Pulse *(via `produck_mcp` · {specific_n} package/CVE match(es), "
            f"{len(report.hn_security_pulse) - specific_n} ecosystem)*"
        )
        st.markdown(_format_hn_pulse_html(report.hn_security_pulse), unsafe_allow_html=True)

    if report.findings:
        # Interactive Plotly Exploitability Matrix: CVSS vs EPSS
        c_chart, c_tbl = st.columns([1.25, 1.0])
        with c_chart:
            st.markdown("#### Exploitability Matrix (CVSS × EPSS)")
            xs, ys, sizes, colors, labels = [], [], [], [], []
            for f in report.findings:
                xs.append(f.cvss_score if f.cvss_score is not None else 5.0)
                ys.append((f.epss_score or 0.0) * 100.0)
                sizes.append(max(12, min(42, 10 + f.blast_radius_count * 4)))
                if f.in_cisa_kev:
                    colors.append("#EF4444")
                elif (f.epss_score or 0.0) >= 0.15:
                    colors.append("#F59E0B")
                elif f.minimal_safe_version:
                    colors.append("#10B981")
                else:
                    colors.append("#64748B")
                cid = f.cve_ids[0] if f.cve_ids else f.osv_id
                labels.append(
                    f"<b>{cid}</b><br>{f.package_name} {f.installed_version or ''}<br>"
                    f"CVSS: {f.cvss_score or '?'} | EPSS: {(f.epss_score or 0)*100:.2f}%<br>"
                    f"KEV: {'YES' if f.in_cisa_kev else 'No'} | Blast: {f.blast_radius_count}"
                )
            fig = go.Figure(
                data=go.Scatter(
                    x=xs,
                    y=ys,
                    mode="markers",
                    marker=dict(size=sizes, color=colors, opacity=0.86, line=dict(width=1, color="#0F172A")),
                    text=labels,
                    hovertemplate="%{text}<extra></extra>",
                )
            )
            fig.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(15,23,42,0.75)",
                plot_bgcolor="rgba(9,13,22,0.85)",
                height=340,
                margin=dict(l=40, r=20, t=20, b=40),
                xaxis_title="CVSS Severity Score",
                yaxis_title="FIRST EPSS Probability (%)",
                xaxis=dict(range=[0, 10.5]),
                yaxis=dict(range=[-3, max(15, max(ys) + 8)]),
            )
            st.plotly_chart(fig, width="stretch")
            st.caption("🔴 CISA KEV Active Exploit · 🟠 High EPSS (≥15%) · 🟢 Patch Ready · Bubble size = Blast Radius")

        with c_tbl:
            st.markdown("#### Priority Breakdown")
            tier_counts = pd.Series([f.priority_tier for f in report.findings]).value_counts()
            fig_bar = go.Figure(
                go.Bar(
                    x=list(tier_counts.values),
                    y=list(tier_counts.index),
                    orientation="h",
                    marker_color=[
                        "#EF4444" if k == "URGENT_EXPLOITED" else
                        "#F59E0B" if k == "HIGH_PROBABILITY" else
                        "#10B981" if k == "PATCH_READY" else "#64748B"
                        for k in tier_counts.index
                    ],
                )
            )
            fig_bar.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(15,23,42,0.75)",
                plot_bgcolor="rgba(9,13,22,0.85)",
                height=340,
                margin=dict(l=20, r=20, t=20, b=40),
                xaxis_title="Advisories",
            )
            st.plotly_chart(fig_bar, width="stretch")

        st.markdown("#### Prioritized Advisories")
        filter_mode = st.radio(
            "Filter advisories",
            options=["All", "Direct", "Transitive", "CISA KEV Only", "High EPSS (≥15%)", "Patch Ready", "Via produck_mcp"],
            horizontal=True,
            label_visibility="collapsed",
        )
        filtered_findings = report.findings
        if filter_mode == "Direct":
            filtered_findings = [f for f in report.findings if f.dependency_scope == "direct"]
        elif filter_mode == "Transitive":
            filtered_findings = [f for f in report.findings if f.dependency_scope == "transitive"]
        elif filter_mode == "CISA KEV Only":
            filtered_findings = [f for f in report.findings if f.in_cisa_kev]
        elif filter_mode == "High EPSS (≥15%)":
            filtered_findings = [f for f in report.findings if (f.epss_score or 0.0) >= 0.15]
        elif filter_mode == "Patch Ready":
            filtered_findings = [f for f in report.findings if f.minimal_safe_version]
        elif filter_mode == "Via produck_mcp":
            filtered_findings = [f for f in report.findings if "osv_produck_mcp" in f.sources_used]

        st.caption(f"Showing **{len(filtered_findings)}** of **{len(report.findings)}** advisories.")
        if not filtered_findings:
            st.info("No advisories match this filter.")
        for f in filtered_findings[:20]:
            card_cls = "pp-card-kev" if f.in_cisa_kev else ("pp-card-high" if (f.epss_score or 0) >= 0.15 else "pp-card-ok")
            cid = f.cve_ids[0] if f.cve_ids else f.osv_id
            kev_pill = '<span class="pp-badge pp-badge-crit">CISA KEV ACTIVE</span>' if f.in_cisa_kev else ""
            mcp_pill = (
                '<span class="pp-badge pp-badge-cyan">🦆 produck_mcp</span>'
                if "osv_produck_mcp" in f.sources_used
                else '<span class="pp-badge">🌐 direct_public_api</span>'
            )
            scope_pill = (
                f'<span class="pp-badge pp-badge-warn">transitive (via {html.escape(", ".join(f.pulled_in_by[:2]))})</span>'
                if f.dependency_scope == "transitive"
                else '<span class="pp-badge">direct</span>'
            )
            epss_str = f"{(f.epss_score * 100):.2f}%" if f.epss_score is not None else "n/a"
            fix_str = f"{f.minimal_safe_version} ({f.bump_type})" if f.minimal_safe_version else "no fix listed"
            links = []
            if f.github_advisory_url:
                links.append(f"[GitHub Advisory]({f.github_advisory_url})")
            if f.references:
                links.append(f"[Reference]({f.references[0]})")
            if f.hn_top_urls:
                links.append(f"[HN Chatter ({f.hn_mentions})]({f.hn_top_urls[0]})")
            summary_safe = html.escape(f.summary or "No summary returned by advisory.")
            path_safe = html.escape(f.exposure_paths[0] if f.exposure_paths else f.package_name)
            sources_safe = html.escape(", ".join(f.sources_used))
            cvss_txt = (
                f"~{f.cvss_score} est."
                if f.cvss_source == "severity_estimate" and f.cvss_score is not None
                else str(f.cvss_score if f.cvss_score is not None else "?")
            )
            card_html = (
                f'<div class="pp-card {card_cls}">'
                f'<b>{html.escape(cid)}</b> · <code>{html.escape(f.package_name)}=={html.escape(f.installed_version or "?")}</code> &nbsp;'
                f'{kev_pill} {mcp_pill} {scope_pill} '
                f'<span class="pp-badge">{html.escape(f.severity_label)} ({html.escape(cvss_txt)})</span> '
                f'<span class="pp-badge pp-badge-warn">EPSS {html.escape(epss_str)}</span> '
                f'<span class="pp-badge pp-badge-ok">Fix → {html.escape(fix_str)}</span> '
                f'<span class="pp-badge">Blast: {f.blast_radius_count}</span>'
                f'<div style="color:#CBD5E1; font-size:0.87rem; margin-top:0.35rem;">{summary_safe}</div>'
                f'<div style="color:#94A3B8; font-size:0.75rem; margin-top:0.25rem;">Sources: {sources_safe} · Path: {path_safe}</div>'
                f'</div>'
            )
            st.markdown(card_html, unsafe_allow_html=True)
            if links:
                st.caption(" · ".join(links))
    else:
        st.success("Zero known vulnerabilities returned by live OSV queries for these dependency versions.")

# ── Tab 2: Blast Radius & Minimal Diff ───────────────────────────────────────
with t_blast:
    st.markdown("#### 3-Tier Dependency Blast-Radius Graph *(via deps.dev v3 + NetworkX)*")
    st.caption(
        f"Transitive scan coverage: **{report.transitive_scanned_count} of {report.transitive_total_discovered}** "
        f"unique versioned transitive dependencies scanned (cap={report.transitive_scan_cap}, shared dependencies prioritized; "
        f"**{report.transitive_findings_count}** transitive advisory(ies) found). "
        "*Resolved from live `deps.dev` snapshot — verify against local lockfile (`package-lock.json` / `poetry.lock`).*"
    )
    if report.graph_nodes:
        vuln_only = st.toggle("Show vulnerable exposure paths only", value=False)
        plot_nodes = (
            [n for n in report.graph_nodes if n.get("kind") == "app" or n.get("vulnerable")]
            if vuln_only
            else report.graph_nodes
        )
        keep_ids = {n["id"] for n in plot_nodes}
        plot_edges = [e for e in report.graph_edges if e.source in keep_ids and e.target in keep_ids]

        col_g, col_r = st.columns([1.65, 1.0])
        with col_g:
            node_map = {n["id"]: n for n in plot_nodes}
            ex, ey, ex_v, ey_v = [], [], [], []
            for e in plot_edges:
                s = node_map.get(e.source)
                t = node_map.get(e.target)
                if not s or not t:
                    continue
                if e.vulnerable:
                    ex_v += [s["x"], t["x"], None]
                    ey_v += [s["y"], t["y"], None]
                else:
                    ex += [s["x"], t["x"], None]
                    ey += [s["y"], t["y"], None]

            g_fig = go.Figure()
            g_fig.add_trace(go.Scatter(x=ex, y=ey, mode="lines", line=dict(width=1.0, color="rgba(148,163,184,0.28)"), hoverinfo="none", name="Safe edge"))
            g_fig.add_trace(go.Scatter(x=ex_v, y=ey_v, mode="lines", line=dict(width=2.2, color="rgba(239,68,68,0.72)"), hoverinfo="none", name="Exposed path"))

            node_colors = [
                "#38BDF8" if n["kind"] == "app"
                else ("#EF4444" if n.get("kev") else ("#F59E0B" if n["vulnerable"] else ("#10B981" if n["kind"] == "direct" else "#64748B")))
                for n in plot_nodes
            ]
            node_sizes = [
                26 if n["kind"] == "app"
                else (22 if n.get("kev") else (17 if n["vulnerable"] else (13 if n["kind"] == "direct" else 9)))
                for n in plot_nodes
            ]
            hover_texts = [
                f"<b>{n['label']}</b> ({n.get('version') or 'n/a'})<br>"
                f"Tier: {n['kind']} · Degree: {n['degree']}<br>"
                f"KEV: {'YES' if n.get('kev') else 'No'} · Peak EPSS: {(n.get('epss', 0) * 100):.2f}%<br>"
                f"Advisories: {n.get('vuln_count', 0)} · Blast: {n.get('blast_radius', 0)}<br>"
                f"Path: {n.get('exposure_path', n['label'])}"
                for n in plot_nodes
            ]
            g_fig.add_trace(
                go.Scatter(
                    x=[n["x"] for n in plot_nodes],
                    y=[n["y"] for n in plot_nodes],
                    mode="markers+text",
                    text=[n["label"] for n in plot_nodes],
                    textposition="middle right",
                    textfont=dict(size=10, color="#E2E8F0"),
                    marker=dict(size=node_sizes, color=node_colors, line=dict(width=1.3, color="#0B1120")),
                    hovertemplate="%{hovertext}<extra></extra>",
                    hovertext=hover_texts,
                    name="Packages",
                )
            )
            # Clean column tier headers
            max_y = max((n["y"] for n in plot_nodes), default=1.0) + 0.45
            g_fig.add_annotation(x=0.0, y=max_y, text="<b>MANIFEST</b>", showarrow=False, font=dict(size=10, color="#38BDF8"))
            g_fig.add_annotation(x=1.0, y=max_y, text="<b>DIRECT DEPS</b>", showarrow=False, font=dict(size=10, color="#34D399"))
            if any(n["kind"] == "transitive" for n in plot_nodes):
                g_fig.add_annotation(x=2.05, y=max_y, text="<b>TRANSITIVE</b>", showarrow=False, font=dict(size=10, color="#94A3B8"))

            g_fig.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(15,23,42,0.75)",
                plot_bgcolor="rgba(9,13,22,0.85)",
                height=460,
                showlegend=True,
                legend=dict(orientation="h", yanchor="bottom", y=1.01, xanchor="right", x=1),
                xaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[-0.25, 2.75]),
                yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                margin=dict(l=15, r=25, t=28, b=15),
            )
            st.plotly_chart(g_fig, width="stretch")
            st.caption("🔵 Manifest · 🔴 CISA KEV Vulnerable · 🟠 Vulnerable · 🟢 Safe Direct · ⚫ Transitive")

        with col_r:
            st.markdown("##### Top Blast-Radius Packages")
            vuln_nodes = sorted(
                [n for n in report.graph_nodes if n.get("vulnerable")],
                key=lambda x: (-x.get("blast_radius", 0), -x.get("vuln_count", 0)),
            )[:10]
            if vuln_nodes:
                br_fig = go.Figure(
                    go.Bar(
                        x=[n.get("blast_radius", 1) for n in vuln_nodes],
                        y=[n["label"] for n in vuln_nodes],
                        orientation="h",
                        marker_color=["#EF4444" if n.get("kev") else "#F59E0B" for n in vuln_nodes],
                        text=[f"{n.get('vuln_count', 0)} CVEs" for n in vuln_nodes],
                        textposition="auto",
                    )
                )
                br_fig.update_layout(
                    template="plotly_dark",
                    paper_bgcolor="rgba(15,23,42,0.75)",
                    plot_bgcolor="rgba(9,13,22,0.85)",
                    height=430,
                    margin=dict(l=15, r=15, t=20, b=35),
                    xaxis_title="Connected Blast-Radius Nodes",
                    yaxis=dict(autorange="reversed"),
                )
                st.plotly_chart(br_fig, width="stretch")
            else:
                st.success("Zero vulnerable nodes in dependency graph.")
    else:
        st.info("No dependency graph nodes returned for this input (e.g., standalone CVE lookup).")

    st.markdown("#### Minimal Safe-Upgrade Plan & Compatibility Signals")
    if report.remediations:
        rem_df = pd.DataFrame(
            [
                {
                    "Package": r.package_name,
                    "From": r.from_version or "?",
                    "To (Min Safe)": r.to_version,
                    "Bump": r.bump_type,
                    "Registry": f"✓ {r.verification_source}" if r.verified_in_registry else f"⚠ {r.verification_source}",
                    "Advisories": f"{len(r.resolves_ids)}/{r.advisories_evaluated}" + (f" ({len(r.unfixed_advisories)} unfixed)" if r.unfixed_advisories else ""),
                    "Blocking CVE": r.blocking_advisory_id or "—",
                    "Latest Release": r.latest_release_tag or "—",
                    "Breaking Risk": r.breaking_change_risk,
                    "Release Channel": r.latest_release_source or "—",
                    "KEV?": "YES" if r.urgent_kev else "No",
                    "Peak EPSS": f"{r.max_epss:.2%}",
                }
                for r in report.remediations
            ]
        )
        st.dataframe(rem_df, width="stretch", hide_index=True)

        with st.expander("📐 Why these exact minimum versions? (Multi-advisory solver proof)"):
            for r in report.remediations:
                status_icon = "⚠️" if r.unfixed_advisories else ("✅" if r.verified_in_registry else "ℹ️")
                st.markdown(f"**{status_icon} `{r.package_name}`: `{r.from_version or '?'}` → `{r.to_version}` ({r.bump_type})**")
                st.caption(r.solver_reasoning)

        # Breaking-change / release-notes cards for remediations with fetched release/tag metadata
        enriched_rems = [r for r in report.remediations if r.latest_release_tag]
        if enriched_rems:
            st.markdown("##### Upstream Release Notes & Breaking-Change Check")
            for r in enriched_rems:
                risk_cls = (
                    "pp-badge-crit" if r.breaking_change_risk == "HIGH"
                    else ("pp-badge-warn" if r.breaking_change_risk == "MODERATE" else "pp-badge-ok")
                )
                rel_link = f"[View {r.latest_release_tag} on GitHub]({r.latest_release_url})" if r.latest_release_url else ""
                signals_html = "<br>".join(f"• {_md_inline_span(s)}" for s in r.breaking_change_signals) if r.breaking_change_signals else "No signals parsed."
                excerpt_block = (
                    f"<div style='color:#94A3B8; font-size:0.78rem; margin-top:0.4rem; border-top:1px solid rgba(148,163,184,0.14); padding-top:0.35rem;'>"
                    f"<b>Excerpt:</b> {_md_inline_to_html(r.release_notes_excerpt)}</div>"
                    if r.release_notes_excerpt
                    else ""
                )
                st.markdown(
                    f"""
                    <div class="pp-card {'pp-card-kev' if r.breaking_change_risk == 'HIGH' else ('pp-card-high' if r.breaking_change_risk == 'MODERATE' else 'pp-card-ok')}">
                        <b>{r.package_name}</b> <code>{r.from_version or '?'} → {r.to_version}</code> &nbsp;
                        <span class="pp-badge {risk_cls}">Breaking Risk: {r.breaking_change_risk}</span>
                        <span class="pp-badge pp-badge-cyan">Tag: {r.latest_release_tag}</span>
                        <span class="pp-badge">{r.latest_release_source}</span>
                        <div style="color:#CBD5E1; font-size:0.84rem; margin-top:0.35rem;">{signals_html}</div>
                        {excerpt_block}
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
                if rel_link:
                    st.caption(f"{rel_link} · published: {r.release_published_at or 'n/a'}")

        st.markdown("#### Copy-Paste Unified Patch Diff")
        if report.unified_diff:
            st.code(report.unified_diff, language="diff")
            cd1, cd2 = st.columns(2)
            with cd1:
                st.download_button(
                    "⬇ Download patchproof.patch",
                    data=report.unified_diff,
                    file_name="patchproof.patch",
                    mime="text/x-diff",
                    width="stretch",
                )
            with cd2:
                st.download_button(
                    "⬇ Download Executive Report (.md)",
                    data=_build_markdown_summary(report),
                    file_name=f"patchproof_report_{report.run_id}.md",
                    mime="text/markdown",
                    width="stretch",
                )
    else:
        st.info("No automatic version bump computed (either zero direct findings or advisories lack fixed versions).")

    trans_findings = [f for f in report.findings if f.dependency_scope == "transitive"]
    if trans_findings:
        st.markdown("#### Transitive Risk Watch *(Never Auto-Patched Directly in Manifest)*")
        st.caption(
            "These advisories affect transitive packages resolved from `deps.dev`. Update the direct parent package "
            "or pin a verified override in your lockfile — PatchProof intentionally excludes them from `.patch` diffs."
        )
        t_df = pd.DataFrame(
            [
                {
                    "Transitive Package": f.package_name,
                    "Resolved Version": f.installed_version or "?",
                    "Advisory": f.cve_ids[0] if f.cve_ids else f.osv_id,
                    "Pulled In By": ", ".join(f.pulled_in_by),
                    "KEV?": "YES" if f.in_cisa_kev else "No",
                    "EPSS": f"{f.epss_score:.2%}" if f.epss_score is not None else "n/a",
                    "Advisory Fix": f.minimal_safe_version or "no fix listed",
                    "Channel": "osv_produck_mcp" if "osv_produck_mcp" in f.sources_used else "direct_public_api",
                }
                for f in trans_findings[:25]
            ]
        )
        st.dataframe(t_df, width="stretch", hide_index=True)

# ── Tab 3: Self-Healing Lab ──────────────────────────────────────────────────
with t_heal:
    st.markdown("#### Organic Runtime Failure → Diagnosis → Repair → Recovery Proof")
    st.caption(
        "Every card below came from a **real HTTP error or registry mismatch** observed during this run — "
        "never simulated or injected."
    )
    if report.healing_events:
        # Detect handoffs (e.g., github_release_lookup 403->404 handed off to next github_tags_fallback on same target)
        events = report.healing_events
        for idx, h in enumerate(events, start=1):
            handoff_idx: int | None = None
            if not h.recovered and h.step == "github_release_lookup":
                for next_i in range(idx, len(events)):
                    if events[next_i].step == "github_tags_fallback" and events[next_i].target == h.target:
                        handoff_idx = next_i + 1
                        break
            card_html, before_html, after_html = _format_healing_card_html(idx, h, handoff_to=handoff_idx)
            st.markdown(card_html, unsafe_allow_html=True)
            cb, ca = st.columns(2)
            with cb:
                st.markdown(before_html, unsafe_allow_html=True)
            with ca:
                st.markdown(after_html, unsafe_allow_html=True)
            st.write("")
    else:
        st.success(
            "All registry and advisory lookups succeeded on the first try! "
            "Try the **'Python Web + Real Alias Self-Heal'** preset (`PIL`, `sklearn`) to watch real HTTP 404 → canonicalization recovery."
        )

# ── Tab 4: Produck Code Mode Discovery ───────────────────────────────────────
with t_produck:
    st.markdown("#### Produck MCP Code Mode vs Direct Public APIs")
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Indexed Services (Live)", report.produck_services_total or PRODUCK_TOTAL_PROVIDERS)
    c2.metric("Produck MCP Calls", report.produck_mcp_calls)
    c3.metric("Direct Public API Calls", report.direct_api_calls)
    c4.metric("MCP Tools Exposed", "2 tools" if report.produck_connected else "Auth Needed", help="~1,000 tokens total context")

    st.caption(
        f"MCP Connection Status: `{report.produck_status}` · Endpoint: `https://agentic.tryproduck.com/mcp` · "
        "OSV queries, route discovery, HN pulse, and initial GitHub release checks run via `produck_mcp`. "
        "CISA KEV, FIRST EPSS, deps.dev v3, PyPI/npm metadata, and 403-recovered GitHub calls are transparently labeled `direct_public_api`."
    )

    st.markdown("#### Dynamic Discovery Records (`search({ code })`)")
    disc_df = pd.DataFrame(
        [
            {
                "Provider": d.provider,
                "Channel": "🦆 produck_mcp" if d.channel == "produck_mcp" else f"🌐 {d.channel}",
                "Status": d.status,
                "Routes Found": d.routes_found,
                "Latency (ms)": d.latency_ms,
                "Query / Probe": d.query,
                "Note": d.note,
            }
            for d in report.discoveries
        ]
    )
    st.dataframe(disc_df, width="stretch", hide_index=True)

    if report.discoveries and report.discoveries[0].channel == "produck_mcp":
        with st.expander("Inspect exact JavaScript submitted to Produck MCP search({ code })"):
            st.code(report.discoveries[0].code, language="javascript")

    st.markdown("#### Live `execute({ code })` Executions via Produck MCP")
    if report.produck_execute_samples:
        for sample in report.produck_execute_samples:
            st.markdown(_format_execute_card_html(sample), unsafe_allow_html=True)
            with st.expander(f"View JS code executed for {sample.get('label')}"):
                st.code(sample.get("code", ""), language="javascript")
    else:
        st.info("No Produck MCP execute({ code }) calls ran in this session (check PRODUCK_API_KEY).")

    st.markdown("#### Honest Channel Provenance (Calls & Total Latency by Channel)")
    if report.receipts:
        ch_rows: dict[str, dict[str, float]] = {}
        for r in report.receipts:
            lbl = _channel_badge(r.channel)
            entry = ch_rows.setdefault(lbl, {"calls": 0, "latency_ms": 0.0})
            entry["calls"] += 1
            entry["latency_ms"] += float(r.latency_ms or 0.0)
        cc1, cc2 = st.columns(2)
        with cc1:
            fig_calls = go.Figure(
                go.Bar(
                    x=list(ch_rows.keys()),
                    y=[v["calls"] for v in ch_rows.values()],
                    marker_color=["#38BDF8" if "produck_mcp" in k else "#10B981" for k in ch_rows.keys()],
                    text=[int(v["calls"]) for v in ch_rows.values()],
                    textposition="auto",
                )
            )
            fig_calls.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(15,23,42,0.75)",
                plot_bgcolor="rgba(9,13,22,0.85)",
                height=260,
                title="Receipt Count by Channel",
                margin=dict(l=20, r=20, t=40, b=30),
            )
            st.plotly_chart(fig_calls, width="stretch")
        with cc2:
            fig_lat = go.Figure(
                go.Bar(
                    x=list(ch_rows.keys()),
                    y=[round(v["latency_ms"], 1) for v in ch_rows.values()],
                    marker_color=["#38BDF8" if "produck_mcp" in k else "#10B981" for k in ch_rows.keys()],
                    text=[f"{v['latency_ms']:.0f} ms" for v in ch_rows.values()],
                    textposition="auto",
                )
            )
            fig_lat.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(15,23,42,0.75)",
                plot_bgcolor="rgba(9,13,22,0.85)",
                height=260,
                title="Cumulative Latency (ms) by Channel",
                margin=dict(l=20, r=20, t=40, b=30),
            )
            st.plotly_chart(fig_lat, width="stretch")

    st.markdown("#### Live Produck Security & Dev Catalog Snapshot")
    cat_df = pd.DataFrame(
        [{"providerId": k, **v} for k, v in PRODUCK_CATALOG_SNAPSHOT.items()]
    )
    st.dataframe(cat_df, width="stretch", hide_index=True)

# ── Tab 5: Tamper-Evident Audit Receipts ─────────────────────────────────────
with t_audit:
    st.markdown("#### SHA-256 Hash-Linked Execution Audit Ledger")
    ok_now, ok_msg = verify_receipt_chain(report.receipts)
    if ok_now:
        st.success(f"🔐 {ok_msg}")
    else:
        st.error(f"🚨 {ok_msg}")

    c_dl, c_tamp = st.columns([1, 1])
    with c_dl:
        jsonl_payload = "\n".join(json.dumps(r.model_dump(), ensure_ascii=False) for r in report.receipts)
        st.download_button(
            "⬇ Export Sanitized Audit Receipt (.jsonl)",
            data=jsonl_payload,
            file_name=f"patchproof_audit_{report.run_id}.jsonl",
            mime="application/x-ndjson",
            width="stretch",
        )
    with c_tamp:
        if st.button("🧪 Run Live Tamper-Detection Check (In-Memory Copy)", width="stretch"):
            if report.receipts:
                copy_list = [r.model_dump() for r in report.receipts]
                copy_list[0]["response_summary"] = "ALTERED_BY_VERIFIER_TEST"
                t_ok, t_msg = verify_receipt_chain(copy_list)
                if not t_ok:
                    st.warning(f"Verifier caught tampering immediately → `{t_msg}`")
                else:
                    st.error("Unexpected: tamper check did not detect modification.")

    ch_filter = st.multiselect(
        "Filter receipts by execution channel",
        options=["produck_mcp", "direct_public_api", "llm_planner", "internal"],
        default=["produck_mcp", "direct_public_api", "llm_planner", "internal"],
        key=f"ch_filter_{report.run_id}",
    )
    rec_df = pd.DataFrame(
        [
            {
                "Seq": r.seq,
                "Channel": (
                    "🦆 produck_mcp" if r.channel == "produck_mcp"
                    else ("🌐 direct_public_api" if r.channel == "direct_public_api" else r.channel)
                ),
                "Provider": r.provider,
                "Action": r.action,
                "HTTP": r.http_status,
                "Status": r.status,
                "ms": r.latency_ms,
                "RetryOf": r.retry_of_seq,
                "Redactions": r.redactions_applied,
                "prev_hash": r.prev_hash[:12] + "…",
                "entry_hash": r.entry_hash[:12] + "…",
            }
            for r in report.receipts
            if r.channel in ch_filter
        ]
    )
    st.dataframe(rec_df, width="stretch", hide_index=True)

    with st.expander("Inspect full redacted receipt JSON"):
        st.json([r.model_dump() for r in report.receipts[:25]])

    st.caption(f"Saved locally to: `{report.receipt_file}` (gitignored; contains redacted summaries only).")
