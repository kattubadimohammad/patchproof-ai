# PatchProof AI

**Supply-Chain Exploitability, Blast-Radius & Self-Healing Remediation Agent**
Built solo for **Produck Quackathon 2026** — ₹0 budget, Python + Streamlit + **Produck MCP** (`https://agentic.tryproduck.com/mcp`, `produck-api-router v0.2.0`).

---

## Why PatchProof AI?
Traditional scanners (`pip-audit`, `npm audit`) dump dozens of undifferentiated advisories. **PatchProof AI** turns noisy manifests into verified, minimal action:

1. **Dynamic discovery & multi-service execution via Produck MCP:** Uses `search({ code })` and `execute({ code })` (~1,000 tokens for 2 tools instead of loading **1,277** security/dev routes) to discover and invoke `osv`, `github`, and chained 2-route `hackernews` workflows, with bounded single-retry resilience on transient timeouts, `429`, and `5xx` errors (preserving JSON-RPC IDs and `retry_of_seq` receipt lineage; never retrying permanent `4xx` errors or notifications).
2. **Real exploitability triage, CVSS v3 parsing & Live Hacker News Pulse:** Cross-correlates every advisory against live **CISA KEV** (active exploitation) and **FIRST EPSS** (exploit probability). Computes FIRST.org **CVSS 3.0/3.1** base scores from vector strings when numeric scores are absent (preserving numeric precedence), handles `CVSS:4.0` vectors gracefully without applying v3 math, and labels any bucket fallback explicitly as `severity_estimate` (`~score est.` in the UI). Uses dynamic package/CVE keywords via Produck MCP `hackernews` to capture live stories, distinguishing **package/CVE-specific matches** (attached only to relevant findings with URL deduplication) from **ecosystem chatter**.
3. **Strict exact-version constraint handling:** Treats **only** exact pins (`==` / `===` without `.*` for Python; exact 3-part semver for npm; exact pins for Poetry in `pyproject.toml`) as confirmed installed versions. Non-exact constraints (`>=`, `<=`, `~=`, `^`, `~`, `!=`, `<`, `>`, `||`, wildcards, and unpinned names) are preserved verbatim, marked unresolved, and **intentionally skipped** from exact-version OSV queries with an explicit warning rather than assuming boundary versions are installed.
4. **3-tier transitive blast-radius graph & bounded transitive scanning:** Maps `Manifest → Direct → Transitive` exposure paths using live **deps.dev v3** edges (`NetworkX` + `Plotly`) with case-insensitive node normalization (e.g., `Werkzeug` and `werkzeug` collapse into one node) and responsive `6 / 3 / 2`-column KPI cards. Scans up to **12** unique versioned transitive dependencies (prioritizing shared dependencies) via Produck MCP `osv` batching (or `osv_direct_fallback`).
5. **Multi-advisory interval solver & direct/transitive separation:** Evaluates **all** OSV `[introduced, fixed)` / `[introduced, last_affected]` ranges against authoritative **PyPI / npm** releases (skipping prereleases such as PEP 440 `5.4b1`), prefers same-major fixes, flags **unfixed advisories**, and explains *which* blocking CVE forces any major upgrade. Direct manifest `.patch` edits apply **only** to `direct` dependencies; transitive-only findings appear separately in **Transitive Risk Watch** so PatchProof never emits invalid manifest patches.
6. **Upstream release notes & breaking-change signals:** Fetches latest GitHub release notes (with automatic `/tags?per_page=1` fallback for tag-only repos) and flags breaking-change indicators.
7. **Organic self-healing loop:** Detects and recovers from real `VERSION_NOT_IN_RELEASES` (`PIL==9.0.0 → pillow`), `DEPRECATED_STUB_PACKAGE` (`sklearn → scikit-learn`), `HTTP_404_NOT_FOUND` (`cv2`, `yaml`), GitHub shared-IP `HTTP_403_RATE_LIMIT`, GitHub `404` tag fallbacks, and transient `429`/`5xx`/network timeouts.
8. **Tamper-evident audit ledger:** Every call logs a sanitized, **SHA-256 hash-linked JSONL receipt** with `retry_of_seq` lineage and an in-app tamper-detection verifier.

---

## Architecture

```mermaid
flowchart TD
    UI["Streamlit UI (Dark Theme, 5 Tabs, Exports)"] --> Orch["PatchProof Orchestrator (Python)"]
    Orch --> Produck["Produck MCP Client (search({ code }) / execute({ code }))"]
    Produck --> PRoutes["Indexed Public Providers: osv (1) · github (1,269 mixed / 9 public) · hackernews (7 mixed / 6 public)"]
    Orch --> Direct["Zero-Key Public Enrichers (direct_public_api + transient retry/backoff)"]
    Direct --> Feeds["CISA KEV · FIRST EPSS · deps.dev v3 · PyPI JSON · npm Registry · GitHub fallback"]
    Orch --> Heal["Self-Healing Controller (Alias/Stub/404/403/Tag Fallback)"]
    Orch --> Solver["Interval Solver & Release-Notes Analyzer"]
    Orch --> Audit["Sanitizer & SHA-256 Receipt Chain (JSONL)"]
    Produck --> Audit
    Direct --> Audit
    Heal --> Audit
    Solver --> UI
    Audit --> UI
```

### Honest Channel Provenance
Verified live against `produck-api-router v0.2.0` (`55` indexed services):
- **`produck_mcp`:** Dynamic discovery (`search({ code })`), batched `osv:post:/v1/query` (`Promise.all`), chained `hackernews:get:/topstories.json → /item/{id}.json`, and `github:get:/repos/{owner}/{repo}/releases/latest`.
- **`direct_public_api`:** Zero-key feeds **not** currently in Produck's catalog (`CISA KEV`, `FIRST EPSS`, `deps.dev v3`, `PyPI`, `npm`), plus transparent `retry_of_seq`-linked fallbacks when Produck's shared egress IP hits GitHub `403` rate limits or `/releases/latest` returns `404` on tag-only repos.

Zero mock responses. Zero fabricated advisories or execution traces.

---

## Verified Live Results (2026-12-30)

| Metric | Python (`requirements.txt` preset) | Node.js (`package.json` preset) |
|---|---|---|
| Dependencies analyzed | `9` (PyPI, `9` exact / `0` unresolved, incl. messy aliases) | `7` (npm, `6` exact / `1` unresolved: `lodash` uses `^4.17.15` and is intentionally skipped) |
| Advisories via `osv_produck_mcp` | `103` (`103` direct, `0` transitive) | `78` (`74` direct + **`4` transitive**: `body-parser` ×3, `cookie` ×1 via `express`) |
| CVSS score provenance | `67` `cvss_v3_vector` · `31` `severity_estimate` · `5` `none` | `47` `cvss_v3_vector` · `31` `severity_estimate` |
| Transitive dependencies scanned | `11/11` (cap=`12`, `deps.dev` snapshot) | `12/67` (cap=`12`, shared-first, `deps.dev` snapshot) |
| Produck MCP calls | `12` | `11` |
| CISA KEV / High EPSS (≥15%) | `1` (`pillow CVE-2023-4863`) / `2` | `0` / `2` |
| Key solver verdicts | `pillow 9.0.0→13.0.0` (flags unfixed `CVE-2026-137940`, `last_affected=13.0.0`); `PyYAML 5.3.1→5.4` (stable); `cryptography` tag fallback `51.0.1` | `tar 6.1.0→8.2.1` (`41/41`, blocker `CVE-2026-161970`); `axios 0.21.1→0.36.0` (`25/25`, stays on `0.x`); `lodash ^4.17.15` skipped with explicit warning (pin exact semver to scan); transitive findings excluded from `.patch` diff |
| Self-healing recoveries | `7/8` (`#6` handed off to `#7` `/tags` fallback) | `0`–`3/3` (depending on live GitHub IP rate limit) |
| Receipt chain | `50` SHA-256 receipts (`INTACT ✓`, `0` secrets) | `41` SHA-256 receipts (`INTACT ✓`, `0` secrets) |

---

## Security Controls & Exports
- **Secrets management:** Environment variables / local `.env` only; `.gitignore` excludes `.env`, `.env.local`, `*.env`, `traces/*.jsonl`, and `traces/mcp_tools_schema.json`.
- **Trace redaction:** Strips Bearer tokens, query-string secrets, known prefixes, exact configured env keys, and OS home paths before writing JSONL.
- **UI XSS protection:** Untrusted advisory summaries, Self-Healing Lab fields, Produck execute summaries (including HN titles), and release notes are HTML-escaped prior to rendering.
- **Downloads:** Copy-paste unified diff (`patchproof.patch`), sanitized **Executive Report (`.md`)**, and **SHA-256 Audit Receipt Ledger (`.jsonl`)**.

---

## Setup & Commands (₹0)

> **Judge / Key-Optional Testing:** PatchProof AI can run **without any API keys** using zero-key public fallback feeds (`CISA KEV`, `FIRST EPSS`, `deps.dev v3`, `PyPI`, `npm`, direct `OSV`, public `GitHub` / `HN`) and deterministic brief mode. Adding a free `PRODUCK_API_KEY` enables authenticated **Produck MCP** (`search({ code })` & `execute({ code })`). The automated `pytest` suite runs cleanly without a populated `.env` file.

```bash
pip install -r requirements.txt
cp .env.example .env
# Add PRODUCK_API_KEY to .env (optional: GEMINI_API_KEY, GROQ_API_KEY, GITHUB_TOKEN)
```

```bash
# 1. Verify live authenticated Produck MCP handshake & tools
python scripts/probe_produck.py

# 2. Launch the Streamlit dashboard
streamlit run app.py

# 3. Run the automated test suite
pytest -v
```

---

## Known Limitations
- **GitHub shared-IP rate limits:** Unauthenticated calls routed via Produck's shared egress IP can return `HTTP 403`; PatchProof records the `403` honestly and falls back via `direct_public_api`.
- **Tag-only repositories:** Repos without GitHub Releases (e.g., `pyca/cryptography`) recover via `/tags?per_page=1`, leaving release-note bodies empty (`MODERATE` risk for major bumps).
- **Release-note check scope:** Inspects the top 3 remediated packages per scan to stay within free-tier rate limits.
- **Bounded transitive snapshot scanning:** Transitive scanning resolves dependencies from live **`deps.dev` snapshots** rather than your actual local lockfile (`package-lock.json` / `poetry.lock`), and scans at most **12** selected unique versioned transitive dependencies per run (shared dependencies prioritized). Unscanned transitive dependencies must **not** be treated as vulnerability-free.
- **No lockfile parsing or overrides yet:** Lockfiles (`package-lock.json`, `poetry.lock`, `requirements.lock`) are not yet parsed, so non-exact manifest constraints (such as `^4.17.15`) remain honestly unresolved until pinned to exact versions. Direct manifest `.patch` diffs update declared manifest lines only (`requirements.txt`, `package.json`, `pyproject.toml`); transitive-only findings require updating the direct parent package or overriding externally.
- **CVSS 4.0 scoring fallback:** `CVSS:4.0` vector strings are detected without applying the CVSS v3 formula and fall back to explicitly labeled `severity_estimate` scores (`~score est.`).
- **LLM brief mode:** Optional `GEMINI_API_KEY` / `GROQ_API_KEY` integration is implemented in `patchproof/llm_brief.py`; default runs use factual deterministic synthesis when no LLM key is set.
- **Narrow viewport metrics:** Below ~900px width with the sidebar open, Streamlit's 4-column metric row can clip labels slightly (desktop `1280px+` renders cleanly).
- **Windows pytest exit notice:** `pyreadline3` emits a harmless `Console.__del__` `OSError` after tests pass.
