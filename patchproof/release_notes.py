"""Deterministic release-notes excerpt cleaner & breaking-change signal detector.

Operates strictly on real GitHub release body text fetched live (zero hallucination).
"""
from __future__ import annotations

import re

_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\([^)]+\)")
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_MULTI_SPACE_RE = re.compile(r"[ \t]{2,}")

# Ordered (severity_weight, label, regex) rules for real breaking-change language
_BREAKING_PATTERNS: list[tuple[int, str, re.Pattern[str]]] = [
    (3, "Explicit breaking change", re.compile(r"\bbreaking(?:\s+change[s]?)?\b|\bbackwards?[- ]incompatible\b|\bnot\s+backwards?[- ]compatible\b", re.I)),
    (3, "Feature/API removed", re.compile(r"\b(?:removed|dropped|no longer support(?:ed|s)?|deleted)\b", re.I)),
    (2, "Runtime/version floor raised", re.compile(r"\b(?:dropped?\s+python|requires?\s+python|minimum\s+python|node\.?js\s+>=?|python\s+>=?)\b", re.I)),
    (2, "Behavior change / migration", re.compile(r"\b(?:changed\s+default|renamed|migration|incompatible)\b", re.I)),
    (1, "Deprecation warning", re.compile(r"\bdeprecat(?:ed|ion|es)\b", re.I)),
]


def clean_release_notes(raw_body: str | None, *, max_chars: int = 340) -> str:
    """Clean markdown noise from GitHub release notes into a concise readable excerpt."""
    if not raw_body or not raw_body.strip():
        return ""
    text = _HTML_COMMENT_RE.sub("", raw_body)
    text = _MD_IMAGE_RE.sub("", text)
    text = _MD_LINK_RE.sub(r"\1", text)
    lines = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("```", "---", "***")):
            continue
        lines.append(_MULTI_SPACE_RE.sub(" ", s))
    joined = "\n".join(lines).strip()
    if len(joined) <= max_chars:
        return joined
    clipped = joined[:max_chars].rsplit(" ", 1)[0]
    return clipped + "…"


def analyze_breaking_changes(
    raw_body: str | None,
    *,
    bump_type: str | None = None,
) -> tuple[str, list[str], str]:
    """Analyze real release notes for breaking-change risk.

    Returns (risk_level, signal_lines, clean_excerpt):
      risk_level in {"HIGH", "MODERATE", "LOW", "UNKNOWN"}.
    """
    excerpt = clean_release_notes(raw_body, max_chars=360)
    if not excerpt:
        if bump_type == "major":
            return "MODERATE", ["Major semver bump (no release notes body returned to verify compatibility)."], ""
        return "UNKNOWN", [], ""

    signals: list[str] = []
    score = 0
    seen_lines: set[str] = set()

    for line in (raw_body or "").splitlines():
        clean_l = _MD_LINK_RE.sub(r"\1", line.strip(" \t*-#>")).strip()
        if len(clean_l) < 8 or clean_l.startswith("<!--"):
            continue
        for weight, label, regex in _BREAKING_PATTERNS:
            if regex.search(clean_l):
                score = max(score, weight)
                key = clean_l[:80].lower()
                if key not in seen_lines and len(signals) < 4:
                    seen_lines.add(key)
                    short = clean_l[:140] + ("…" if len(clean_l) > 140 else "")
                    signals.append(f"{label}: {short}")
                break

    if bump_type == "major":
        score = max(score, 2)
        if not signals:
            signals.append("Major semver bump (verify changelog before production rollout).")

    if score >= 3:
        return "HIGH", signals, excerpt
    if score >= 2:
        return "MODERATE", signals, excerpt
    if score == 1:
        return "LOW", signals, excerpt
    return "LOW", ["No breaking-change keywords detected in published release notes."], excerpt
