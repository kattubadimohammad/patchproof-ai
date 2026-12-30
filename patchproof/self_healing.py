"""Genuine self-healing error classifier, package canonicalizer, and retry controller.

No fake errors, ever: every HealingEvent recorded here stems from a REAL HTTP error,
empty lookup, alias mismatch, or version-specifier failure observed at runtime.
"""
from __future__ import annotations

import re

from patchproof.models import Ecosystem, HealingEvent

# Real-world Python import-name / common alias -> canonical PyPI distribution name
PYPI_IMPORT_ALIASES: dict[str, str] = {
    "pil": "Pillow",
    "cv2": "opencv-python",
    "sklearn": "scikit-learn",
    "yaml": "PyYAML",
    "bs4": "beautifulsoup4",
    "dotenv": "python-dotenv",
    "jwt": "PyJWT",
    "dateutil": "python-dateutil",
    "crypto": "pycryptodome",
    "crypt": "cryptography",
    "magic": "python-magic",
    "serial": "pyserial",
    "fitz": "PyMuPDF",
    "docx": "python-docx",
    "pptx": "python-pptx",
    "openpyxl": "openpyxl",
    "mysqldb": "mysqlclient",
    "psycopg": "psycopg2-binary",
    "jose": "python-jose",
    "pydantic_settings": "pydantic-settings",
    "google_genai": "google-genai",
}


def classify_error(http_status: int | None, detail: str = "") -> str:
    d = detail.lower()
    if http_status == 429 or "rate limit" in d or "too many requests" in d:
        if http_status == 403:
            return "HTTP_403_RATE_LIMIT"
        return "HTTP_429_RATE_LIMIT"
    if http_status == 403:
        return "HTTP_403_FORBIDDEN"
    if http_status == 404 or "not found" in d:
        return "HTTP_404_NOT_FOUND"
    if http_status == 400 or "invalid" in d or "bad request" in d:
        return "HTTP_400_SCHEMA"
    if http_status is not None and 500 <= http_status < 600:
        return "HTTP_5XX_TRANSIENT"
    if "timeout" in d or "timed out" in d:
        return "TIMEOUT"
    if "empty" in d or "no results" in d or "0 vulns" in d:
        return "EMPTY_RESULT"
    return "RUNTIME_ERROR"


def generate_candidate_names(package: str, ecosystem: Ecosystem) -> list[tuple[str, str]]:
    """Return ordered (candidate_name, rationale) repair options for a failed package lookup."""
    candidates: list[tuple[str, str]] = []
    seen = {package.lower()}
    raw = package.strip()

    def add(name: str, reason: str) -> None:
        if name and name.lower() not in seen:
            seen.add(name.lower())
            candidates.append((name, reason))

    if ecosystem == "PyPI":
        alias = PYPI_IMPORT_ALIASES.get(raw.lower())
        if alias:
            add(alias, f"Known Python import-name alias '{raw}' → PyPI distribution '{alias}'")
        if "_" in raw:
            add(raw.replace("_", "-"), "PEP 503 underscore-to-hyphen normalization")
        if "." in raw:
            add(raw.replace(".", "-"), "PEP 503 dot-to-hyphen normalization")
        # Strip accidental extras or trailing punctuation
        stripped = re.sub(r"\[[^\]]*\]$", "", raw).strip(".,;: ")
        add(stripped, "Strip trailing extras/punctuation")
        add(raw.lower(), "Lowercase canonicalization")
    else:
        add(raw.lower(), "npm lowercase package-name normalization")
        if "_" in raw:
            add(raw.replace("_", "-"), "Underscore-to-hyphen npm normalization")
        # Strip accidental leading 'v' or trailing '.js' if user mistyped
        if raw.lower().endswith(".js") and len(raw) > 3:
            add(raw[:-3], "Strip erroneous '.js' suffix")
        if raw.startswith("npm:"):
            add(raw[4:], "Strip 'npm:' protocol prefix")

    return candidates


def normalize_version_for_retry(version: str | None) -> str | None:
    if not version:
        return None
    cleaned = version.strip().lstrip("vV=^~<>")
    # Remove trailing wildcard .* or .x
    cleaned = re.sub(r"\.(?:\*|x|X)$", "", cleaned)
    # Remove pre-release/build junk if strict query fails
    m = re.match(r"^(\d+\.\d+\.\d+|\d+\.\d+)", cleaned)
    return m.group(1) if m else None


_USE_INSTEAD_RE = re.compile(
    r"(?:use|install|replaced\s+by|renamed\s+to|moved\s+to)\s+[`'\"]?([A-Za-z0-9][A-Za-z0-9._\-]+)[`'\"]?(?:\s+instead)?",
    re.I,
)


def detect_stub_or_version_mismatch(
    package: str,
    version: str | None,
    reg_data: dict,
    ecosystem: Ecosystem,
) -> tuple[str | None, str | None, str | None]:
    """Detect real deprecated stub packages or version-not-in-releases mismatches.

    Returns (error_class, suggested_canonical_package, diagnosis) or (None, None, None).
    """
    summary = str(reg_data.get("summary") or "")
    releases = [str(r) for r in (reg_data.get("releases") or [])]

    # 1. Explicit deprecation notice in live registry metadata (e.g. PyPI 'sklearn' -> 'scikit-learn')
    if "deprecated" in summary.lower() or "use " in summary.lower() and "instead" in summary.lower():
        m = _USE_INSTEAD_RE.search(summary)
        suggested = m.group(1) if m else PYPI_IMPORT_ALIASES.get(package.lower())
        if suggested and suggested.lower() != package.lower():
            return (
                "DEPRECATED_STUB_PACKAGE",
                suggested,
                f"Live registry summary reports deprecation stub: '{summary[:120]}' → redirecting to '{suggested}'.",
            )

    # 2. Pinned version does not exist in package's published releases (e.g. 'PIL==9.0.0' vs abandoned 'PIL 1.1.6')
    if ecosystem == "PyPI" and version and releases and version not in releases:
        alias = PYPI_IMPORT_ALIASES.get(package.lower())
        if alias:
            return (
                "VERSION_NOT_IN_RELEASES",
                alias,
                f"'{package}=={version}' does not exist in PyPI '{package}' releases (latest {reg_data.get('latest_version')}). Checking canonical package '{alias}'.",
            )

    return None, None, None


def build_healing_event(
    *,
    step: str,
    target: str,
    error_class: str,
    failure_summary: str,
    attempt_number: int,
    diagnosis: str,
    repair_action: str,
    before_query: str,
    after_query: str,
    recovered: bool,
    recovery_evidence: str,
) -> HealingEvent:
    return HealingEvent(
        step=step,
        target=target,
        error_class=error_class,
        failure_summary=failure_summary,
        attempt_number=attempt_number,
        diagnosis=diagnosis,
        repair_action=repair_action,
        before_query=before_query,
        after_query=after_query,
        recovered=recovered,
        recovery_evidence=recovery_evidence,
    )
