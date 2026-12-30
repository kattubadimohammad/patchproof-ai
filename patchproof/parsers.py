"""Parsers for real dependency manifests (requirements.txt, package.json, pyproject.toml) and CVE/repo inputs."""
from __future__ import annotations

import json
import re
from typing import Any

from patchproof.models import DependencyItem, Ecosystem

REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9@][A-Za-z0-9._\-/]*)(?:\[[^\]]*\])?\s*(===|==|~=|>=|<=|!=|>|<)?\s*([A-Za-z0-9.*+\-_]+)?"
)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
REPO_RE = re.compile(r"(?:https?://github\.com/)?([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+?)(?:\.git|/)?$")


_EXACT_NPM_VER_RE = re.compile(r"^v?(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.\-]+)?)$")


def clean_npm_version(spec: str) -> str | None:
    """Return an exact pinned npm semver version ONLY; return None for any range or exclusion."""
    if not spec:
        return None
    s = spec.strip()
    if s in ("*", "latest", "next") or s.startswith(("workspace:", "file:", "git+", "http")):
        return None
    if any(tok in s for tok in ("||", "^", "~", ">", "<", "x", "X", "*", " ")):
        return None
    m = _EXACT_NPM_VER_RE.match(s)
    return m.group(1) if m else None


def parse_requirements_txt(text: str) -> list[DependencyItem]:
    items: list[DependencyItem] = []
    seen: set[str] = set()
    for raw in text.splitlines():
        stripped = raw.split("#", 1)[0].strip()
        if not stripped or stripped.startswith(("-", "--", "git+", "http://", "https://")):
            continue
        # Drop environment markers after ';'
        stripped_core = stripped.split(";", 1)[0].strip()
        m = REQ_LINE_RE.match(stripped_core)
        if not m:
            continue
        name, op, ver = m.group(1), m.group(2) or "", m.group(3)
        key = name.lower()
        if key in seen:
            continue
        seen.add(key)
        spec_str = f"{op}{ver}" if (op and ver) else ""
        if ver and op in ("==", "===") and not ver.endswith(".*"):
            clean_ver: str | None = ver.strip()
            is_exact = True
            note = ""
        elif spec_str:
            clean_ver = None
            is_exact = False
            note = f"Unresolved non-exact constraint '{spec_str}'; pin with '==' or provide a lockfile."
        else:
            clean_ver = None
            is_exact = False
            note = f"Unpinned dependency '{name}'; no exact version specified."
        items.append(
            DependencyItem(
                raw_line=raw.strip(),
                name=name,
                ecosystem="PyPI",
                version=clean_ver,
                specifier=spec_str,
                version_is_exact=is_exact,
                constraint_note=note,
            )
        )
    return items


def parse_package_json(text: str) -> list[DependencyItem]:
    data: dict[str, Any] = json.loads(text)
    items: list[DependencyItem] = []
    seen: set[str] = set()
    for section, source_label in (
        ("dependencies", "direct"),
        ("devDependencies", "dev"),
        ("peerDependencies", "peer"),
        ("optionalDependencies", "optional"),
    ):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for pkg, spec in block.items():
            if not isinstance(spec, str):
                continue
            key = pkg.lower()
            if key in seen:
                continue
            seen.add(key)
            exact_ver = clean_npm_version(spec)
            is_exact = exact_ver is not None
            note = (
                ""
                if is_exact
                else f"Unresolved non-exact npm constraint '{spec}'; pin exact semver or provide package-lock.json."
            )
            items.append(
                DependencyItem(
                    raw_line=f'"{pkg}": "{spec}"',
                    name=pkg,
                    ecosystem="npm",
                    version=exact_ver,
                    specifier=spec,
                    version_is_exact=is_exact,
                    constraint_note=note,
                    source=source_label,
                )
            )
    return items


_EXACT_POETRY_VER_RE = re.compile(r"^\d+(?:\.\d+)*(?:[A-Za-z0-9.+\-]+)?$")


def parse_pyproject_toml(text: str) -> list[DependencyItem]:
    # Lightweight TOML dependency extraction compatible with Python 3.11 tomllib
    import tomllib

    data = tomllib.loads(text)
    lines: list[str] = []
    proj_deps = data.get("project", {}).get("dependencies", [])
    if isinstance(proj_deps, list):
        lines.extend(str(d) for d in proj_deps)
    opt_deps = data.get("project", {}).get("optional-dependencies", {})
    if isinstance(opt_deps, dict):
        for vals in opt_deps.values():
            if isinstance(vals, list):
                lines.extend(str(d) for d in vals)

    items = parse_requirements_txt("\n".join(lines))
    seen = {d.name.lower() for d in items}

    poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    if isinstance(poetry_deps, dict):
        for name, spec in poetry_deps.items():
            key = name.lower()
            if key == "python" or key in seen:
                continue
            seen.add(key)
            raw_spec: str | None = None
            if isinstance(spec, str):
                raw_spec = spec.strip()
            elif isinstance(spec, dict) and isinstance(spec.get("version"), str):
                raw_spec = spec["version"].strip()

            if raw_spec is not None:
                m_eq = re.match(r"^(===|==)\s*([A-Za-z0-9.*+\-_]+)$", raw_spec)
                if m_eq and not m_eq.group(2).endswith(".*"):
                    clean_ver: str | None = m_eq.group(2)
                    is_exact = True
                    note = ""
                elif _EXACT_POETRY_VER_RE.match(raw_spec) and not raw_spec.endswith(".*") and "*" not in raw_spec:
                    clean_ver = raw_spec
                    is_exact = True
                    note = ""
                else:
                    clean_ver = None
                    is_exact = False
                    note = (
                        f"Unresolved non-exact Poetry constraint '{raw_spec}'; "
                        "pin exact version or provide poetry.lock."
                    )
                items.append(
                    DependencyItem(
                        raw_line=f'{name} = "{raw_spec}"',
                        name=name,
                        ecosystem="PyPI",
                        version=clean_ver,
                        specifier=raw_spec,
                        version_is_exact=is_exact,
                        constraint_note=note,
                    )
                )
            else:
                items.append(
                    DependencyItem(
                        raw_line=name,
                        name=name,
                        ecosystem="PyPI",
                        version=None,
                        specifier="",
                        version_is_exact=False,
                        constraint_note=f"Unpinned Poetry dependency '{name}'; no exact version specified.",
                    )
                )
    return items


def detect_and_parse(raw_text: str, filename: str = "") -> tuple[str, Ecosystem, list[DependencyItem], list[str]]:
    """Return (input_type, ecosystem, dependencies, cve_ids)."""
    text = raw_text.strip()
    fname = filename.lower().strip()
    cves = sorted({c.upper() for c in CVE_RE.findall(text)})

    if not text:
        return "empty", "PyPI", [], []

    # JSON / package.json detection
    if fname.endswith("package.json") or (text.startswith("{") and ("dependencies" in text or "devDependencies" in text)):
        try:
            deps = parse_package_json(text)
            if deps:
                return "package.json", "npm", deps, cves
        except json.JSONDecodeError:
            pass

    # pyproject.toml detection
    if fname.endswith(".toml") or "[project]" in text or "[tool.poetry" in text:
        try:
            deps = parse_pyproject_toml(text)
            if deps:
                return "pyproject.toml", "PyPI", deps, cves
        except Exception:
            pass

    # Direct CVE query
    if cves and len(text.splitlines()) <= 3 and "==" not in text:
        return "cve_alert", "PyPI", [], cves

    # Default: requirements.txt / loose package list (supports intentional messy aliases like PIL, sklearn, cv2!)
    deps = parse_requirements_txt(text)
    return "requirements.txt", "PyPI", deps, cves


def parse_github_repo(value: str) -> tuple[str, str] | None:
    s = value.strip()
    if not s or " " in s or "\n" in s:
        return None
    m = REPO_RE.match(s)
    if not m:
        return None
    owner, repo = m.group(1), m.group(2)
    if owner.lower() in ("http:", "https:"):
        return None
    return owner, repo
