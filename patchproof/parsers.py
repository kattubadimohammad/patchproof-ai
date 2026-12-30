"""Parsers for real dependency manifests (requirements.txt, package.json, pyproject.toml) and CVE/repo inputs."""
from __future__ import annotations

import json
import re
from typing import Any

from patchproof.models import DependencyItem, Ecosystem

REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9@][A-Za-z0-9._\-/]*)(?:\[[^\]]*\])?\s*(==|===|~=|>=|<=|!=|>|<)?\s*([A-Za-z0-9.*+\-_]+)?"
)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
REPO_RE = re.compile(r"(?:https?://github\.com/)?([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+?)(?:\.git|/)?$")


def clean_npm_version(spec: str) -> str | None:
    if not spec:
        return None
    s = spec.strip()
    if s in ("*", "latest", "next") or s.startswith(("workspace:", "file:", "git+", "http")):
        return None
    # Handle OR ranges like "1.2.0 || 2.0.0" -> pick lowest concrete floor for conservative vulnerability check
    if "||" in s:
        s = s.split("||", 1)[0].strip()
    m = re.search(r"(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.\-]+)?|\d+\.\d+)", s)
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
        clean_ver = ver.strip() if ver and op in ("==", "===", "~=", ">=", "<=") else ver
        items.append(
            DependencyItem(
                raw_line=raw.strip(),
                name=name,
                ecosystem="PyPI",
                version=clean_ver,
                specifier=f"{op}{ver}" if (op and ver) else "",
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
            items.append(
                DependencyItem(
                    raw_line=f'"{pkg}": "{spec}"',
                    name=pkg,
                    ecosystem="npm",
                    version=clean_npm_version(spec),
                    specifier=spec,
                    source=source_label,
                )
            )
    return items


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
    poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    if isinstance(poetry_deps, dict):
        for name, spec in poetry_deps.items():
            if name.lower() == "python":
                continue
            if isinstance(spec, str):
                ver = spec.lstrip("^~")
                lines.append(f"{name}=={ver}" if re.match(r"^\d", ver) else name)
            elif isinstance(spec, dict) and isinstance(spec.get("version"), str):
                ver = spec["version"].lstrip("^~")
                lines.append(f"{name}=={ver}" if re.match(r"^\d", ver) else name)
    return parse_requirements_txt("\n".join(lines))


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
