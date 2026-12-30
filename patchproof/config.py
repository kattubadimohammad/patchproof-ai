"""Environment configuration & capability flags (strictly env-var driven)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env", override=False)

DEFAULT_PRODUCK_MCP_URL = "https://agentic.tryproduck.com/mcp"
DEFAULT_PRODUCK_REST_URL = "https://agentic.tryproduck.com/api/v1"
TRACES_DIR = PROJECT_ROOT / "traces"

# Verified live from Produck MCP search({ code }) on 2026-12-30 (55 total services)
PRODUCK_CATALOG_SNAPSHOT: dict[str, dict[str, object]] = {
    "osv": {"name": "OSV", "theme": "Developer security", "routes": 1, "auth": "public (1/1)"},
    "github": {"name": "GitHub REST", "theme": "DevTools, cloud & databases", "routes": 1269, "auth": "mixed (9 public / 1260 managed)"},
    "hackernews": {"name": "Hacker News", "theme": "News", "routes": 7, "auth": "mixed (6 public / 1 managed)"},
    "gitlab": {"name": "GitLab", "theme": "DevTools, cloud & databases", "routes": 1854, "auth": "managed (1854)"},
    "clerk": {"name": "Clerk Backend", "theme": "Auth, identity & security", "routes": 255, "auth": "mixed (1 public / 254 managed)"},
}

PRODUCK_TOTAL_PROVIDERS = 55


@dataclass(frozen=True)
class Settings:
    produck_mcp_url: str
    produck_rest_url: str
    produck_api_key: str
    gemini_api_key: str
    groq_api_key: str
    github_token: str
    nvd_api_key: str

    @property
    def has_produck_key(self) -> bool:
        return bool(self.produck_api_key.strip())

    @property
    def has_gemini_key(self) -> bool:
        return bool(self.gemini_api_key.strip())

    @property
    def has_groq_key(self) -> bool:
        return bool(self.groq_api_key.strip())

    @property
    def has_github_token(self) -> bool:
        return bool(self.github_token.strip())

    @property
    def known_secrets(self) -> list[str]:
        return [
            s for s in (
                self.produck_api_key,
                self.gemini_api_key,
                self.groq_api_key,
                self.github_token,
                self.nvd_api_key,
            )
            if s and len(s) >= 6
        ]


def load_settings() -> Settings:
    # Re-read env so changes made after startup are reflected safely
    load_dotenv(PROJECT_ROOT / ".env", override=False)
    return Settings(
        produck_mcp_url=os.getenv("PRODUCK_MCP_URL", DEFAULT_PRODUCK_MCP_URL).strip(),
        produck_rest_url=os.getenv("PRODUCK_REST_URL", DEFAULT_PRODUCK_REST_URL).strip(),
        produck_api_key=os.getenv("PRODUCK_API_KEY", "").strip(),
        gemini_api_key=os.getenv("GEMINI_API_KEY", "").strip(),
        groq_api_key=os.getenv("GROQ_API_KEY", "").strip(),
        github_token=os.getenv("GITHUB_TOKEN", "").strip(),
        nvd_api_key=os.getenv("NVD_API_KEY", "").strip(),
    )
