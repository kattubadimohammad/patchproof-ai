"""Real MCP connection & discovery probe for Produck (zero mocks).

Usage:
    python scripts/probe_produck.py
    python scripts/probe_produck.py --search "async () => ..."
    python scripts/probe_produck.py --execute "async () => ..."
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv

# Load .env from project root if present (never prints secret values)
ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

DEFAULT_URL = "https://agentic.tryproduck.com/mcp"
PROTOCOL_VERSION = "2025-03-26"


def redact(value: Any, secret: str) -> Any:
    text = json.dumps(value, indent=2, ensure_ascii=False)
    if secret:
        text = text.replace(secret, "[REDACTED_PRODUCK_API_KEY]")
    text = re.sub(r"(Bearer\s+)[A-Za-z0-9._\-]+", r"\1[REDACTED]", text, flags=re.I)
    return text


def parse_mcp_response(resp: httpx.Response) -> dict[str, Any]:
    ct = resp.headers.get("content-type", "").lower()
    raw = resp.text.strip()
    if "text/event-stream" in ct:
        # Collect last JSON-RPC payload frame from SSE stream
        messages: list[dict[str, Any]] = []
        for line in raw.splitlines():
            if line.startswith("data:"):
                payload = line[5:].strip()
                if not payload or payload == "[DONE]":
                    continue
                try:
                    messages.append(json.loads(payload))
                except json.JSONDecodeError:
                    continue
        if messages:
            return messages[-1]
        return {"raw_sse": raw[:2000]}
    try:
        return resp.json()
    except json.JSONDecodeError:
        return {"raw_body": raw[:2000], "status_code": resp.status_code}


class ProduckProbeClient:
    def __init__(self, url: str, api_key: str) -> None:
        self.url = url
        self.api_key = api_key
        self.session_id: str | None = None
        self._id = 0
        self.client = httpx.Client(timeout=60.0)

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        return headers

    def rpc(self, method: str, params: dict[str, Any] | None = None, *, is_notification: bool = False) -> tuple[int, dict[str, Any]]:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if not is_notification:
            self._id += 1
            payload["id"] = self._id
        if params is not None:
            payload["params"] = params

        resp = self.client.post(self.url, json=payload, headers=self._headers())
        sid = resp.headers.get("mcp-session-id")
        if sid:
            self.session_id = sid
        if is_notification and resp.status_code in (200, 202, 204):
            return resp.status_code, {"ok": True}
        return resp.status_code, parse_mcp_response(resp)

    def initialize(self) -> tuple[int, dict[str, Any]]:
        status, data = self.rpc(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "patchproof-ai-probe", "version": "0.1.0"},
            },
        )
        if status == 200 and "error" not in data:
            self.rpc("notifications/initialized", is_notification=True)
        return status, data

    def list_tools(self) -> tuple[int, dict[str, Any]]:
        return self.rpc("tools/list", {})

    def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return self.rpc("tools/call", {"name": name, "arguments": arguments})

    def close(self) -> None:
        self.client.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify real Produck MCP connection.")
    parser.add_argument("--search", help="JS async arrow function for search({ code })")
    parser.add_argument("--execute", help="JS async arrow function for execute({ code })")
    parser.add_argument("--save-schema", default="", help="Optional path to save tools/list JSON")
    args = parser.parse_args()

    url = os.getenv("PRODUCK_MCP_URL", DEFAULT_URL).strip()
    api_key = os.getenv("PRODUCK_API_KEY", "").strip()
    if not api_key:
        print("ERROR: PRODUCK_API_KEY is not set in environment or .env", file=sys.stderr)
        print("Set it in patchproof-ai/.env or your shell and re-run.", file=sys.stderr)
        return 2

    client = ProduckProbeClient(url, api_key)
    try:
        print(f"Probing MCP endpoint: {url}")
        init_status, init_data = client.initialize()
        print(f"\n[1] initialize -> HTTP {init_status} (session_id={'SET' if client.session_id else 'NONE'})")
        print(redact(init_data, api_key))
        if init_status != 200 or "error" in init_data:
            return 1

        tools_status, tools_data = client.list_tools()
        print(f"\n[2] tools/list -> HTTP {tools_status}")
        redacted_tools = redact(tools_data, api_key)
        print(redacted_tools)

        if args.save_schema:
            out_path = Path(args.save_schema)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(redacted_tools, encoding="utf-8")
            print(f"Saved schema to {out_path}")

        if args.search:
            st, res = client.call_tool("search", {"code": args.search})
            print(f"\n[3] tools/call search -> HTTP {st}")
            print(redact(res, api_key))

        if args.execute:
            st, res = client.call_tool("execute", {"code": args.execute})
            print(f"\n[4] tools/call execute -> HTTP {st}")
            print(redact(res, api_key))

        return 0
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
