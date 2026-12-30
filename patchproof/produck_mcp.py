"""Official Produck MCP Streamable HTTP client (search({ code }) & execute({ code })).

Strictly truthful: never mocks Produck responses. If PRODUCK_API_KEY is missing,
connect() returns status='AUTH_REQUIRED' so the UI transparently displays that
Produck MCP calls require the user's key.
"""
from __future__ import annotations

import json
import time
from typing import Any

import httpx

from patchproof.audit import AuditLedger
from patchproof.config import Settings

PROTOCOL_VERSION = "2025-03-26"


def _parse_mcp_body(resp: httpx.Response) -> dict[str, Any]:
    ct = resp.headers.get("content-type", "").lower()
    raw = resp.text.strip()
    if "text/event-stream" in ct:
        frames: list[dict[str, Any]] = []
        for line in raw.splitlines():
            if line.startswith("data:"):
                payload = line[5:].strip()
                if not payload or payload == "[DONE]":
                    continue
                try:
                    frames.append(json.loads(payload))
                except json.JSONDecodeError:
                    continue
        if frames:
            return frames[-1]
        return {"raw_sse": raw[:2000]}
    try:
        return resp.json()
    except json.JSONDecodeError:
        return {"raw_body": raw[:2000]}


def extract_tool_payload(rpc_response: dict[str, Any]) -> Any:
    """Extract structured JSON or text from an MCP tools/call response."""
    if "error" in rpc_response:
        raise RuntimeError(f"MCP error: {rpc_response['error']}")
    result = rpc_response.get("result", {})
    if isinstance(result, dict) and result.get("isError"):
        content = result.get("content", [])
        msg = " ".join(c.get("text", "") for c in content if isinstance(c, dict))
        raise RuntimeError(f"Produck tool error: {msg or result}")
    if isinstance(result, dict) and "structuredContent" in result:
        return result["structuredContent"]
    content = result.get("content", []) if isinstance(result, dict) else []
    texts = [c.get("text", "") for c in content if isinstance(c, dict) and c.get("type") == "text"]
    if len(texts) == 1:
        t = texts[0].strip()
        try:
            return json.loads(t)
        except json.JSONDecodeError:
            return t
    if texts:
        return "\n".join(texts)
    return result


class ProduckMCPClient:
    """Streamable HTTP client speaking MCP JSON-RPC 2.0 to https://agentic.tryproduck.com/mcp."""

    def __init__(
        self,
        settings: Settings,
        ledger: AuditLedger | None = None,
        timeout: float = 45.0,
        retry_backoff_s: float = 0.6,
        max_transient_retries: int = 1,
    ) -> None:
        self.url = settings.produck_mcp_url
        self.rest_url = settings.produck_rest_url.rstrip("/")
        self.api_key = settings.produck_api_key
        self.ledger = ledger
        self.retry_backoff_s = max(0.0, retry_backoff_s)
        self.max_transient_retries = max(0, max_transient_retries)
        self.session_id: str | None = None
        self.tools: list[dict[str, Any]] = []
        self.tool_names: list[str] = []
        self.connected = False
        self.status_message = "not_connected"
        self._req_id = 0
        self._last_retry_of_seq: int | None = None
        self._client = httpx.Client(timeout=timeout)

    def _headers(self) -> dict[str, str]:
        h = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        if self.api_key:
            h["Authorization"] = f"Bearer {self.api_key}"
        if self.session_id:
            h["Mcp-Session-Id"] = self.session_id
        return h

    @staticmethod
    def _is_transient_http(status_code: int) -> bool:
        return status_code in (429, 500, 502, 503, 504)

    def _retry_delay(self, resp: httpx.Response | None = None) -> float:
        if resp is not None:
            ra = resp.headers.get("retry-after", "").strip()
            if ra.isdigit():
                return min(2.0, max(0.0, float(ra)))
        return self.retry_backoff_s

    def _rpc(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        is_notification: bool = False,
        allow_retry: bool | None = None,
    ) -> tuple[int, dict[str, Any], float]:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if not is_notification:
            self._req_id += 1
            payload["id"] = self._req_id
        if params is not None:
            payload["params"] = params

        can_retry = (not is_notification) if allow_retry is None else (allow_retry and not is_notification)
        max_attempts = (self.max_transient_retries + 1) if can_retry else 1
        self._last_retry_of_seq = None
        cur_retry_of: int | None = None
        total_latency_ms = 0.0
        action_label = f"mcp.rpc:{method}"
        if isinstance(params, dict) and params.get("name"):
            action_label = f"mcp.rpc:{params['name']}"

        for attempt in range(max_attempts):
            t0 = time.perf_counter()
            try:
                resp = self._client.post(self.url, json=payload, headers=self._headers())
                lat = (time.perf_counter() - t0) * 1000.0
                total_latency_ms += lat
                sid = resp.headers.get("mcp-session-id")
                if sid:
                    self.session_id = sid
                if attempt + 1 < max_attempts and self._is_transient_http(resp.status_code):
                    if self.ledger:
                        rec = self.ledger.record(
                            action=action_label,
                            channel="produck_mcp",
                            provider="produck",
                            request_summary=f"POST {self.url} {method} id={payload.get('id')}",
                            status="error",
                            http_status=resp.status_code,
                            latency_ms=lat,
                            response_summary=f"Transient HTTP {resp.status_code}; retrying once",
                            retry_of_seq=cur_retry_of,
                        )
                        cur_retry_of = rec.seq
                        self._last_retry_of_seq = rec.seq
                    delay = self._retry_delay(resp)
                    if delay > 0:
                        time.sleep(delay)
                    continue
                if is_notification and resp.status_code in (200, 202, 204):
                    return resp.status_code, {"ok": True}, total_latency_ms
                return resp.status_code, _parse_mcp_body(resp), total_latency_ms
            except (httpx.TimeoutException, httpx.ConnectError, httpx.RemoteProtocolError, httpx.TransportError) as exc:
                lat = (time.perf_counter() - t0) * 1000.0
                total_latency_ms += lat
                if self.ledger:
                    rec = self.ledger.record(
                        action=action_label,
                        channel="produck_mcp",
                        provider="produck",
                        request_summary=f"POST {self.url} {method} id={payload.get('id')}",
                        status="error",
                        http_status=None,
                        latency_ms=lat,
                        response_summary=f"{type(exc).__name__}: {exc}",
                        retry_of_seq=cur_retry_of,
                    )
                    cur_retry_of = rec.seq
                    self._last_retry_of_seq = rec.seq
                if attempt + 1 < max_attempts:
                    if self.retry_backoff_s > 0:
                        time.sleep(self.retry_backoff_s)
                    continue
                raise

        raise RuntimeError("Exhausted MCP RPC retry loop without returning")

    def connect(self) -> tuple[bool, str]:
        if not self.api_key:
            self.connected = False
            self.status_message = "AUTH_REQUIRED: PRODUCK_API_KEY is not set in environment or .env"
            return False, self.status_message

        try:
            st, data, lat = self._rpc(
                "initialize",
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "patchproof-ai", "version": "0.1.0"},
                },
            )
            if self.ledger:
                self.ledger.record(
                    action="mcp.initialize",
                    channel="produck_mcp",
                    provider="produck",
                    request_summary=f"POST {self.url} initialize protocol={PROTOCOL_VERSION}",
                    status="ok" if st == 200 and "error" not in data else "error",
                    http_status=st,
                    latency_ms=lat,
                    response_summary=json.dumps(data)[:350],
                    retry_of_seq=self._last_retry_of_seq,
                )
            if st != 200 or "error" in data:
                self.connected = False
                self.status_message = f"MCP initialize failed (HTTP {st}): {data}"
                return False, self.status_message

            self._rpc("notifications/initialized", is_notification=True)
            t_st, t_data, t_lat = self._rpc("tools/list", {})
            tools = t_data.get("result", {}).get("tools", []) if isinstance(t_data, dict) else []
            self.tools = tools if isinstance(tools, list) else []
            self.tool_names = [t.get("name", "") for t in self.tools if isinstance(t, dict)]

            if self.ledger:
                self.ledger.record(
                    action="mcp.tools_list",
                    channel="produck_mcp",
                    provider="produck",
                    request_summary=f"POST {self.url} tools/list",
                    status="ok" if t_st == 200 else "error",
                    http_status=t_st,
                    latency_ms=t_lat,
                    response_summary=f"tools={self.tool_names}",
                    retry_of_seq=self._last_retry_of_seq,
                )

            if t_st == 200 and ("search" in self.tool_names and "execute" in self.tool_names):
                self.connected = True
                self.status_message = f"CONNECTED ({', '.join(self.tool_names)})"
                return True, self.status_message

            self.connected = t_st == 200
            self.status_message = f"CONNECTED_PARTIAL (HTTP {t_st}, tools={self.tool_names})"
            return self.connected, self.status_message
        except Exception as exc:
            self.connected = False
            self.status_message = f"CONNECTION_ERROR: {type(exc).__name__}: {exc}"
            if self.ledger:
                self.ledger.record(
                    action="mcp.initialize",
                    channel="produck_mcp",
                    provider="produck",
                    request_summary=f"POST {self.url} initialize",
                    status="error",
                    response_summary=self.status_message,
                )
            return False, self.status_message

    def search_code(self, code: str, *, label: str = "discover") -> tuple[Any, float, int]:
        """Invoke Produck MCP search({ code }) with an async JS arrow function string."""
        if not self.connected:
            raise RuntimeError(self.status_message or "Produck MCP not connected")
        st, data, lat = self._rpc("tools/call", {"name": "search", "arguments": {"code": code}})
        rpc_retry = self._last_retry_of_seq
        try:
            payload = extract_tool_payload(data)
            status = "ok"
            summary = json.dumps(payload)[:400] if not isinstance(payload, str) else payload[:400]
        except Exception as exc:
            if self.ledger:
                self.ledger.record(
                    action=f"mcp.search:{label}",
                    channel="produck_mcp",
                    provider="produck",
                    request_summary=code,
                    status="error",
                    http_status=st,
                    latency_ms=lat,
                    response_summary=str(exc),
                    retry_of_seq=rpc_retry,
                )
            raise
        if self.ledger:
            self.ledger.record(
                action=f"mcp.search:{label}",
                channel="produck_mcp",
                provider="produck",
                request_summary=code,
                status=status,
                http_status=st,
                latency_ms=lat,
                response_summary=summary,
                retry_of_seq=rpc_retry,
            )
        return payload, lat, st

    def execute_code(self, code: str, *, label: str = "run", retry_of_seq: int | None = None) -> tuple[Any, float, int]:
        """Invoke Produck MCP execute({ code }) with an async JS arrow function string."""
        if not self.connected:
            raise RuntimeError(self.status_message or "Produck MCP not connected")
        st, data, lat = self._rpc("tools/call", {"name": "execute", "arguments": {"code": code}})
        effective_retry = retry_of_seq if retry_of_seq is not None else self._last_retry_of_seq
        try:
            payload = extract_tool_payload(data)
            summary = json.dumps(payload)[:400] if not isinstance(payload, str) else payload[:400]
        except Exception as exc:
            if self.ledger:
                self.ledger.record(
                    action=f"mcp.execute:{label}",
                    channel="produck_mcp",
                    provider="produck",
                    request_summary=code,
                    status="error",
                    http_status=st,
                    latency_ms=lat,
                    response_summary=str(exc),
                    retry_of_seq=effective_retry,
                )
            raise
        if self.ledger:
            self.ledger.record(
                action=f"mcp.execute:{label}",
                channel="produck_mcp",
                provider="produck",
                request_summary=code,
                status="ok",
                http_status=st,
                latency_ms=lat,
                response_summary=summary,
                retry_of_seq=effective_retry,
            )
        return payload, lat, st

    def get_tool_description(self, name: str) -> str:
        for tool in self.tools:
            if tool.get("name") == name:
                return str(tool.get("description", ""))
        return ""

    # ── Verified Produck Code Mode helpers (produck-api-router v0.2.0) ──────────
    @staticmethod
    def _unwrap_sandbox_result(payload: Any) -> tuple[Any, str | None, float | None]:
        """Unwrap Produck MCP structuredContent { result, error, logs, latency_ms }."""
        if isinstance(payload, dict) and "result" in payload and "error" in payload:
            err = payload.get("error")
            lat = payload.get("latency_ms")
            return payload.get("result"), (str(err) if err else None), (float(lat) if isinstance(lat, (int, float)) else None)
        return payload, None, None

    def discover_security_routes(self, ecosystem: str) -> tuple[dict[str, Any], str, float, int]:
        """Use MCP search({ code }) to dynamically discover security/dev services, routes & schemas."""
        eco_q = "query vulnerability package " + ecosystem.lower()
        code = (
            "async () => {\n"
            "  const secServices = services.filter(s => /sec|vuln|osv|cve|git|news|hack/i.test(s.id + ' ' + s.name + ' ' + s.category));\n"
            f"  const osvRes = await produck.search({json.dumps(eco_q)}, {{ provider: 'osv', limit: 3 }});\n"
            "  const ghRes = await produck.search('latest release repository advisories', { provider: 'github', limit: 15 });\n"
            "  const hnRes = await produck.search('top stories item json', { provider: 'hackernews', limit: 5 });\n"
            "  const osvCard = (osvRes.candidates && osvRes.candidates[0]) ? await produck.getRoute(osvRes.candidates[0].routeId) : null;\n"
            "  const pubGh = (ghRes.candidates || []).filter(c => c.auth_status === 'public' || c.auth_status === 'ready');\n"
            "  const ghCard = pubGh[0] ? await produck.getRoute(pubGh[0].routeId) : null;\n"
            "  return {\n"
            "    totalServices: services.length,\n"
            "    matchedServices: secServices.map(s => ({ id: s.id, name: s.name, routes: s.route_count, auth: s.route_auth_counts })),\n"
            "    osv: (osvRes.candidates || []).map(c => ({ routeId: c.routeId, method: c.method, path: c.path, auth_status: c.auth_status, summary: c.summary })),\n"
            "    osvQuirks: osvCard ? (osvCard.learned_quirks || []) : [],\n"
            "    githubPublic: pubGh.map(c => ({ routeId: c.routeId, method: c.method, path: c.path, auth_status: c.auth_status, summary: c.summary })),\n"
            "    githubTotalCandidates: (ghRes.candidates || []).length,\n"
            "    githubQuirks: ghCard ? (ghCard.learned_quirks || []) : [],\n"
            "    hackernews: (hnRes.candidates || []).filter(c => c.auth_status === 'public').map(c => ({ routeId: c.routeId, method: c.method, path: c.path, auth_status: c.auth_status, summary: c.summary }))\n"
            "  };\n"
            "}"
        )
        payload, lat, st = self.search_code(code, label="discover_security_routes")
        result, sb_err, _ = self._unwrap_sandbox_result(payload)
        if sb_err:
            raise RuntimeError(f"Produck search sandbox error: {sb_err}")
        return (result if isinstance(result, dict) else {}), code, lat, st

    def execute_osv_batch(
        self,
        queries: list[dict[str, Any]],
        *,
        route_id: str = "osv:post:/v1/query",
        chunk_size: int = 4,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Execute batched OSV queries inside Produck MCP execute({ code }) using Promise.all.

        Each item in queries must be: { "package": str, "ecosystem": str, "version": str | None }.
        Returns (per_package_results, code_mode_samples).
        """
        all_results: list[dict[str, Any]] = []
        samples: list[dict[str, Any]] = []
        for idx in range(0, len(queries), chunk_size):
            chunk = queries[idx : idx + chunk_size]
            js_queries = json.dumps(chunk)
            code = (
                "async () => {\n"
                f"  const items = {js_queries};\n"
                "  const out = await Promise.all(items.map(async (it) => {\n"
                "    const body = { package: { name: it.package, ecosystem: it.ecosystem } };\n"
                "    if (it.version) body.version = it.version;\n"
                f"    const r = await produck.call({{ route_id: {json.dumps(route_id)}, body }});\n"
                "    const vulns = (r && r.body && Array.isArray(r.body.vulns)) ? r.body.vulns : [];\n"
                "    const compactVulns = vulns.map(v => ({\n"
                "      id: v.id, aliases: v.aliases || [], summary: v.summary || '',\n"
                "      database_specific: v.database_specific || {},\n"
                "      severity: v.severity || [],\n"
                "      affected: (v.affected || []).map(a => ({\n"
                "        package: a.package || {},\n"
                "        ranges: (a.ranges || []).filter(rg => rg.type !== 'GIT')\n"
                "      })),\n"
                "      references: (v.references || []).slice(0, 3)\n"
                "    }));\n"
                "    return {\n"
                "      package: it.package, ecosystem: it.ecosystem, version: it.version,\n"
                "      status: r ? r.status : 0, latency_ms: r ? r.latency_ms : 0,\n"
                "      body_truncated: Boolean(r && r.body_truncated),\n"
                "      error_msg: (r && r.status >= 400 && r.body) ? String(r.body.message || r.body.error || '') : '',\n"
                "      vuln_count: vulns.length,\n"
                "      vulns: compactVulns\n"
                "    };\n"
                "  }));\n"
                "  return out;\n"
                "}"
            )
            label = f"osv_batch({len(chunk)})"
            payload, lat, st = self.execute_code(code, label=label)
            result, sb_err, _ = self._unwrap_sandbox_result(payload)
            if sb_err:
                raise RuntimeError(f"Produck execute sandbox error: {sb_err}")
            batch_list = result if isinstance(result, list) else []
            all_results.extend(batch_list)
            samples.append(
                {
                    "label": label,
                    "route_id": route_id,
                    "channel": "produck_mcp",
                    "code": code,
                    "latency_ms": round(lat, 1),
                    "http_status": st,
                    "items": [
                        {"package": x.get("package"), "status": x.get("status"), "vulns": x.get("vuln_count")}
                        for x in batch_list
                        if isinstance(x, dict)
                    ],
                }
            )
        return all_results, samples

    def execute_github_latest_release(
        self,
        owner: str,
        repo: str,
        *,
        route_id: str = "github:get:/repos/{owner}/{repo}/releases/latest",
    ) -> tuple[dict[str, Any], str, int | None]:
        """Call public GitHub latest-release route through Produck MCP execute({ code }).

        Never hides non-2xx responses: records the real status (e.g. HTTP 403 rate limit)
        as status='error' in AuditLedger and returns its receipt seq for retry_of_seq linkage.
        """
        code = (
            "async () => {\n"
            f"  const r = await produck.call({{ route_id: {json.dumps(route_id)}, path_params: {{ owner: {json.dumps(owner)}, repo: {json.dumps(repo)} }} }});\n"
            "  const b = (r && r.body && typeof r.body === 'object') ? r.body : {};\n"
            "  const rawBody = (typeof b.body === 'string') ? b.body.slice(0, 1200) : '';\n"
            "  return {\n"
            "    status: r ? r.status : 0,\n"
            "    latency_ms: r ? r.latency_ms : 0,\n"
            "    tag_name: b.tag_name || null,\n"
            "    html_url: b.html_url || null,\n"
            "    published_at: b.published_at || null,\n"
            "    body: rawBody,\n"
            "    message: b.message || null\n"
            "  };\n"
            "}"
        )
        # Send raw RPC so we can record exact upstream HTTP status (e.g. 403) honestly on the receipt.
        # Note: produck-api-router sets MCP result.isError=true when an inner produck.call returns >=400,
        # while still embedding the structured JSON { result: { status, message, ... }, error: null }.
        st, data, lat = self._rpc("tools/call", {"name": "execute", "arguments": {"code": code}})
        try:
            payload = extract_tool_payload(data)
        except RuntimeError as exc:
            msg = str(exc)
            # Recover structured inner result if Produck wrapped an upstream HTTP 4xx/5xx JSON response
            res_obj = data.get("result", {}) if isinstance(data, dict) else {}
            if isinstance(res_obj, dict) and "structuredContent" in res_obj:
                payload = res_obj["structuredContent"]
            else:
                texts = [
                    c.get("text", "")
                    for c in (res_obj.get("content", []) if isinstance(res_obj, dict) else [])
                    if isinstance(c, dict) and c.get("type") == "text"
                ]
                parsed_inner = None
                for t in texts:
                    try:
                        parsed_inner = json.loads(t)
                        break
                    except json.JSONDecodeError:
                        continue
                if parsed_inner is None:
                    raise RuntimeError(msg) from exc
                payload = parsed_inner
        result, sb_err, _ = self._unwrap_sandbox_result(payload)
        if sb_err:
            raise RuntimeError(f"Produck execute error: {sb_err}")
        out = result if isinstance(result, dict) else {}
        upstream_status = int(out.get("status") or st)
        is_ok = 200 <= upstream_status < 400
        receipt_seq: int | None = None
        if self.ledger:
            rec = self.ledger.record(
                action=f"mcp.execute:github_release({owner}/{repo})",
                channel="produck_mcp",
                provider="github",
                request_summary=code,
                status="ok" if is_ok else "error",
                http_status=upstream_status,
                latency_ms=float(out.get("latency_ms") or lat),
                response_summary=json.dumps(out)[:400],
                retry_of_seq=self._last_retry_of_seq,
            )
            receipt_seq = rec.seq
        return out, code, receipt_seq

    def execute_hackernews_security_pulse(self, keywords: list[str], *, sample_size: int = 8) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Multi-route Code Mode call: topstories.json -> item/{id}.json inside Produck MCP."""
        kw_json = json.dumps([k.lower() for k in keywords if k])
        code = (
            "async () => {\n"
            "  const top = await produck.call({ route_id: 'hackernews:get:/topstories.json' });\n"
            f"  const ids = (top && Array.isArray(top.body)) ? top.body.slice(0, {sample_size}) : [];\n"
            "  const items = await Promise.all(ids.map(async (id) => {\n"
            "    const it = await produck.call({ route_id: 'hackernews:get:/item/{id}.json', path_params: { id: String(id) } });\n"
            "    const b = (it && it.body && typeof it.body === 'object') ? it.body : {};\n"
            "    return { id, title: b.title || '', url: b.url || ('https://news.ycombinator.com/item?id=' + id), score: b.score || 0 };\n"
            "  }));\n"
            f"  const kws = {kw_json};\n"
            "  const matches = items.filter(x => kws.some(k => (x.title || '').toLowerCase().includes(k)));\n"
            "  return { top_status: top ? top.status : 0, scanned: items.length, matches, top_headline: items[0] ? items[0].title : '' };\n"
            "}"
        )
        payload, lat, st = self.execute_code(code, label="hackernews_pulse")
        result, sb_err, _ = self._unwrap_sandbox_result(payload)
        if sb_err:
            raise RuntimeError(f"Produck HN pulse error: {sb_err}")
        out = result if isinstance(result, dict) else {}
        matches = out.get("matches", []) if isinstance(out.get("matches"), list) else []
        meta = {
            "label": "hackernews_pulse (2 chained routes)",
            "route_id": "hackernews:get:/topstories.json → /item/{id}.json",
            "channel": "produck_mcp",
            "code": code,
            "latency_ms": round(lat, 1),
            "http_status": st,
            "items": [{"scanned": out.get("scanned", 0), "matches": len(matches), "top_headline": out.get("top_headline", "")}],
        }
        return matches, meta

    # Official REST discovery helper (secondary diagnostic path documented on /quickstart)
    def rest_get_services(self) -> tuple[Any, float, int]:
        if not self.api_key:
            raise RuntimeError("PRODUCK_API_KEY not set")
        t0 = time.perf_counter()
        resp = self._client.get(
            f"{self.rest_url}/services",
            headers={"Authorization": f"Bearer {self.api_key}"},
        )
        lat = (time.perf_counter() - t0) * 1000.0
        data = resp.json() if "json" in resp.headers.get("content-type", "") else resp.text[:1000]
        if self.ledger:
            self.ledger.record(
                action="rest.services",
                channel="produck_mcp",
                provider="produck",
                request_summary=f"GET {self.rest_url}/services",
                status="ok" if resp.status_code == 200 else "error",
                http_status=resp.status_code,
                latency_ms=lat,
                response_summary=str(data)[:350],
            )
        return data, lat, resp.status_code

    def rest_search_routes(self, query: str, provider: str | None = None) -> tuple[Any, float, int]:
        if not self.api_key:
            raise RuntimeError("PRODUCK_API_KEY not set")
        body: dict[str, Any] = {"query": query}
        if provider:
            body["provider"] = provider
        t0 = time.perf_counter()
        resp = self._client.post(
            f"{self.rest_url}/search",
            json=body,
            headers={"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"},
        )
        lat = (time.perf_counter() - t0) * 1000.0
        data = resp.json() if "json" in resp.headers.get("content-type", "") else resp.text[:1000]
        if self.ledger:
            self.ledger.record(
                action=f"rest.search:{provider or 'all'}",
                channel="produck_mcp",
                provider=provider or "produck",
                request_summary=json.dumps(body),
                status="ok" if resp.status_code == 200 else "error",
                http_status=resp.status_code,
                latency_ms=lat,
                response_summary=str(data)[:350],
            )
        return data, lat, resp.status_code

    def rest_call_route(
        self,
        route_id: str,
        *,
        path_params: dict[str, Any] | None = None,
        query_params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
        provider: str = "produck",
        retry_of_seq: int | None = None,
    ) -> tuple[Any, float, int]:
        if not self.api_key:
            raise RuntimeError("PRODUCK_API_KEY not set")
        payload: dict[str, Any] = {"route_id": route_id}
        if path_params:
            payload["path_params"] = path_params
        if query_params:
            payload["query_params"] = query_params
        if body is not None:
            payload["body"] = body
        t0 = time.perf_counter()
        resp = self._client.post(
            f"{self.rest_url}/call",
            json=payload,
            headers={"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"},
        )
        lat = (time.perf_counter() - t0) * 1000.0
        data = resp.json() if "json" in resp.headers.get("content-type", "") else resp.text[:1000]
        if self.ledger:
            self.ledger.record(
                action=f"rest.call:{route_id}",
                channel="produck_mcp",
                provider=provider,
                request_summary=json.dumps(payload)[:500],
                status="ok" if resp.status_code < 400 else "error",
                http_status=resp.status_code,
                latency_ms=lat,
                response_summary=str(data)[:350],
                retry_of_seq=retry_of_seq,
            )
        return data, lat, resp.status_code

    def close(self) -> None:
        self._client.close()
