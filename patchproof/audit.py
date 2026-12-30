"""Sanitized, SHA-256 hash-linked execution audit receipt ledger.

Every tool/API call, discovery query, and self-healing retry gets an immutable
chain-linked receipt so judges can independently verify execution integrity
without exposing secrets, tokens, or local user paths.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from patchproof.models import AuditReceipt, ExecutionChannel, utc_now_iso

GENESIS_HASH = "0" * 64

_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-~+/=]+", re.I)
_TOKEN_PARAM_RE = re.compile(r"([?&](?:api_key|apikey|key|token|access_token|secret|auth)=)[^&\s\"']+", re.I)
_KNOWN_PREFIX_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|sk|gsk|pk|AIza)[A-Za-z0-9_\-]{12,}\b")
_KV_SECRET_RE = re.compile(
    r'("(?:authorization|api[_-]?key|x-api-key|token|access_token|secret|password)"\s*:\s*")[^"]+(")',
    re.I,
)
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:\\Users\\[^\\/\s\"']+", re.I)
_POSIX_HOME_RE = re.compile(r"/(?:Users|home)/[^/\s\"']+")


def sanitize_text(text: str, extra_secrets: list[str] | None = None) -> tuple[str, int]:
    """Redact credentials, tokens, headers, and local usernames. Returns (clean_text, redaction_count)."""
    if not text:
        return "", 0
    out = str(text)
    count = 0

    # 1. Exact known env secrets first
    for secret in extra_secrets or []:
        if secret and len(secret) >= 6 and secret in out:
            hits = out.count(secret)
            out = out.replace(secret, "[REDACTED_SECRET]")
            count += hits

    # 2. Structured patterns
    for pattern, repl in (
        (_BEARER_RE, r"\1[REDACTED_TOKEN]"),
        (_TOKEN_PARAM_RE, r"\1[REDACTED]"),
        (_KV_SECRET_RE, r"\1[REDACTED]\2"),
        (_KNOWN_PREFIX_RE, "[REDACTED_KEY]"),
        (_WIN_USER_PATH_RE, r"<USER_HOME>"),
        (_POSIX_HOME_RE, "<USER_HOME>"),
    ):
        out, n = pattern.subn(repl, out)
        count += n

    return out, count


def compute_entry_hash(receipt_dict_without_hash: dict[str, Any]) -> str:
    canonical = json.dumps(receipt_dict_without_hash, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLedger:
    def __init__(self, run_id: str, extra_secrets: list[str] | None = None) -> None:
        self.run_id = run_id
        self.extra_secrets = list(extra_secrets or [])
        self.receipts: list[AuditReceipt] = []

    def record(
        self,
        *,
        action: str,
        channel: ExecutionChannel,
        provider: str,
        request_summary: str,
        status: str,
        response_summary: str = "",
        http_status: int | None = None,
        latency_ms: float = 0.0,
        retry_of_seq: int | None = None,
    ) -> AuditReceipt:
        clean_req, c1 = sanitize_text(request_summary[:800], self.extra_secrets)
        clean_resp, c2 = sanitize_text(response_summary[:800], self.extra_secrets)
        prev_hash = self.receipts[-1].entry_hash if self.receipts else GENESIS_HASH
        seq = len(self.receipts) + 1
        body: dict[str, Any] = {
            "seq": seq,
            "timestamp": utc_now_iso(),
            "action": action,
            "channel": channel,
            "provider": provider,
            "request_summary": clean_req,
            "status": status,
            "http_status": http_status,
            "latency_ms": round(latency_ms, 2),
            "response_summary": clean_resp,
            "retry_of_seq": retry_of_seq,
            "redactions_applied": c1 + c2,
            "prev_hash": prev_hash,
        }
        entry_hash = compute_entry_hash(body)
        receipt = AuditReceipt(**body, entry_hash=entry_hash)
        self.receipts.append(receipt)
        return receipt

    def verify(self) -> tuple[bool, str]:
        return verify_receipt_chain(self.receipts)

    def to_jsonl(self) -> str:
        return "\n".join(json.dumps(r.model_dump(), ensure_ascii=False) for r in self.receipts)

    def save_jsonl(self, directory: Path) -> Path:
        directory.mkdir(parents=True, exist_ok=True)
        out = directory / f"patchproof_audit_{self.run_id}.jsonl"
        out.write_text(self.to_jsonl() + ("\n" if self.receipts else ""), encoding="utf-8")
        return out


def verify_receipt_chain(receipts: list[AuditReceipt] | list[dict[str, Any]]) -> tuple[bool, str]:
    """Independently verify sequential numbering, prev_hash links, and SHA-256 entry hashes."""
    expected_prev = GENESIS_HASH
    for idx, item in enumerate(receipts, start=1):
        data = item.model_dump() if isinstance(item, AuditReceipt) else dict(item)
        recorded_hash = data.pop("entry_hash", None)
        if data.get("seq") != idx:
            return False, f"Sequence mismatch at index {idx}: got seq={data.get('seq')}"
        if data.get("prev_hash") != expected_prev:
            return False, f"Broken hash link at seq={idx}: expected prev_hash={expected_prev[:12]}..."
        recomputed = compute_entry_hash(data)
        if recomputed != recorded_hash:
            return False, f"Tampered payload detected at seq={idx}: hash mismatch"
        expected_prev = recorded_hash
    return True, f"Verified {len(receipts)} hash-linked receipt(s) intact (genesis→tip)."
