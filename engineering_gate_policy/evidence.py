"""Bounded, hashed, secret-redacted evidence metadata.

Evidence (tool outputs, diffs, build logs) must be recorded without unbounded
growth and without leaking secrets into the audit log. This module builds a
strict, size-capped metadata record:

  * every field is length-bounded (content is truncated to a bounded preview);
  * a SHA-256 ``content_hash`` is computed over the *full* original content so
    downstream verification can detect tampering even after truncation;
  * secrets (keys, tokens, private-key blocks, ``password=``/``token=`` pairs,
    ``Authorization: Bearer …``) are redacted before anything is stored;
  * the number of records in a batch is capped.

Standard library only.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

# ── Bounds ───────────────────────────────────────────────────────────────────
MAX_CONTENT_PREVIEW_CHARS = 8192
MAX_TARGET_CHARS = 4096
MAX_TOOL_CHARS = 128
MAX_KIND_CHARS = 128
MAX_RECORDS = 200

_REDACTED = "<REDACTED>"

# Secret patterns are applied case-sensitively where the secret alphabet is
# fixed (AWS/GitHub/Slack) and case-insensitively for the key=value forms.
_SECRET_PATTERNS = (
    # PEM / OpenSSH private-key blocks (multi-line).
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        re.DOTALL,
    ),
    # AWS access key IDs.
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bASIA[0-9A-Z]{16}\b"),
    # GitHub fine-grained and classic tokens.
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    # OpenAI / Anthropic-style API keys.
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"),
    # Slack tokens.
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
    # Generic key=value secret assignments (case-insensitive).
    re.compile(
        r"(?i)\b(api[_-]?key|apikey|secret|password|passwd|pwd|token"
        r"|access[_-]?key|client[_-]?secret|auth[_-]?token|private[_-]?key)"
        r"\b\s*[:=]\s*[\"']?[A-Za-z0-9_\-./+=]{6,}[\"']?"
    ),
    # Authorization headers (Bearer / Basic).
    re.compile(r"(?i)\bauthorization\s*[:=]\s*(bearer|basic)\s+[A-Za-z0-9_\-./+=]{10,}"),
    re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9_\-./+=]{10,}"),
)


def content_hash(content: "str | bytes") -> str:
    """SHA-256 hex digest of ``content`` (UTF-8 encoded when a str)."""
    if isinstance(content, str):
        data = content.encode("utf-8")
    elif isinstance(content, (bytes, bytearray)):
        data = bytes(content)
    else:
        data = str(content).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def redact_secrets(text: "str | bytes") -> str:
    """Return ``text`` with every matched secret replaced by ``<REDACTED>``."""
    if isinstance(text, bytes):
        s = text.decode("utf-8", "replace")
    else:
        s = str(text)
    for pattern in _SECRET_PATTERNS:
        s = pattern.sub(_REDACTED, s)
    return s


def _truncate(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + "…[truncated]"


@dataclass
class EvidenceRecord:
    tool: str
    target: str
    kind: str
    content_hash: str
    content_length: int
    content_preview: str
    created_at: str


def build_evidence(
    tool: str,
    target: str,
    content: "str | bytes",
    kind: str = "output",
    created_at: Optional[str] = None,
) -> dict:
    """Build one bounded, hashed, secret-redacted evidence record.

    The hash covers the *full* original ``content`` (before truncation and
    redaction); ``content_preview`` is the truncated, redacted form that is
    actually persisted. This keeps the audit trail small while still allowing
    integrity checks against the original bytes.
    """
    raw_content = content if isinstance(content, (str, bytes, bytearray)) else str(content)

    full_text = raw_content if isinstance(raw_content, str) else raw_content.decode("utf-8", "replace")

    digest = content_hash(raw_content)
    length = len(full_text)
    redacted = redact_secrets(full_text)
    preview = _truncate(redacted, MAX_CONTENT_PREVIEW_CHARS)

    return {
        "tool": _truncate(str(tool), MAX_TOOL_CHARS),
        "target": _truncate(redact_secrets(str(target)), MAX_TARGET_CHARS),
        "kind": _truncate(str(kind), MAX_KIND_CHARS),
        "content_hash": digest,
        "content_length": length,
        "content_preview": preview,
        "created_at": created_at or datetime.now(timezone.utc).isoformat(),
    }


def bounded_batch(records: list, max_records: int = MAX_RECORDS) -> list:
    """Cap a batch of evidence records, dropping the oldest overflow silently
    (retaining the newest ``max_records``)."""
    if len(records) <= max_records:
        return records
    return records[-max_records:]
