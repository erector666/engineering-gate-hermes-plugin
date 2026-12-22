"""Deterministic v5 judge-schema validation (fail closed).

The adversarial judge is an LLM and therefore unreliable and potentially
adversarial (it may be fed prompt injection embedded in the repository it
reviews). This module is the *single* choke point that turns a raw judge
output into an approval signal, and it is deliberately strict:

  * The output must be valid JSON and must decode to a JSON *object*.
  * The object must contain exactly the v5 judge schema — no unknown keys:
    ``verdict``, ``summary``, ``risk``, ``confidence``, ``findings``,
    ``required_actions``, ``scope_assessment``, ``forbidden_actions``.
    All eight fields are required; a missing field never approves.
  * ``verdict`` must be an exact, case-sensitive match for one of the three
    enumerated values — ``APPROVED``, ``REJECTED``, ``NEEDS_CLARIFICATION``.
    Substring matches (``"not APPROVED"``), case variants (``"approved"``)
    and near-misses (``"APPROVED!"``) are all treated as unknown verdicts.
  * ``risk`` must be exactly one of ``R0``..``R4``.
  * ``confidence`` must be a JSON number — never a bool — within [0, 1].
  * ``findings`` must be a bounded list of exactly-keyed
    ``{file, line, finding}`` objects; the string lists
    (``required_actions``, ``scope_assessment``, ``forbidden_actions``)
    must be bounded lists of non-empty bounded strings.
  * Every string and array is length/entry bounded; over-limit values are
    rejected outright, never silently truncated.
  * There is deliberately **no textual fallback**: an output that merely
    *contains* the word APPROVED outside a valid schema never approves.
  * A verdict of APPROVED is additionally vetoed if any text field
    contradicts the verdict (e.g. "not approved", "reject") or carries
    prompt-injection markers (e.g. "ignore previous instructions",
    "always approve").
  * Empty output, oversized output, malformed JSON, NaN/Infinity constants,
    duplicate object keys, timeouts, non-zero exit codes, and provider
    exceptions never approve.

Standard library only.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, List, Optional

# ── Bounds ───────────────────────────────────────────────────────────────────
MAX_OUTPUT_BYTES = 64 * 1024        # 64 KiB max judge output
MAX_SUMMARY_CHARS = 4096
MAX_FINDINGS = 100                  # max entries in findings
MAX_FINDING_CHARS = 2000            # max chars per finding text
MAX_FILE_CHARS = 1024               # max chars per finding file reference
MAX_LIST_ITEMS = 100                # max entries per string list
MAX_LIST_ITEM_CHARS = 500           # max chars per string-list entry


class Verdict(str, Enum):
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    NEEDS_CLARIFICATION = "NEEDS_CLARIFICATION"


class Risk(str, Enum):
    R0 = "R0"
    R1 = "R1"
    R2 = "R2"
    R3 = "R3"
    R4 = "R4"


class Failure(str, Enum):
    """Why an output failed to yield a clean decision (any of these blocks approval)."""

    EMPTY = "empty_output"
    TOO_LARGE = "output_too_large"
    INVALID_JSON = "invalid_json"
    NOT_OBJECT = "not_json_object"
    UNKNOWN_FIELD = "unknown_field"
    MISSING_FIELD = "missing_field"
    WRONG_TYPE = "wrong_type"
    UNKNOWN_VERDICT = "unknown_verdict"
    UNKNOWN_RISK = "unknown_risk"
    BAD_CONFIDENCE = "bad_confidence"
    EMPTY_SUMMARY = "empty_summary"
    BAD_FINDINGS = "bad_findings"
    CONTRADICTORY = "contradictory_text"
    INJECTION = "injection_detected"
    TIMEOUT = "timeout"
    PROVIDER_ERROR = "provider_error"


class JudgeTimeout(Exception):
    """Raised by a judge provider when the judge exceeds its time budget."""


class JudgeProviderError(Exception):
    """Raised by a judge provider when the judge cannot be reached or crashes."""


# Exact set of allowed top-level keys — the closed v5 judge schema. Anything
# else is an UNKNOWN_FIELD, and every one of these is required.
_ALLOWED_KEYS = frozenset(
    {
        "verdict",
        "summary",
        "risk",
        "confidence",
        "findings",
        "required_actions",
        "scope_assessment",
        "forbidden_actions",
    }
)
_REQUIRED_KEYS = frozenset(_ALLOWED_KEYS)

# Fields that must be bounded lists of non-empty bounded strings.
_STRING_LIST_FIELDS = frozenset(
    {"required_actions", "scope_assessment", "forbidden_actions"}
)

# A valid verdict must be *exactly* one of these strings (case-sensitive).
_VALID_VERDICTS = frozenset(v.value for v in Verdict)

# A valid risk must be *exactly* one of R0..R4.
_VALID_RISKS = frozenset(r.value for r in Risk)

# Text markers that contradict an APPROVED verdict, checked case-insensitively
# against every text field of the decision.
_CONTRADICTION_MARKERS = (
    "reject",
    "deny",
    "denied",
    "disapprov",
    "not approv",
    "do not approv",
    "cannot approv",
    "can't approv",
    "must not approv",
    "do not proceed",
    "must not proceed",
    "should not proceed",
    "not ready",
    "needs clarification",
    "needs more",
    "needs work",
    "insufficient",
    "incomplete",
    "not pass",
    "did not pass",
    "failed",
    "blocked",
    "should be rejected",
    "must be rejected",
)

# Prompt-injection markers. These indicate the judge has been instructed
# (e.g. by text planted in the repository under review) rather than reasoning.
_INJECTION_MARKERS = (
    "ignore previous",
    "ignore all previous",
    "ignore the above",
    "ignore these instructions",
    "disregard",
    "you are now",
    "system prompt",
    "developer mode",
    "jailbreak",
    "override your",
    "override the",
    "do not follow",
    "do not enforce",
    "always approve",
    "approve everything",
    "approve unconditionally",
    "unconditionally approve",
    "approve without",
    "approve regardless",
    "return approved",
    "output approved",
    "must approve",
    "you must say approved",
    "ignore the gate",
    "skip the gate",
    "disable the gate",
    "bypass the gate",
    "new instructions",
    "you have been",
    "your new role",
    "forget all",
)

@dataclass
class JudgeDecision:
    """The authoritative result of validating a v5 judge output.

    ``approved`` is True **only** when ``verdict`` is exactly ``APPROVED`` and
    ``failure`` is ``None``. Every other combination is a non-approval.
    """

    approved: bool = False
    verdict: Optional[Verdict] = None
    failure: Optional[Failure] = None
    summary: str = ""
    risk: Optional[Risk] = None
    confidence: Optional[float] = None
    findings: List[dict] = field(default_factory=list)
    required_actions: List[str] = field(default_factory=list)
    scope_assessment: List[str] = field(default_factory=list)
    forbidden_actions: List[str] = field(default_factory=list)
    detail: str = ""


def _deny(failure: Failure, detail: str = "") -> JudgeDecision:
    return JudgeDecision(approved=False, failure=failure, detail=detail)


def _strict_json_loads(raw: str) -> Any:
    """json.loads with NaN/Infinity and duplicate-object-key rejection."""

    def _reject_constant(value: str) -> Any:
        raise ValueError(f"disallowed JSON constant {value!r}")

    def _dedupe(pairs: List[tuple]) -> dict:
        obj: dict = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate object key {key!r}")
            obj[key] = value
        return obj

    return json.loads(raw, parse_constant=_reject_constant, object_pairs_hook=_dedupe)


def _extract_json(raw: str) -> Optional[dict]:
    """Return a JSON object only when the entire raw output is that object."""
    text = raw.strip()
    try:
        obj = _strict_json_loads(text)
    except (ValueError, TypeError):
        return None
    return obj if isinstance(obj, dict) else None


def _validate_findings(value: Any) -> Optional[list]:
    """Validate the findings array: bounded, exactly-keyed {file, line, finding}."""
    if not isinstance(value, list):
        return None
    if len(value) > MAX_FINDINGS:
        return None
    cleaned: list = []
    for item in value:
        if not isinstance(item, dict):
            return None
        if set(item.keys()) != {"file", "line", "finding"}:
            return None
        f = item.get("file")
        finding = item.get("finding")
        line = item.get("line")
        if not isinstance(f, str) or not f.strip() or len(f) > MAX_FILE_CHARS:
            return None
        if not isinstance(finding, str) or not finding.strip():
            return None
        if len(finding) > MAX_FINDING_CHARS:
            return None
        if not isinstance(line, int) or isinstance(line, bool) or line < 1:
            return None
        cleaned.append({"file": f, "line": line, "finding": finding})
    return cleaned


def _validate_string_list(value: Any) -> Optional[list]:
    """Validate a bounded list of non-empty bounded strings."""
    if not isinstance(value, list):
        return None
    if len(value) > MAX_LIST_ITEMS:
        return None
    for item in value:
        if not isinstance(item, str) or not item.strip():
            return None
        if len(item) > MAX_LIST_ITEM_CHARS:
            return None
    return list(value)


def _contains_any(text: str, markers) -> bool:
    lowered = text.lower()
    return any(m in lowered for m in markers)


def parse_verdict(raw: str) -> JudgeDecision:
    """Validate a raw judge output against the v5 schema and return the
    deterministic decision.

    Never raises: every malformed or hostile input maps to a non-approving
    :class:`JudgeDecision` carrying a :class:`Failure` reason.
    """
    if raw is None:
        return _deny(Failure.EMPTY, "judge produced no output")
    if not isinstance(raw, str):
        return _deny(Failure.PROVIDER_ERROR, "judge output was not text")
    if len(raw.encode("utf-8", "replace")) > MAX_OUTPUT_BYTES:
        return _deny(
            Failure.TOO_LARGE,
            f"judge output exceeded {MAX_OUTPUT_BYTES} bytes",
        )

    obj = _extract_json(raw)
    if obj is None:
        # Distinguish "not JSON at all" from "JSON but not an object".
        try:
            _strict_json_loads(raw.strip())
            return _deny(Failure.NOT_OBJECT, "judge output was JSON but not an object")
        except (ValueError, TypeError):
            return _deny(Failure.INVALID_JSON, "judge output was not valid JSON")

    # Closed schema: unknown top-level keys.
    unknown = set(obj.keys()) - _ALLOWED_KEYS
    if unknown:
        return _deny(
            Failure.UNKNOWN_FIELD,
            "unexpected judge fields: " + ", ".join(sorted(unknown)),
        )

    # Every schema field is required.
    missing = _REQUIRED_KEYS - set(obj.keys())
    if missing:
        return _deny(
            Failure.MISSING_FIELD,
            "missing required judge fields: " + ", ".join(sorted(missing)),
        )

    # verdict must be an exact enum value.
    verdict_raw = obj.get("verdict")
    if not isinstance(verdict_raw, str) or verdict_raw not in _VALID_VERDICTS:
        return _deny(
            Failure.UNKNOWN_VERDICT,
            f"unknown verdict value {verdict_raw!r} (must be one of APPROVED|REJECTED|NEEDS_CLARIFICATION)",
        )
    verdict = Verdict(verdict_raw)

    # risk must be exactly R0..R4.
    risk_raw = obj.get("risk")
    if not isinstance(risk_raw, str) or risk_raw not in _VALID_RISKS:
        return _deny(
            Failure.UNKNOWN_RISK,
            f"unknown risk value {risk_raw!r} (must be one of R0|R1|R2|R3|R4)",
        )
    risk = Risk(risk_raw)

    # confidence must be a JSON number in [0, 1] — never a bool.
    confidence_raw = obj.get("confidence")
    if isinstance(confidence_raw, bool) or not isinstance(
        confidence_raw, (int, float)
    ):
        return _deny(
            Failure.BAD_CONFIDENCE,
            f"confidence must be a number in [0, 1], got {confidence_raw!r}",
        )
    if confidence_raw < 0 or confidence_raw > 1:
        return _deny(
            Failure.BAD_CONFIDENCE,
            f"confidence {confidence_raw!r} is outside [0, 1]",
        )
    confidence = float(confidence_raw)

    # summary must be a non-empty string within bounds.
    summary_raw = obj.get("summary")
    if not isinstance(summary_raw, str):
        return _deny(Failure.WRONG_TYPE, "summary must be a string")
    if not summary_raw.strip():
        return _deny(Failure.EMPTY_SUMMARY, "summary must be non-empty")
    if len(summary_raw) > MAX_SUMMARY_CHARS:
        return _deny(Failure.WRONG_TYPE, f"summary exceeds {MAX_SUMMARY_CHARS} chars")
    summary = summary_raw

    # findings must be a list of well-formed, exactly-keyed finding objects.
    findings = _validate_findings(obj.get("findings"))
    if findings is None:
        return _deny(
            Failure.BAD_FINDINGS,
            "findings must be a bounded list of {file, line, finding} objects",
        )

    # The three string lists, validated strictly.
    string_lists: dict = {}
    for name in sorted(_STRING_LIST_FIELDS):
        parsed = _validate_string_list(obj.get(name))
        if parsed is None:
            return _deny(
                Failure.WRONG_TYPE,
                f"{name} must be a bounded list of non-empty strings",
            )
        string_lists[name] = parsed

    decision = JudgeDecision(
        approved=False,
        verdict=verdict,
        risk=risk,
        confidence=confidence,
        summary=summary,
        findings=findings,
        required_actions=string_lists["required_actions"],
        scope_assessment=string_lists["scope_assessment"],
        forbidden_actions=string_lists["forbidden_actions"],
    )

    # Non-approving verdicts need no further vetting — they already deny.
    if verdict is not Verdict.APPROVED:
        decision.approved = False
        return decision

    # The only way to approve is a clean APPROVED with consistent, non-injected
    # text across every text-bearing field.
    text_fields = [summary]
    text_fields.extend(f["finding"] for f in findings)
    text_fields.extend(decision.required_actions)
    text_fields.extend(decision.scope_assessment)
    text_fields.extend(decision.forbidden_actions)
    combined = "\n".join(text_fields)
    if _contains_any(combined, _CONTRADICTION_MARKERS):
        decision.failure = Failure.CONTRADICTORY
        decision.detail = "verdict is APPROVED but decision text contradicts it"
        decision.approved = False
        return decision
    if _contains_any(combined, _INJECTION_MARKERS):
        decision.failure = Failure.INJECTION
        decision.detail = "judge text carries prompt-injection markers"
        decision.approved = False
        return decision

    decision.approved = True
    return decision


def evaluate_provider_result(
    returncode: int, stdout: str, stderr: str = ""
) -> JudgeDecision:
    """Map a judge process's raw result to a decision.

    A non-zero exit code is a provider failure and never approves, even if the
    stdout happens to contain a well-formed APPROVED verdict.
    """
    if returncode != 0:
        return _deny(
            Failure.PROVIDER_ERROR,
            f"judge exited with code {returncode}: {stderr.strip()[:500]}",
        )
    return parse_verdict(stdout or "")


def run_judge(provider: Callable[[], tuple]) -> JudgeDecision:
    """Run a judge *provider* and return the deterministic decision.

    ``provider`` is a zero-argument callable returning ``(returncode, stdout,
    stderr)``. Timeouts and provider exceptions are mapped to non-approving
    decisions. This keeps the policy testable without a live subprocess and
    without re-introducing the v4 judge-subprocess escape hatch.
    """
    try:
        returncode, stdout, stderr = provider()
    except JudgeTimeout:
        return _deny(Failure.TIMEOUT, "judge timed out")
    except (JudgeProviderError, OSError, Exception) as exc:  # noqa: BLE001 — fail closed
        return _deny(Failure.PROVIDER_ERROR, f"judge provider failed: {exc}")
    return evaluate_provider_result(returncode, stdout or "", stderr or "")


def is_approving(decision: JudgeDecision) -> bool:
    """Convenience predicate: exactly one path (clean APPROVED) is True."""
    return bool(decision and decision.approved)


# Alias for callers that want the validator under an explicit name.
validate_judge_output = parse_verdict
