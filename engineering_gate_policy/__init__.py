"""Engineering Gate v5 — deterministic policy slice.

This package is the *deterministic* (non-LLM, non-authoritative) policy slice
of the Engineering Gate. It contains pure, side-effect-free functions that the
trusted daemon uses to:

  * validate adversarial-judge results against an exact schema and exact
    verdict enums (``verdicts``), failing closed on any deviation;
  * classify terminal commands by *effect* — conservatively — rather than by
    the naive substring/extension matching of the v4 plugin (``terminal``);
  * map effects to risk levels R0-R4 (``risk``);
  * enforce canonical-path containment with symlink resolution and no
    extension-based exemption (``paths``);
  * build bounded, hashed, secret-redacted evidence metadata (``evidence``).

Security contract: **this package never approves anything.** It only computes
deterministic decisions and classifications. Approval authority lives solely
in the daemon (``daemon/``); this package supplies the deterministic inputs
that make those decisions fail closed.

All modules are standard-library only.
"""

from __future__ import annotations

from .verdicts import (
    Failure,
    JudgeDecision,
    JudgeProviderError,
    JudgeTimeout,
    Verdict,
    evaluate_provider_result,
    parse_verdict,
    run_judge,
)
from .terminal import CommandAnalysis, Effect, analyze
from .risk import RiskAssessment, RiskLevel, assess, classify_risk
from .paths import PathAssessment, assess_path, canonicalize, is_sensitive, is_within, safe_join
from .evidence import (
    EvidenceRecord,
    build_evidence,
    content_hash,
    redact_secrets,
)

__version__ = "5.0.0"

__all__ = [
    "Failure",
    "JudgeDecision",
    "JudgeProviderError",
    "JudgeTimeout",
    "Verdict",
    "evaluate_provider_result",
    "parse_verdict",
    "run_judge",
    "CommandAnalysis",
    "Effect",
    "analyze",
    "RiskAssessment",
    "RiskLevel",
    "assess",
    "classify_risk",
    "PathAssessment",
    "assess_path",
    "canonicalize",
    "is_sensitive",
    "is_within",
    "safe_join",
    "EvidenceRecord",
    "build_evidence",
    "content_hash",
    "redact_secrets",
    "__version__",
]
