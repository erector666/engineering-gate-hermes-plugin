"""Deterministic R0-R4 risk mapping for terminal effects."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Union

from .terminal import CommandAnalysis, Effect, analyze


class RiskLevel(str, Enum):
    R0 = "R0"
    R1 = "R1"
    R2 = "R2"
    R3 = "R3"
    R4 = "R4"


@dataclass(frozen=True)
class RiskAssessment:
    risk: RiskLevel
    effect: Effect
    command: str
    blocked: bool
    reason: str


def classify_risk(value: Union[CommandAnalysis, Effect, str]) -> RiskLevel:
    """Return one deterministic risk level; unknown input is R4."""
    if isinstance(value, str):
        value = analyze(value)
    if isinstance(value, CommandAnalysis):
        effect = value.effect
    elif isinstance(value, Effect):
        effect = value
    else:
        return RiskLevel.R4

    return {
        Effect.READ: RiskLevel.R0,
        Effect.LOCAL_MUTATION: RiskLevel.R1,
        Effect.ENVIRONMENT_MUTATION: RiskLevel.R2,
        Effect.REPOSITORY_QUERY: RiskLevel.R2,
        Effect.HIGH_IMPACT: RiskLevel.R3,
        Effect.CONTROL_PLANE: RiskLevel.R4,
        Effect.COMPOUND: RiskLevel.R4,
        Effect.UNKNOWN: RiskLevel.R4,
    }.get(effect, RiskLevel.R4)


def assess(value: Union[CommandAnalysis, str]) -> RiskAssessment:
    """Analyze a command or existing analysis and return its risk assessment."""
    analysis = value if isinstance(value, CommandAnalysis) else analyze(value)
    risk = classify_risk(analysis)
    return RiskAssessment(
        risk=risk,
        effect=analysis.effect,
        command=analysis.command,
        blocked=risk is RiskLevel.R4,
        reason=analysis.reason,
    )