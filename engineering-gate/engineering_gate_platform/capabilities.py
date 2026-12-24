"""Fail-closed, host-neutral capability selection for platform enforcement."""

from dataclasses import dataclass
from typing import Iterable, Mapping

REQUIRED_CAPABILITIES = (
    "separate_security_identities",
    "authenticated_ipc",
    "os_workspace_acl",
    "adapter_bypass_denied",
    "approver_impersonation_denied",
    "administrator_inheritance_blocked",
    "job_resource_limits",
    "service_state_acl",
)


class CapabilityUnavailable(RuntimeError):
    """Raised when an enforcement prerequisite lacks verified evidence."""


class PlatformSelectionError(CapabilityUnavailable):
    """No enforcement platform can be selected from incomplete proof."""


@dataclass(frozen=True)
class CapabilityEvidence:
    name: str
    status: str
    detail: str
    evidence: tuple[str, ...] = ()

    @property
    def verified(self) -> bool:
        return self.status == "verified" and bool(self.evidence)


@dataclass(frozen=True)
class PlatformStatus:
    capabilities: Mapping[str, CapabilityEvidence]


def select_enforcement(status: PlatformStatus | Iterable[CapabilityEvidence]) -> str:
    """Return ENFORCE only if every required capability has independent evidence."""
    items = status.capabilities if isinstance(status, PlatformStatus) else {
        item.name: item for item in status
    }
    missing = [name for name in REQUIRED_CAPABILITIES if name not in items]
    bad = [
        name for name in REQUIRED_CAPABILITIES
        if name in items and (items[name].name != name or not items[name].verified)
    ]
    if missing or bad:
        reasons = []
        if missing:
            reasons.append("missing: " + ", ".join(missing))
        if bad:
            reasons.append("not independently verified with evidence: " + ", ".join(bad))
        raise PlatformSelectionError("ENFORCE unavailable; " + "; ".join(reasons))
    return "ENFORCE"
