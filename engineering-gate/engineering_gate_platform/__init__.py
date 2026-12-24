"""Host-neutral platform capability contracts."""

from .capabilities import (
    REQUIRED_CAPABILITIES,
    CapabilityEvidence,
    CapabilityUnavailable,
    PlatformSelectionError,
    PlatformStatus,
    select_enforcement,
)

__all__ = [
    "REQUIRED_CAPABILITIES", "CapabilityEvidence", "CapabilityUnavailable",
    "PlatformSelectionError", "PlatformStatus", "select_enforcement",
]
