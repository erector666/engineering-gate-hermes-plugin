"""Typed default-deny boundary for future remote mutation connectors."""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Protocol

_IDENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_RESOURCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*(?:/[A-Za-z0-9][A-Za-z0-9._:-]*){0,15}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class RemoteOperation:
    connector_id: str
    resource: str
    action: str
    parameters_digest: str
    credential_ref: str | None = None

    def __post_init__(self):
        for name in ("connector_id", "action"):
            value = getattr(self, name)
            if type(value) is not str or not _IDENT.fullmatch(value):
                raise ValueError(f"invalid remote {name}")
        if type(self.resource) is not str or not _RESOURCE.fullmatch(self.resource) or len(self.resource) > 512:
            raise ValueError("invalid remote resource")
        if type(self.parameters_digest) is not str or not _DIGEST.fullmatch(self.parameters_digest):
            raise ValueError("invalid parameters_digest")
        if self.credential_ref is not None and (type(self.credential_ref) is not str or not _IDENT.fullmatch(self.credential_ref)):
            raise ValueError("credential_ref must be an opaque reference")


class RemoteDenied(PermissionError):
    pass


class Connector(Protocol):
    def execute(self, operation: RemoteOperation): ...


class RemoteConnectorRegistry:
    """Allow only explicit connector/resource/action registrations; never resolves credentials."""
    def __init__(self):
        self._entries = {}
        self.audit = []

    def register(self, connector_id, connector, *, allowed, enabled=True):
        if type(connector_id) is not str or not _IDENT.fullmatch(connector_id):
            raise ValueError("invalid connector_id")
        rules = frozenset((resource, action) for resource, actions in allowed.items() for action in actions)
        self._entries[connector_id] = (connector, rules, bool(enabled))

    def dispatch(self, operation: RemoteOperation):
        if not isinstance(operation, RemoteOperation):
            raise ValueError("typed RemoteOperation required")
        entry = self._entries.get(operation.connector_id)
        if entry is None or not entry[2] or (operation.resource, operation.action) not in entry[1]:
            self.audit.append({"result": "denied", "operation": operation})
            raise RemoteDenied("remote operation is not explicitly enabled")
        self.audit.append({"result": "allowed", "operation": operation})
        return entry[0].execute(operation)
