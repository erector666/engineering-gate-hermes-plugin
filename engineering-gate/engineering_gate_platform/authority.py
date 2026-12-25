"""Explicit platform interfaces for the shared governance authority.

The governance state machines, policy, approvals, review, verification,
budgets and audit remain in the portable core.  Platform implementations own
only identity, protected filesystem, locking and IPC transport mechanics.
"""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable


@dataclass(frozen=True)
class PlatformIdentity:
    uid: int | None
    gid: int | None
    sid: str | None = None
    name: str | None = None
    is_service: bool = False


@runtime_checkable
class AuthorityPlatform(Protocol):
    name: str

    def current_identity(self) -> PlatformIdentity: ...
    def configured_service_identity(self, service: str) -> PlatformIdentity: ...
    def require_service_identity(self, service: str) -> PlatformIdentity: ...
    def ensure_private_dir(self, path: Path, *, identity: PlatformIdentity, mode: int) -> None: ...
    def validate_private_dir(self, path: Path, *, identity: PlatformIdentity, mode: int) -> None: ...
    def validate_private_file(self, path: Path, *, identity: PlatformIdentity, mode: int) -> None: ...
    def create_private_file(self, path: Path, data: bytes, *, identity: PlatformIdentity, mode: int) -> None: ...
    def replace_private_file(self, path: Path, data: bytes, *, identity: PlatformIdentity, mode: int) -> None: ...
    def acquire_lock(self, path: Path, *, identity: PlatformIdentity) -> object: ...
    def release_lock(self, handle: object) -> None: ...
    def listen(self, endpoint: str, *, allowed_identities: tuple[PlatformIdentity, ...]): ...
    def connect(self, endpoint: str, *, timeout: float = 5.0): ...


class PlatformUnavailable(RuntimeError):
    pass
