"""Canonical-path security (containment, symlinks, sensitivity).

The v4 plugin allowed writes by file *extension* (``.md``, ``.json``, …) and by
a naive ``startswith`` prefix check. Both are bypassable: an extension says
nothing about where a file lives, and ``/root/proj2/…`` "starts with"
``/root/proj``. This module replaces both with:

  * ``canonicalize`` — expanduser + abspath + realpath + normpath, so ``..``,
    ``~`` and *symlinks* are resolved before any containment decision;
  * ``is_within`` — separator-aware containment (no sibling-prefix confusion);
  * ``safe_join`` — join a relative path onto a root and return the canonical
    path only if it stays inside the root, else ``None`` (fail closed);
  * ``is_sensitive`` — flag system/config/credential paths that must never be
    written regardless of containment.

There is deliberately **no extension exemption**: a ``.md`` or ``.json`` file
is no safer than a ``.py`` file — only its canonical location matters.

Standard library only.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional

# Directories that are sensitive regardless of the file inside them.
_SENSITIVE_DIRS = (
    "/etc",
    "/usr",
    "/var",
    "/boot",
    "/proc",
    "/sys",
    "/dev",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/opt",
    "/root",
    "/home",
    "/tmp",  # world-writable; never a safe *controlled* write target
)

# Subdirectory *markers* (matched as path components) that are sensitive
# wherever they appear inside a path.
_SENSITIVE_COMPONENTS = (
    ".git",
    ".ssh",
    ".aws",
    ".gnupg",
    ".config",
    ".hermes",
    ".cache",
    ".m2",
    ".npm",
    ".pip",
)

# Filenames (basename or suffix) that indicate credentials / configuration.
_SENSITIVE_FILENAMES = (
    ".env",
    ".netrc",
    ".git-credentials",
    ".gitconfig",
    ".npmrc",
    ".pypirc",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".zshrc",
    "id_rsa",
    "id_ed25519",
    "id_dsa",
    "id_ecdsa",
    "authorized_keys",
    "known_hosts",
    "credentials",
    "secrets",
    "secret",
    "password",
    "passwd",
    "shadow",
    "token",
    "service-account",
)

# Filename suffixes that identify keys/certs/secrets.
_SENSITIVE_SUFFIXES = (
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".crt",
    ".cer",
)

# Basenames that are configuration files (extension is *not* a safety signal).
_CONFIG_NAMES = ("config", "settings", "manifest")

_CONFIG_SUFFIXES = (".ini", ".cfg", ".conf", ".config", ".toml")


def canonicalize(path: str, base: Optional[str] = None) -> str:
    """Return the canonical absolute path for ``path``.

    Resolution order: ``expanduser`` → join onto ``base`` if relative →
    ``abspath`` → ``realpath`` (resolves symlinks) → ``normpath``. The result
    is suitable for separator-aware containment checks.
    """
    if not isinstance(path, str) or not path:
        return ""
    p = os.path.expanduser(path)
    if not os.path.isabs(p) and base:
        p = os.path.join(base, p)
    p = os.path.abspath(p)
    p = os.path.realpath(p)
    return os.path.normpath(p)


def is_within(path: str, root: str) -> bool:
    """True iff canonical ``path`` is ``root`` or strictly inside it.

    Uses a separator-aware prefix check so ``/root/proj2`` is not considered
    inside ``/root/proj`` (sibling-prefix confusion is rejected).
    """
    cpath = canonicalize(path)
    croot = canonicalize(root)
    if not cpath or not croot:
        return False
    return cpath == croot or cpath.startswith(croot + os.sep)


def safe_join(root: str, relpath: str) -> Optional[str]:
    """Join ``relpath`` onto ``root`` and return the canonical path only if it
    remains inside ``root``; otherwise return ``None`` (fail closed).

    This is the containment primitive used before any write.
    """
    joined = os.path.join(root, relpath) if relpath else root
    canonical = canonicalize(joined)
    if is_within(canonical, root):
        return canonical
    return None


def _basename(path: str) -> str:
    return os.path.basename(path.rstrip(os.sep))


def is_sensitive(path: str) -> bool:
    """True iff the canonical path is a system/config/credential location.

    Matches sensitive directories, sensitive path components, credential
    filenames, key/cert suffixes, and configuration file names. The file
    extension is never used to decide sensitivity (and never confers safety).
    """
    cpath = canonicalize(path)
    if not cpath:
        return False
    lowered = cpath.lower()
    base = _basename(lowered)

    for d in _SENSITIVE_DIRS:
        if lowered == d or lowered.startswith(d + os.sep):
            return True

    components = [c.lower() for c in cpath.split(os.sep) if c]
    for comp in components:
        if comp in _SENSITIVE_COMPONENTS:
            return True

    for name in _SENSITIVE_FILENAMES:
        if base == name:
            return True

    for suffix in _SENSITIVE_SUFFIXES:
        if base.endswith(suffix):
            return True

    stem, ext = os.path.splitext(base)
    if stem in _CONFIG_NAMES:
        return True
    if ext in _CONFIG_SUFFIXES:
        return True
    # ".env"-style files with any suffix, e.g. ".env.production".
    if base.startswith(".env"):
        return True

    return False


@dataclass
class PathAssessment:
    """Result of assessing a write path against a project root."""

    original: str
    canonical: str
    root: str
    contained: bool
    sensitive: bool
    symlink_traversed: bool
    reason: str = ""


def assess_path(path: str, root: str) -> PathAssessment:
    """Assess ``path`` against ``root`` and return a structured result.

    ``contained`` requires the canonical path (symlinks resolved) to sit
    inside the canonical root. ``sensitive`` is computed independently on the
    canonical path. ``symlink_traversed`` is True when realpath resolution
    changed the path — a signal that a symlink was involved and the apparent
    location differs from the physical one.
    """
    original = path or ""
    expanded = os.path.abspath(os.path.expanduser(original)) if original else ""
    canonical = canonicalize(original, base=root)
    croot = canonicalize(root)

    contained = bool(canonical and croot and (canonical == croot or canonical.startswith(croot + os.sep)))
    sensitive = is_sensitive(canonical) if canonical else False
    symlink_traversed = bool(expanded and canonical and os.path.normpath(expanded) != canonical)

    reason = ""
    if not original:
        reason = "empty path"
    elif not contained and sensitive:
        reason = "path escapes project root and is sensitive"
    elif not contained:
        reason = "path escapes project root"
    elif sensitive:
        reason = "path is sensitive (config/credential/system)"
    else:
        reason = "path is contained and non-sensitive"

    return PathAssessment(
        original=original,
        canonical=canonical,
        root=croot,
        contained=contained,
        sensitive=sensitive,
        symlink_traversed=symlink_traversed,
        reason=reason,
    )
