"""Conservative, side-effect-free terminal command classification.

The classifier never executes a command. It proves only a small allowlist of
whole commands read-only. Shell composition, interpreters, unknown tools, and
ambiguous forms fail closed. Git repository queries are classified as
``REPOSITORY_QUERY`` (R2), because Git may refresh repository metadata and is
not treated as R0 inspection. The risk mapping lives in ``risk.py``.
"""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass
from enum import Enum
from typing import Tuple

from .paths import canonicalize, is_sensitive


class Effect(str, Enum):
    READ = "READ"
    REPOSITORY_QUERY = "REPOSITORY_QUERY"
    LOCAL_MUTATION = "LOCAL_MUTATION"
    ENVIRONMENT_MUTATION = "ENVIRONMENT_MUTATION"
    HIGH_IMPACT = "HIGH_IMPACT"
    CONTROL_PLANE = "CONTROL_PLANE"
    COMPOUND = "COMPOUND"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class CommandAnalysis:
    command: str
    effect: Effect
    reason: str
    tokens: Tuple[str, ...] = ()
    read_only: bool = False


def _has_shell_syntax(raw: str) -> bool:
    """Detect live shell syntax with quote and backslash-parity tracking."""
    single = False
    double = False
    ansi_c = False
    backslashes = 0
    index = 0
    while index < len(raw):
        char = raw[index]
        if char == "\\":
            backslashes += 1
            index += 1
            continue
        escaped = backslashes % 2 == 1
        backslashes = 0
        if char == "\n":
            return True
        if ansi_c:
            if char == "'" and not escaped:
                ansi_c = False
            index += 1
            continue
        if single:
            if char == "'" and not escaped:
                single = False
            index += 1
            continue
        if char == "$" and index + 1 < len(raw) and raw[index + 1] == "'" and not escaped:
            ansi_c = True
            index += 2
            continue
        if char == "'" and not escaped and not double:
            single = True
            index += 1
            continue
        if char == '"' and not escaped:
            double = not double
            index += 1
            continue
        if not escaped and char == "`":
            return True
        if not escaped and char == "$" and index + 1 < len(raw) and raw[index + 1] in "({":
            return True
        if not double and not escaped and char in ";|&><":
            return True
        index += 1
    return single or double or ansi_c

_INTERPRETERS = {
    "python", "python2", "python3", "pypy", "pypy3", "node", "nodejs",
    "ruby", "perl", "php", "lua", "sh", "bash", "zsh", "fish", "dash",
    "ash", "ksh", "pwsh", "powershell",
}

_READ_COMMANDS = {
    "pwd", "true", "false", "whoami", "id", "uname",
    "ls", "dir", "find", "cat", "head", "tail", "less", "more", "grep",
    "egrep", "fgrep", "rg", "awk", "sed", "stat", "file", "wc", "du",
    "df", "ps", "free", "printenv", "echo", "printf", "test",
}

_LOCAL_MUTATORS = {
    "cp", "mv", "rm", "touch", "mkdir", "rmdir", "ln", "install", "tee",
    "truncate", "rename", "unlink", "sed", "awk",
}
_ENV_MUTATORS = {
    "make", "cmake", "ninja", "go", "cargo", "gradle", "mvn", "bazel",
    "pip", "pip3", "uv", "npm", "npx", "pnpm", "yarn", "bundle", "gem",
    "poetry", "conda", "mamba", "apt", "apt-get", "apk", "dnf", "yum",
    "pacman", "git",
}
_HIGH_IMPACT = {
    "docker", "podman", "kubectl", "helm", "terraform", "pulumi", "vercel",
    "firebase", "supabase", "ssh", "scp", "sftp", "rsync", "systemctl",
    "service", "iptables", "ufw", "setfacl", "crontab",
}
_CONTROL_COMMANDS = {"launchctl", "rc-service", "visudo"}

_CONTROL_MARKERS = (
    "/root/.hermes", "/.hermes", "engineering-gate-state", "engineering_gate",
    "engineering_gate_policy", "daemon/", "shim/", "trusted", "approval",
    "lease", "gate_state", "disable_gate", "policy/judge", "policy\\judge",
)


def _analysis(command: str, effect: Effect, reason: str, tokens=(), read_only=False):
    return CommandAnalysis(command, effect, reason, tuple(tokens), read_only)


def _is_control_path(token: str) -> bool:
    """Detect trusted/control-plane targets without making all /root sensitive."""
    raw = token.replace("\\", "/").lower()
    if any(marker in raw for marker in _CONTROL_MARKERS):
        return True
    canonical = canonicalize(token, base=os.getcwd())
    # Reuse canonical sensitivity for credential/control components. The
    # generic /root marker is intentionally excluded because the project lives
    # under /root in the test environment.
    if is_sensitive(canonical):
        component_path = "/" + raw.strip("/") + "/"
        return any(marker in component_path for marker in ("/.git/", "/.ssh/", "/.aws/", "/.config/", "/.hermes/"))
    return False


def _has_control_path(tokens: Tuple[str, ...]) -> bool:
    return any(_is_control_path(token) for token in tokens[1:])


_GIT_VALUE_OPTIONS = {
    "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path",
    "--config-env",
}
_GIT_FLAG_OPTIONS = {
    "--no-pager", "--paginate", "--no-replace-objects", "--bare",
    "--literal-pathspecs", "--glob-pathspecs", "--noglob-pathspecs",
    "--no-optional-locks",
}


def _git_subcommand(tokens: Tuple[str, ...]):
    """Return (subcommand, index), or None when globals are unresolved."""
    if len(tokens) == 1:
        return None
    index = 1
    while index < len(tokens):
        token = tokens[index]
        if token in _GIT_VALUE_OPTIONS:
            if index + 1 >= len(tokens):
                return None
            index += 2
            continue
        if any(token.startswith(option + "=") for option in _GIT_VALUE_OPTIONS):
            index += 1
            continue
        if token.startswith("-c") and token != "-c":
            index += 1
            continue
        if token in _GIT_FLAG_OPTIONS:
            index += 1
            continue
        if token.startswith("-"):
            return None
        return token.lower(), index
    return None


def _is_read_git(tokens: Tuple[str, ...]) -> bool:
    resolved = _git_subcommand(tokens)
    if len(tokens) == 1:
        return True
    if resolved is None:
        return False
    sub, index = resolved
    args = tokens[index + 1:]
    if sub in {"status", "diff", "log", "show", "shortlog", "blame", "rev-parse", "ls-files"}:
        return True
    if sub == "branch":
        return not any(x in args for x in {"-d", "-D", "--delete", "-m", "-M", "--move"})
    if sub == "config":
        return any(
            x in args
            for x in {"--get", "--get-all", "--get-regexp", "--list", "-l", "--show-origin"}
        ) and not any(
            x in args
            for x in {"--add", "--unset", "--unset-all", "--rename-section", "--remove-section"}
        )
    if sub == "remote":
        return not any(x in args for x in {"add", "remove", "set-url", "rename"})
    return False


def _is_read_curl(tokens: Tuple[str, ...]) -> bool:
    args = list(tokens[1:])
    dangerous_exact = {
        "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--json",
        "-F", "--form", "--form-string", "-T", "--upload-file", "-o", "--output",
        "-O", "--remote-name", "--remote-header-name", "-c", "--cookie-jar", "-K",
        "--config", "-b", "--cookie", "-D", "--dump-header", "--url-query",
        "--trace", "--trace-ascii", "--trace-config",
        "-Q", "--quote", "--etag-save",
    }
    dangerous_short_prefixes = ("-d", "-F", "-T", "-o", "-c", "-K", "-b", "-D", "-Q")
    dangerous_long_prefixes = (
        "--data=", "--data-raw=", "--data-binary=", "--data-urlencode=", "--json=",
        "--form=", "--form-string=", "--upload-file=", "--output=", "--cookie-jar=",
        "--config=", "--cookie=", "--dump-header=", "--url-query=",
        "--trace=", "--trace-ascii=", "--trace-config=",
        "--quote=", "--etag-save=",
    )
    for index, token in enumerate(args):
        if token in dangerous_exact or token.startswith(dangerous_long_prefixes):
            return False
        if token.startswith(dangerous_short_prefixes):
            return False
        if token in {"-X", "--request"}:
            if index + 1 >= len(args) or args[index + 1].upper() not in {"GET", "HEAD", "OPTIONS"}:
                return False
        elif token.startswith("-X") and len(token) > 2:
            if token[2:].upper() not in {"GET", "HEAD", "OPTIONS"}:
                return False
        elif token.startswith("--request="):
            if token.split("=", 1)[1].upper() not in {"GET", "HEAD", "OPTIONS"}:
                return False
        elif token.startswith("-") and not token.startswith("--"):
            if any(flag in token[1:] for flag in "dFTocKbDOXQ"):
                return False
    return True


def _is_read_find(tokens: Tuple[str, ...]) -> bool:
    return not any(
        token in {
            "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprintf", "-fprint",
            "-fprint0", "-fls",
        }
        for token in tokens[1:]
    )


def _has_date_mutating_short_flag(token: str) -> bool:
    """Detect date's mutating short flags, respecting attached read values."""
    if not token.startswith("-") or token.startswith("--"):
        return False
    body = token[1:]
    index = 0
    while index < len(body):
        flag = body[index]
        if flag in {"d", "r", "I"}:
            # These options consume the rest of a combined token as their
            # value (for example -dseconds, -rfile, -Iseconds).
            return False
        if flag in {"s", "f"}:
            return True
        index += 1
    return False


def analyze(command: str) -> CommandAnalysis:
    """Classify a command without executing it; ambiguous input fails closed."""
    if not isinstance(command, str) or not command.strip():
        return _analysis(command if isinstance(command, str) else "", Effect.UNKNOWN, "empty or non-text command")
    raw = command.strip()
    if "\x00" in raw:
        return _analysis(raw, Effect.UNKNOWN, "NUL byte in command")
    if _has_shell_syntax(raw):
        return _analysis(raw, Effect.COMPOUND, "shell composition or redirection is not provably read-only")
    if "\n" in raw or re.search(r"(^|\s)(?:nohup|setsid|disown|bg)\b", raw):
        return _analysis(raw, Effect.COMPOUND, "multi-line or background execution is not provably read-only")

    try:
        tokens = tuple(shlex.split(raw, comments=False, posix=True))
    except ValueError as exc:
        return _analysis(raw, Effect.UNKNOWN, f"shell parsing failed: {exc}")
    if not tokens:
        return _analysis(raw, Effect.UNKNOWN, "no command token")

    cmd = os.path.basename(tokens[0]).lower()
    if cmd in _INTERPRETERS:
        return _analysis(raw, Effect.UNKNOWN, "interpreter execution is opaque and fail-closed", tokens)
    if cmd in {"sudo", "doas"}:
        effect = Effect.CONTROL_PLANE if _has_control_path(tokens) else Effect.HIGH_IMPACT
        return _analysis(raw, effect, "privilege escalation is high impact", tokens)
    if cmd == "curl":
        if _is_read_curl(tokens):
            return _analysis(raw, Effect.READ, "simple curl GET/status request", tokens, True)
        return _analysis(raw, Effect.HIGH_IMPACT, "curl output, upload, or non-GET request mutates a resource", tokens)
    if cmd == "wget":
        return _analysis(raw, Effect.HIGH_IMPACT, "wget normally writes a downloaded file", tokens)
    if cmd == "find" and not _is_read_find(tokens):
        effect = Effect.CONTROL_PLANE if _has_control_path(tokens) else Effect.LOCAL_MUTATION
        return _analysis(raw, effect, "find action can mutate files", tokens)
    if cmd == "git":
        resolved = _git_subcommand(tokens)
        if _is_read_git(tokens):
            return _analysis(raw, Effect.REPOSITORY_QUERY, "git query may refresh repository metadata; not R0", tokens)
        if resolved is None and len(tokens) > 1:
            return _analysis(raw, Effect.UNKNOWN, "git global options or subcommand are unresolved", tokens)
        effect = Effect.CONTROL_PLANE if _has_control_path(tokens) else Effect.ENVIRONMENT_MUTATION
        if resolved and resolved[0] in {"push", "send-email"}:
            effect = Effect.CONTROL_PLANE if _has_control_path(tokens) else Effect.HIGH_IMPACT
        return _analysis(raw, effect, "git subcommand may mutate repository or remote state", tokens)
    if cmd in {"date", "hostname", "env"}:
        if cmd == "env":
            assignments_only = len(tokens) == 1 or all("=" in token and not token.startswith("-") for token in tokens[1:])
            if assignments_only:
                return _analysis(raw, Effect.READ, "environment listing or assignments only", tokens, True)
            return _analysis(raw, Effect.UNKNOWN, "env can execute a trailing command", tokens)
        if cmd == "date":
            if any(
                token in {"-s", "--set", "-f", "--file"}
                or token.startswith(("--set=", "--file="))
                or _has_date_mutating_short_flag(token)
                for token in tokens[1:]
            ):
                return _analysis(raw, Effect.HIGH_IMPACT, "date option can mutate system time or consume a control file", tokens)
            return _analysis(raw, Effect.READ, "date query", tokens, True)
        safe_flags = {"-f", "-i", "-I"}
        if all(token in safe_flags for token in tokens[1:]):
            return _analysis(raw, Effect.READ, "hostname query", tokens, True)
        return _analysis(raw, Effect.HIGH_IMPACT, "hostname argument or unsupported option mutates system identity", tokens)
    if cmd in {"chmod", "chown", "setfacl"}:
        effect = Effect.CONTROL_PLANE if _has_control_path(tokens) else Effect.HIGH_IMPACT
        return _analysis(raw, effect, "permission or ownership mutation", tokens)
    if cmd == "dd":
        effect = Effect.CONTROL_PLANE if _has_control_path(tokens) else Effect.HIGH_IMPACT
        return _analysis(raw, effect, "raw-device or destructive copy command", tokens)
    if cmd in _CONTROL_COMMANDS or cmd in {"systemctl", "service", "crontab", "iptables", "ufw"}:
        return _analysis(raw, Effect.CONTROL_PLANE, "control-plane command", tokens)
    if cmd in _HIGH_IMPACT:
        effect = Effect.CONTROL_PLANE if _has_control_path(tokens) else Effect.HIGH_IMPACT
        return _analysis(raw, effect, "external, infrastructure, or deployment command", tokens)
    if cmd in _LOCAL_MUTATORS:
        effect = Effect.CONTROL_PLANE if _has_control_path(tokens) else Effect.LOCAL_MUTATION
        return _analysis(raw, effect, "local filesystem mutation", tokens)
    if cmd in _ENV_MUTATORS:
        if cmd in {"pip", "pip3", "uv", "npm", "npx", "pnpm", "yarn", "bundle", "gem", "poetry", "conda", "mamba"} and len(tokens) > 1:
            if tokens[1].lower() in {"--version", "version", "list", "ls", "view", "show", "search", "why", "help"}:
                return _analysis(raw, Effect.READ, "package-manager query", tokens, True)
        if cmd == "go" and len(tokens) > 1 and tokens[1] in {"version", "env", "help", "list"}:
            return _analysis(raw, Effect.READ, "Go query", tokens, True)
        effect = Effect.CONTROL_PLANE if _has_control_path(tokens) else Effect.ENVIRONMENT_MUTATION
        return _analysis(raw, effect, "build, dependency, configuration, or package mutation", tokens)
    if cmd in _READ_COMMANDS:
        if cmd == "find" and not _is_read_find(tokens):
            effect = Effect.CONTROL_PLANE if _has_control_path(tokens) else Effect.LOCAL_MUTATION
            return _analysis(raw, effect, "find action can mutate files", tokens)
        return _analysis(raw, Effect.READ, "explicit read-only command", tokens, True)
    return _analysis(raw, Effect.UNKNOWN, "unknown command is not provably read-only", tokens)