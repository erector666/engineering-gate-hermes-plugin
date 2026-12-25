import ast
import json
from pathlib import Path

REQUIRED = {"daemon", "gate-cli", "execution-worker", "verification-worker",
            "verification-supervisor", "reviewer-provider", "hermes-adapter", "claude-code-adapter"}
PROTOCOL = "1"
OPERATION_TYPES = {"authorized_file_write", "restricted_verification_command"}
EXPECTED_OPERATION_TYPES = {
    "daemon": [], "gate-cli": [], "execution-worker": ["authorized_file_write"],
    "verification-worker": ["restricted_verification_command"], "verification-supervisor": [],
    "reviewer-provider": [], "hermes-adapter": ["authorized_file_write"],
    "claude-code-adapter": ["authorized_file_write"],
}


def _version(value):
    try: return tuple(int(part) for part in value.split("."))
    except Exception as e: raise ValueError("invalid semantic version") from e


def _satisfies(version, expression):
    actual=_version(version)
    for clause in expression.split(","):
        clause=clause.strip()
        op=next((x for x in (">=","<=",">","<","==") if clause.startswith(x)),None)
        if op is None: raise ValueError("invalid compatibility range")
        target=_version(clause[len(op):])
        if not {">=":actual>=target,"<=":actual<=target,">":actual>target,"<":actual<target,"==":actual==target}[op]: return False
    return True


def _package_roots(directory):
    roots = []
    for candidate in ((Path(__file__).resolve().parents[2] / "engineering-gate"),
                      (Path(directory).resolve().parent.parent / "engineering-gate")):
        if candidate.is_dir() and candidate not in roots:
            roots.append(candidate)
    return roots


def _module_file(roots, module_name):
    parts = module_name.split(".")
    for root in roots:
        path = root.joinpath(*parts)
        if path.with_suffix(".py").is_file():
            return path.with_suffix(".py"), module_name
        init = path / "__init__.py"
        if init.is_file():
            return init, module_name
    return None, None


def _callable_attribute(roots, module_name, attribute, seen=None):
    """Validate entrypoints by source AST so platform-specific imports cannot break packaging."""
    seen = set() if seen is None else seen
    key = (module_name, attribute)
    if key in seen:
        return False
    seen.add(key)
    path, resolved_name = _module_file(roots, module_name)
    if path is None:
        return False
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError):
        return False
    current_package = resolved_name if path.name == "__init__.py" else resolved_name.rpartition(".")[0]
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == attribute:
            return True
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(target, ast.Name) and target.id == attribute for target in targets):
                return True
        if isinstance(node, ast.ImportFrom):
            target = node.module or ""
            if node.level:
                parts = current_package.split(".")
                keep = len(parts) - (node.level - 1)
                if keep < 1:
                    continue
                target = ".".join(parts[:keep] + ([target] if target else []))
            for alias in node.names:
                if (alias.asname or alias.name) == attribute:
                    if alias.name == "*":
                        continue
                    if _callable_attribute(roots, target, alias.name, seen):
                        return True
    return False


def _validate_entrypoint(directory, entrypoint):
    if type(entrypoint) is not str or entrypoint.count(":") != 1:
        raise ValueError("entrypoint must be module:attribute")
    module_name, attribute = entrypoint.split(":")
    if not module_name or not attribute or any(not part.isidentifier() for part in module_name.split(".")) or any(not part.isidentifier() for part in attribute.split(".")):
        raise ValueError("entrypoint must be module:attribute")
    roots = _package_roots(directory)
    if not roots:
        raise ValueError("entrypoint package root unavailable")
    if not _callable_attribute(roots, module_name, attribute.split(".")[0]):
        raise ValueError(f"entrypoint cannot be resolved to a callable: {entrypoint}")

def load_manifests(directory):
    directory = Path(directory)
    found = {}
    for path in sorted(directory.glob("*.json")):
        try:
            item = json.loads(path.read_text())
            name = item["component"]
            if name in found: raise ValueError("duplicate component")
            if not all(item.get(k) for k in ("version", "protocol_versions", "entrypoint", "python", "dependencies", "compatibility", "capabilities")):
                raise ValueError("manifest missing required fields")
            entrypoint = item["entrypoint"]
            _validate_entrypoint(directory, entrypoint)
            if PROTOCOL not in item["protocol_versions"] or item["compatibility"].get("daemon_protocol") != PROTOCOL:
                raise ValueError("incompatible protocol")
            if item["capabilities"].get("model_escalation") not in ("supported", "unsupported") or item["capabilities"].get("inference_cancellation") not in ("supported", "unsupported"):
                raise ValueError("invalid capability claim")
            operations = item["capabilities"].get("supported_operation_types")
            if type(operations) is not list or len(set(operations)) != len(operations) or any(op not in OPERATION_TYPES for op in operations): raise ValueError("invalid supported operation types")
            if operations != EXPECTED_OPERATION_TYPES.get(name): raise ValueError("unsupported operation type claim for component")
            surfaces = item["capabilities"].get("mutation_surfaces")
            if not isinstance(surfaces, list) or any(s not in {"write_file", "gate_write_file", "remote_api", "mcp", "database", "deployment"} for s in surfaces): raise ValueError("unknown mutation surface")
            if set(operations) & set(surfaces): raise ValueError("operation types conflict with mutation surfaces")
            unsupported=item["capabilities"].get("unsupported_surfaces")
            if not isinstance(unsupported,list) or set(surfaces)&set(unsupported): raise ValueError("supported and unsupported mutation claims conflict")
            if not isinstance(item["capabilities"].get("human_approval_channels"),list): raise ValueError("invalid human approval channel declaration")
            if type(item["capabilities"].get("inference_cancellation")) is not str: raise ValueError("invalid inference cancellation declaration")
            if name in {"hermes-adapter","claude-code-adapter"}:
                intervention=item["capabilities"].get("intervention")
                if type(intervention) is not dict or set(intervention) != {"native_kinds","fallback_command","display_fields"}:
                    raise ValueError("invalid intervention capability declaration")
                native=intervention["native_kinds"]
                if type(native) is not list or len(set(native)) != len(native) or any(k not in {"approval","clarification","blocked"} for k in native):
                    raise ValueError("invalid intervention native kinds")
                fields=intervention["display_fields"]
                if type(fields) is not list or len(set(fields)) != len(fields) or any(field not in {"task_id","plan_revision","plan_digest","request_id","expires_at"} for field in fields):
                    raise ValueError("invalid intervention display fields")
                if type(intervention["fallback_command"]) is not bool:
                    raise ValueError("invalid intervention fallback declaration")
                if name == "hermes-adapter" and native != []:
                    raise ValueError("Hermes adapter intervention claim is unsupported")
                if name == "claude-code-adapter" and native != []:
                    raise ValueError("Claude Code adapter intervention claim is unsupported")
            if name == "hermes-adapter" and surfaces != ["gate_write_file"]: raise ValueError("Hermes adapter mutation claim is unsupported")
            if name in {"execution-worker", "verification-worker"} and surfaces != []: raise ValueError("worker mutation claim is unsupported")
            if name == "hermes-adapter" and item["capabilities"]["human_approval_channels"] != ["trusted_daemon_cli_fallback"]: raise ValueError("Hermes adapter approval support is missing")
            if name == "claude-code-adapter" and surfaces != ["write_file"]: raise ValueError("Claude Code adapter mutation claim is unsupported")
            if name == "claude-code-adapter" and item["capabilities"]["model_escalation"] != "unsupported": raise ValueError("Claude Code adapter escalation claim is unsupported")
            found[name] = item
        except Exception as e:
            raise ValueError(f"invalid component manifest {path.name}: {e}") from e
    missing = REQUIRED - found.keys()
    if missing: raise ValueError("missing component manifests: " + ", ".join(sorted(missing)))
    unknown = found.keys() - REQUIRED
    if unknown: raise ValueError("unknown component manifests: " + ", ".join(sorted(unknown)))
    daemon_version=found["daemon"]["version"]
    for name,item in found.items():
        compat=item["compatibility"]
        if not _satisfies(daemon_version,compat.get("daemon_version","")):
            raise ValueError(f"{name} is incompatible with daemon {daemon_version}")
    return found
