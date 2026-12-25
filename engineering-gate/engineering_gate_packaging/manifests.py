import json
from pathlib import Path

REQUIRED = {"daemon", "gate-cli", "execution-worker", "verification-worker",
            "verification-supervisor", "reviewer-provider", "hermes-adapter", "claude-code-adapter"}
PROTOCOL = "1"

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
            if PROTOCOL not in item["protocol_versions"] or item["compatibility"].get("daemon_protocol") != PROTOCOL:
                raise ValueError("incompatible protocol")
            if item["capabilities"].get("model_escalation") not in ("supported", "unsupported") or item["capabilities"].get("inference_cancellation") not in ("supported", "unsupported"):
                raise ValueError("invalid capability claim")
            surfaces = item["capabilities"].get("mutation_surfaces")
            if not isinstance(surfaces, list) or any(s not in {"write_file", "gate_write_file", "local_execution", "remote_api", "mcp", "database", "deployment"} for s in surfaces): raise ValueError("unknown mutation surface")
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
