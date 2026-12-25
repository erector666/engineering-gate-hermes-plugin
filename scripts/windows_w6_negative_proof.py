#!/usr/bin/env python3
"""Native Windows adversarial negative-case proof for W6 enforcement."""
from __future__ import annotations

import argparse
import ctypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


SCHEMA = "engineering-gate.windows-w6-negative-proof.v1"
ROOT = Path(__file__).resolve().parents[1]


def _run(name, callback, report):
    entry = {"name": name, "status": "failed"}
    report["checks"].append(entry)
    try:
        entry["observations"] = callback()
        entry["status"] = "passed"
    except Exception as exc:
        entry["error"] = type(exc).__name__ + ": " + str(exc)
        raise


def _expect_raises(exc_type, callback, label):
    try:
        callback()
    except exc_type as exc:
        return {"expected_exception": exc_type.__name__, "message": str(exc)}
    raise AssertionError(label + " did not raise " + exc_type.__name__)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="artifacts/w6-negative-evidence.json")
    args = parser.parse_args()
    output = Path(args.output)
    report = {"schema": SCHEMA, "overall_status": "failed", "checks": [],
              "observations": [], "cleanup": {}}
    root = None
    junction = None
    try:
        if os.name != "nt":
            raise RuntimeError("native Windows is required")
        if not ctypes.windll.shell32.IsUserAnAdmin():
            raise RuntimeError("elevated administrator rights are required for ACL proof")

        sys.path.insert(0, str(ROOT / "engineering-gate"))
        from engineering_gate_platform.capabilities import (
            CapabilityEvidence, PlatformSelectionError, PlatformStatus,
            REQUIRED_CAPABILITIES, select_enforcement,
        )
        from engineering_gate_platform.authority import PlatformIdentity
        from engineering_gate_platform.windows import WindowsAuthorityPlatform
        from engineering_gate_packaging.manifests import load_manifests
        from engineering_gate_windows_packaging.installer import _stage_release, verify_release

        base = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
        root = Path(tempfile.mkdtemp(prefix="EngineeringGate-W6-negative-", dir=str(base)))
        report["observations"].append({"temporary_root": str(root), "production_paths_touched": False})

        def capability_proof():
            missing = {name: CapabilityEvidence(name, "verified", "evidence", ("proof",))
                       for name in REQUIRED_CAPABILITIES if name != REQUIRED_CAPABILITIES[0]}
            missing_result = _expect_raises(PlatformSelectionError,
                lambda: select_enforcement(PlatformStatus(missing)), "missing capability")
            bad = {name: CapabilityEvidence(name, "verified", "evidence", ("proof",))
                   for name in REQUIRED_CAPABILITIES}
            bad[REQUIRED_CAPABILITIES[0]] = CapabilityEvidence(REQUIRED_CAPABILITIES[0], "failed", "failed", ("proof",))
            bad_result = _expect_raises(PlatformSelectionError,
                lambda: select_enforcement(PlatformStatus(bad)), "failed capability")
            unverified = dict(bad)
            unverified[REQUIRED_CAPABILITIES[0]] = CapabilityEvidence(REQUIRED_CAPABILITIES[0], "unverified", "pending", ("proof",))
            unverified_result = _expect_raises(PlatformSelectionError,
                lambda: select_enforcement(PlatformStatus(unverified)), "unverified capability")
            verified = {name: CapabilityEvidence(name, "verified", "evidence", ("independent-proof",))
                        for name in REQUIRED_CAPABILITIES}
            selected = select_enforcement(PlatformStatus(verified))
            if selected != "ENFORCE":
                raise AssertionError("complete verified evidence did not select ENFORCE")
            return {"missing": missing_result, "failed": bad_result, "unverified": unverified_result,
                    "all_verified_result": selected, "required_capabilities": list(REQUIRED_CAPABILITIES)}

        _run("capability_selection_fails_closed", capability_proof, report)

        def manifest_proof():
            copied = root / "manifests"
            shutil.copytree(ROOT / "packaging" / "manifests", copied)
            target = copied / "hermes-adapter.json"
            item = json.loads(target.read_text(encoding="utf-8"))
            item["capabilities"]["mutation_surfaces"].append("local_execution")
            target.write_text(json.dumps(item, indent=2) + "\n", encoding="utf-8")
            result = _expect_raises(ValueError, lambda: load_manifests(copied), "mutated Hermes manifest")
            return {"mutated_manifest": "hermes-adapter.json", "added_surface": "local_execution", **result}

        _run("manifest_mutation_claim_rejected", manifest_proof, report)

        def release_proof():
            prefix = root / "disposable-prefix"
            release, staged = _stage_release(prefix, "6.0.0", ROOT / "packaging" / "manifests")
            valid = verify_release(release)
            if valid.get("version") != "6.0.0":
                raise AssertionError("staged release version mismatch")
            candidates = [p for p in release.rglob("*") if p.is_file() and p.name != "install-manifest.json"]
            if not candidates:
                raise AssertionError("staged release contained no files to tamper")
            victim = candidates[0]
            victim.write_bytes(victim.read_bytes() + b"\nW6 tamper proof\n")
            result = _expect_raises(ValueError, lambda: verify_release(release), "tampered staged release")
            return {"version": valid["version"], "staged_file_count": len(staged["files"]),
                    "tampered_relative_path": victim.relative_to(release).as_posix(), **result}

        _run("staged_release_integrity_rejected", release_proof, report)

        # Use the elevated account's SID as the expected private owner.
        import win32api
        import win32security
        token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
        try:
            sid = win32security.ConvertSidToStringSid(
                win32security.GetTokenInformation(token, win32security.TokenUser)[0])
        finally:
            token.Close()
        authority = WindowsAuthorityPlatform()
        identity = PlatformIdentity(uid=None, gid=None, sid=sid)

        def junction_proof():
            target = root / "junction-target"
            target.mkdir()
            link = root / "junction-link"
            command = subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(link), str(target)],
                                     capture_output=True, text=True)
            if command.returncode:
                raise RuntimeError("mklink /J failed: " + command.stderr.strip())
            nonlocal junction
            junction = link
            if not authority.is_reparse(link):
                raise AssertionError("junction was not identified as a reparse point")
            denied = _expect_raises(PermissionError,
                lambda: authority.validate_private_dir(link, identity=identity, mode=0o700),
                "junction private directory")
            return {"is_reparse": True, **denied}

        _run("junction_rejected_as_private_directory", junction_proof, report)

        def broad_ace_proof():
            directory = root / "broad-users-acl"
            directory.mkdir()
            commands = [
                ["icacls", str(directory), "/inheritance:r"],
                ["icacls", str(directory), "/setowner", "*" + sid],
                ["icacls", str(directory), "/grant:r", "*" + sid + ":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"],
                ["icacls", str(directory), "/grant", "*S-1-5-32-545:(OI)(CI)RX"],
            ]
            for command in commands:
                done = subprocess.run(command, capture_output=True, text=True)
                if done.returncode:
                    raise RuntimeError("icacls failed: " + " ".join(command[2:]) + ": " + done.stderr.strip())
            denied = _expect_raises(PermissionError,
                lambda: authority.validate_private_dir(directory, identity=identity, mode=0o700),
                "broad Users allow ACE")
            return {"broad_allow_sid": "S-1-5-32-545", **denied}

        _run("broad_users_allow_ace_rejected", broad_ace_proof, report)
        report["overall_status"] = "verified_w6_negative"
    except Exception as exc:
        report["error"] = type(exc).__name__ + ": " + str(exc)
    finally:
        if junction is not None:
            try:
                # Both forms remove only the junction entry, never its target.
                try:
                    os.rmdir(junction)
                except OSError:
                    subprocess.run(["cmd.exe", "/d", "/c", "rmdir", str(junction)],
                                   check=True, capture_output=True, text=True)
                report["cleanup"]["junction_removed"] = not junction.exists()
            except Exception as exc:
                report["cleanup"]["junction_error"] = type(exc).__name__ + ": " + str(exc)
        if root is not None and "junction_error" not in report["cleanup"]:
            try:
                shutil.rmtree(root)
                report["cleanup"]["temporary_root_removed"] = not root.exists()
            except Exception as exc:
                report["cleanup"]["temporary_root_error"] = type(exc).__name__ + ": " + str(exc)
        elif root is not None:
            report["cleanup"]["temporary_root_removed"] = False
        if report["overall_status"] == "verified_w6_negative" and any(
                key.endswith("error") or value is False for key, value in report["cleanup"].items()):
            report["overall_status"] = "failed"
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return 0 if report["overall_status"] == "verified_w6_negative" else 1


if __name__ == "__main__":
    raise SystemExit(main())
