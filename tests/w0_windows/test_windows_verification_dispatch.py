import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import sys
import tempfile
import uuid

import pytest

pytestmark = pytest.mark.skipif(os.name != "nt", reason="native Windows only")


def _proof_helpers():
    repo = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location("w3proof", repo / "scripts" / "windows_w3_verification_proof.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return repo, module


def test_windows_verification_dispatch_runs_real_worker():
    from engineering_gate_daemon.paths import DaemonPaths
    from engineering_gate_platform.windows import WindowsAuthorityPlatform
    from engineering_gate_windows_verification.adapters import selectors
    from engineering_gate_windows_verification.manifest import build_manifest

    repo, w3 = _proof_helpers()
    code_root = repo / "engineering-gate"
    if str(code_root) not in sys.path:
        sys.path.insert(0, str(code_root))
    kernel, adv, userenv, wt = w3.win()
    profile_name = "EG.W4.Verify." + uuid.uuid4().hex
    profile_ptr, verifier_sid = w3.appcontainer(userenv, adv, kernel, wt, profile_name)
    root = Path(tempfile.mkdtemp(prefix="eg-w4-verify-"))
    try:
        runtime = root / "runtime"
        code = root / "code" / "engineering-gate"
        workspace = root / "workspace"
        state = root / "state"
        shutil.copytree(Path(sys.base_prefix), runtime, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        code.parent.mkdir(parents=True)
        shutil.copytree(code_root, code, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (workspace / "tests").mkdir(parents=True)
        (workspace / "tests" / "__init__.py").write_text("", encoding="utf-8")
        (workspace / "tests" / "test_acceptance.py").write_text(
            "import unittest\nclass AcceptanceTests(unittest.TestCase):\n"
            "    def test_acceptance_ok(self):\n        self.assertEqual(1 + 1, 2)\n",
            encoding="utf-8")
        state.mkdir()
        controller = WindowsAuthorityPlatform().current_identity().sid
        grants = [(controller, "F"), (w3.SYSTEM, "F"), (verifier_sid, "RX")]
        w3.acl(root, grants)
        w3.acl(runtime, grants, recursive=True)
        w3.acl(code, grants, recursive=True)
        os.environ["EG_VERIFIER_SID"] = verifier_sid
        os.environ["EG_VERIFIER_RUNTIME"] = str(runtime)
        os.environ["EG_VERIFIER_CODE"] = str(code)
        platform = WindowsAuthorityPlatform(expected_verifier_sid=verifier_sid)
        paths = DaemonPaths(data_dir=state)
        snapshot = platform.create_verification_snapshot(paths, workspace)
        test_file = "tests/test_acceptance.py"
        argv = [str(runtime / "python.exe"), "-m", "unittest", "-v",
                "tests.test_acceptance.AcceptanceTests.test_acceptance_ok"]
        test = {
            "test_id": "test-1", "criterion_ids": ["c1"], "argv": argv,
            "timeout_seconds": 20, "output_cap_bytes": 65536,
            "test_file_digests": [[test_file, hashlib.sha256((workspace / test_file).read_bytes()).hexdigest()]],
            "adapter": "python-unittest", "required_test_ids": list(selectors(argv)),
        }
        manifest = build_manifest(task_id="task", plan_revision=1, plan_digest="a" * 64,
                                  snapshot=snapshot, acceptance_criteria=[["c1", "acceptance"]],
                                  required_tests=[test])
        report = platform.dispatch_verification(paths, manifest, snapshot["path"],
                                                paths.runtime / "result.json", timeout=60)
        assert report["accepted"] is True
        assert report["criteria"] == {"c1": True}
        assert report["observations"][0]["exit_code"] == 0
        assert report["reason"] == "accepted"
    finally:
        shutil.rmtree(root, ignore_errors=True)
        try:
            userenv.DeleteAppContainerProfile(profile_name)
        except Exception:
            pass
