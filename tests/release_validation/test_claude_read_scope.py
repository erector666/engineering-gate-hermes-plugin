import os
import pwd
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "engineering-gate"))

from adapters.claude_code.hooks import decide_pre_tool


def test_read_is_scoped_to_configured_root_and_hides_credentials(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    (workspace / "src").mkdir(parents=True)
    (workspace / "src" / "allowed.py").write_text("print('ok')\n", encoding="utf-8")
    (workspace / ".env").write_text("TOKEN=secret\n", encoding="utf-8")
    (workspace / "secrets").mkdir()
    (workspace / "secrets" / "token.txt").write_text("secret\n", encoding="utf-8")
    (workspace / "deploy.key").write_text("private key\n", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("outside\n", encoding="utf-8")
    (workspace / "link.txt").symlink_to(outside)
    monkeypatch.setenv("ENGINEERING_GATE_READ_ROOT", str(workspace))
    assert decide_pre_tool("Read", {"file_path": "src/allowed.py"}) is None
    for path in (".env", "secrets/token.txt", "deploy.key", "link.txt", str(outside)):
        assert decide_pre_tool("Read", {"file_path": path}) is not None, path
    assert decide_pre_tool("Read", {"file_path": "src/allowed.py", "offset": 1}) is not None


def _drop_to(uid, gid, groups=()):
    def run():
        os.setgroups(list(groups))
        os.setgid(gid)
        os.setuid(uid)
    return run


@pytest.mark.skipif(os.geteuid() != 0, reason="OS credential test requires root")
def test_builder_uid_cannot_read_governance_credentials(tmp_path):
    from engineering_gate_daemon.paths import DaemonPaths
    from engineering_gate_daemon.provision import provision, provision_reviewer_identity

    service = pwd.getpwnam("engineering-gate")
    reviewer = pwd.getpwnam("engineering-gate-reviewer")
    nobody = pwd.getpwnam("nobody")
    provision_reviewer_identity()
    paths = DaemonPaths(tmp_path / "data")
    provision(paths, approver_uids=[0], builder_uids=[nobody.pw_uid], policy_version="cred-test")
    reviewer_dir = tmp_path / "reviewer"
    reviewer_dir.mkdir(mode=0o710)
    os.chown(reviewer_dir, reviewer.pw_uid, service.pw_gid)
    os.chmod(reviewer_dir, 0o710)
    reviewer_key = reviewer_dir / "reviewer.key"
    reviewer_key.write_text("synthetic reviewer credential", encoding="utf-8")
    os.chown(reviewer_key, reviewer.pw_uid, reviewer.pw_gid)
    os.chmod(reviewer_key, 0o600)
    paths.reviewer_config.write_text("{}", encoding="utf-8")
    os.chown(paths.reviewer_config, service.pw_uid, service.pw_gid)
    os.chmod(paths.reviewer_config, 0o600)
    for secret in (paths.daemon_private_key, paths.reviewer_config, reviewer_key, paths.state):
        if not secret.exists():
            secret.write_text("synthetic credential", encoding="utf-8")
            os.chmod(secret, 0o600)
        code = "import sys; open(sys.argv[1], 'rb').read()"
        proc = subprocess.run(["/usr/bin/python3", "-c", code, str(secret)],
                              preexec_fn=_drop_to(nobody.pw_uid, nobody.pw_gid), capture_output=True, text=True, timeout=10)
        assert proc.returncode != 0, (secret, proc.stdout, proc.stderr)
        assert "PermissionError" in proc.stderr or "Permission denied" in proc.stderr, proc.stderr
