from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SETUP = REPO / "setup.sh"


def command(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, cwd=REPO, env=env, text=True, capture_output=True, check=False)


@pytest.fixture
def installed_home(tmp_path: Path):
    if shutil.which("go") is None:
        pytest.skip("Go toolchain unavailable")
    target = tmp_path / "hermes"
    result = command("bash", str(SETUP), "--hermes-home", str(target), "--repo-root", str(REPO))
    assert result.returncode == 0, result.stdout + result.stderr
    yield target
    service = target / "bin" / "engineering_gate_service.sh"
    if service.exists():
        env = {**os.environ, "HERMES_HOME": str(target)}
        subprocess.run([str(service), "stop"], cwd=REPO, env=env, text=True, capture_output=True, check=False)


def test_service_start_status_doctor_ping_stop(installed_home: Path) -> None:
    env = {**os.environ, "HERMES_HOME": str(installed_home)}
    service = installed_home / "bin" / "engineering_gate_service.sh"
    doctor = installed_home / "bin" / "gate_doctor.py"
    socket_path = installed_home / "run" / "engineering-gate.sock"

    missing = command("python3", str(doctor), "--hermes-home", str(installed_home), "--repo-root", str(REPO), "--socket", str(socket_path), "--json")
    assert missing.returncode == 1

    started = subprocess.run([str(service), "start"], cwd=REPO, env=env, text=True, capture_output=True, check=False)
    assert started.returncode == 0, started.stdout + started.stderr
    assert socket_path.is_socket()

    status = subprocess.run([str(service), "status"], cwd=REPO, env=env, text=True, capture_output=True, check=False)
    assert status.returncode == 0, status.stdout + status.stderr

    healthy = subprocess.run(
        ["python3", str(doctor), "--hermes-home", str(installed_home), "--repo-root", str(REPO), "--socket", str(socket_path), "--json"],
        cwd=REPO,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert healthy.returncode == 0, healthy.stdout + healthy.stderr
    assert '"healthy": true' in healthy.stdout

    installed_default = subprocess.run(
        ["python3", str(doctor), "--hermes-home", str(installed_home), "--socket", str(socket_path), "--json"],
        cwd=REPO,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert installed_default.returncode == 0, installed_default.stdout + installed_default.stderr
    assert '"healthy": true' in installed_default.stdout

    stopped = subprocess.run([str(service), "stop"], cwd=REPO, env=env, text=True, capture_output=True, check=False)
    assert stopped.returncode == 0, stopped.stdout + stopped.stderr
    assert not socket_path.exists()


def test_service_refuses_foreign_pid(installed_home: Path) -> None:
    env = {**os.environ, "HERMES_HOME": str(installed_home)}
    service = installed_home / "bin" / "engineering_gate_service.sh"
    pidfile = installed_home / "run" / "engineering-gate.pid"
    pidfile.write_text(str(os.getpid()) + "\n", encoding="utf-8")

    result = subprocess.run([str(service), "stop"], cwd=REPO, env=env, text=True, capture_output=True, check=False)
    assert result.returncode != 0
    assert "not engineering-gate-daemon" in (result.stdout + result.stderr)
