from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SETUP = REPO / "setup.sh"


def run_setup(target: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SETUP), "--hermes-home", str(target), "--repo-root", str(REPO), *extra],
        cwd=REPO,
        text=True,
        capture_output=True,
        check=False,
    )


@pytest.mark.skipif(shutil.which("go") is None, reason="Go toolchain unavailable")
def test_setup_is_idempotent_and_preserves_config(tmp_path: Path) -> None:
    target = tmp_path / "hermes"
    target.mkdir()
    config = target / "config.yaml"
    env_file = target / ".env"
    config.write_text("sentinel-config\n", encoding="utf-8")
    env_file.write_text("SENTINEL_ENV=keep\n", encoding="utf-8")

    first = run_setup(target)
    assert first.returncode == 0, first.stdout + first.stderr
    second = run_setup(target)
    assert second.returncode == 0, second.stdout + second.stderr

    plugin = target / "plugins" / "engineering-gate"
    assert (plugin / "plugin.yaml").is_file()
    assert (plugin / "__init__.py").is_file()
    assert (plugin / "bridge.py").is_file()
    assert not (plugin / "engineering-gate").exists()
    assert (target / "bin" / "engineering-gate-daemon").is_file()
    assert os.access(target / "bin" / "engineering-gate-daemon", os.X_OK)
    assert (target / "bin" / "gate_doctor.py").is_file()
    assert (target / "bin" / "engineering_gate_service.sh").is_file()
    for name in ("run", "state", "log"):
        assert (target / name).is_dir()
    assert config.read_text(encoding="utf-8") == "sentinel-config\n"
    assert env_file.read_text(encoding="utf-8") == "SENTINEL_ENV=keep\n"


def test_setup_dry_run_does_not_create_target(tmp_path: Path) -> None:
    target = tmp_path / "dry-run-target"
    result = run_setup(target, "--dry-run")
    assert result.returncode == 0, result.stdout + result.stderr
    assert not target.exists()


def test_setup_refuses_repository_root() -> None:
    result = subprocess.run(
        ["bash", str(SETUP), "--hermes-home", str(REPO), "--repo-root", str(REPO)],
        cwd=REPO,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode != 0
    assert "repository root" in (result.stdout + result.stderr)


def test_setup_refuses_repository_root_with_trailing_slash() -> None:
    before = sorted(p.relative_to(REPO).as_posix() for p in REPO.rglob("*") if p.is_file())
    result = subprocess.run(
        ["bash", str(SETUP), "--hermes-home", str(REPO) + "/", "--repo-root", str(REPO)],
        cwd=REPO,
        text=True,
        capture_output=True,
        check=False,
    )
    after = sorted(p.relative_to(REPO).as_posix() for p in REPO.rglob("*") if p.is_file())
    assert result.returncode != 0
    assert "repository root" in (result.stdout + result.stderr)
    assert after == before
