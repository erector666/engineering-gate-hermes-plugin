import hashlib
import json
from pathlib import Path

from engineering_gate_oversight_service.operators import authenticate, allowed, load_registry
from engineering_gate_oversight_service.provision_dashboard import (
    create_operator_registry, dashboard_health, dashboard_units,
)


def test_dashboard_registry_is_hashed_scoped_and_optional(tmp_path):
    state = tmp_path / "dashboard-state"
    registry = tmp_path / "operators.json"
    created = create_operator_registry(state, registry, operator_id="reviewer-reader",
                                        task_scopes=("team-*",))
    token = created["token"]
    raw = json.loads(registry.read_text())
    assert raw["operators"][0]["token_sha256"] == hashlib.sha256(token.encode()).hexdigest()
    assert token not in registry.read_text()
    loaded = load_registry(registry)
    assert authenticate(loaded, token) == "reviewer-reader"
    assert allowed(loaded, "reviewer-reader", "team-a")
    assert not allowed(loaded, "reviewer-reader", "other")
    assert dashboard_health(state, registry) == {"ok": False,
        "checks": {"state_dir": True, "registry": True, "read_model": False}}
    model = {"views": {"lifecycle": {"availability": "unavailable", "items": []}}}
    (state / "read-model.json").write_text(json.dumps(model))
    assert dashboard_health(state, registry)["ok"] is True


def test_dashboard_units_are_loopback_read_only_and_hardened(tmp_path):
    release = tmp_path / "releases" / "1.0.0"
    data = tmp_path / "data"
    socket = tmp_path / "run"
    state = tmp_path / "dashboard-state"
    registry = tmp_path / "operators.json"
    units = dashboard_units(release, data_dir=data, socket_dir=socket, state_dir=state,
                             registry_path=registry, user="engineering-gate-dashboard")
    assert set(units) == {"engineering-gate-dashboard-indexer.service",
                          "engineering-gate-dashboard-server.service"}
    for name, content in units.items():
        assert "ProtectSystem=strict" in content
        assert "NoNewPrivileges=true" in content
        assert "User=engineering-gate-dashboard" in content
        assert f"ReadWritePaths={state}" in content
        assert "WorkingDirectory=" + str(release) in content
        assert "127.0.0.1" in content if "server" in name else True
    assert "--state-dir " + str(state) in units["engineering-gate-dashboard-indexer.service"]
    assert "--operator-registry " + str(registry) in units["engineering-gate-dashboard-server.service"]
    assert "--port 8765" in units["engineering-gate-dashboard-server.service"]
    try:
        dashboard_units(release, data_dir=data, socket_dir=socket, state_dir=state,
                        registry_path=registry, user="u", host="0.0.0.0")
        raise AssertionError("non-loopback dashboard host accepted")
    except ValueError:
        pass


def test_dashboard_cli_provisions_registry_and_checks_health(tmp_path, capsys):
    import stat
    from engineering_gate_packaging.cli import main
    from engineering_gate_packaging.installer import install
    root = Path(__file__).resolve().parents[2]
    prefix = tmp_path / "prefix"
    install(prefix, "1.0.0", manifests=root / "packaging/manifests")
    state = tmp_path / "dashboard-state"
    registry = tmp_path / "operators.json"
    code = main(["dashboard-provision", "--prefix", str(prefix),
                 "--data-dir", str(tmp_path / "data"), "--socket-dir", str(tmp_path / "run"),
                 "--dashboard-state-dir", str(state), "--dashboard-registry", str(registry),
                 "--dashboard-operator", "audit-reader", "--dashboard-task-scope", "team-*",
                 "--dashboard-user", "nobody", "--dashboard-group", "nogroup",
                 "--dashboard-token", "t" * 40])
    out = json.loads(capsys.readouterr().out)
    assert code == 0 and out["ok"] and out["operator_id"] == "audit-reader"
    assert out["units"] == ["engineering-gate-dashboard-indexer.service",
                            "engineering-gate-dashboard-server.service"]
    assert stat.S_IMODE(registry.stat().st_mode) == 0o600
    assert stat.S_IMODE(state.stat().st_mode) == 0o700
    raw = json.loads(registry.read_text())
    assert raw["operators"][0]["task_scopes"] == ["team-*"]
    assert "t" * 40 not in registry.read_text()
    config = json.loads((prefix / "dashboard-config.json").read_text())
    assert config["state_dir"] == str(state) and config["registry_path"] == str(registry)
    assert "token" not in config and "t" * 40 not in (prefix / "dashboard-config.json").read_text()
    assert stat.S_IMODE((prefix / "dashboard-config.json").stat().st_mode) == 0o600

    code = main(["dashboard-health", "--dashboard-state-dir", str(state),
                 "--dashboard-registry", str(registry)])
    health = json.loads(capsys.readouterr().out)
    assert code == 1 and health["ok"] is False and health["checks"]["registry"] is True
    (state / "read-model.json").write_text(json.dumps({"views": {"lifecycle": {}}}))
    code = main(["dashboard-health", "--dashboard-state-dir", str(state),
                 "--dashboard-registry", str(registry)])
    health = json.loads(capsys.readouterr().out)
    assert code == 0 and health["ok"] is True


def test_uninstall_removes_dashboard_units_but_preserves_registry(tmp_path):
    import os, stat
    from engineering_gate_packaging.installer import install, uninstall
    root = Path(__file__).resolve().parents[2]
    prefix = tmp_path / "prefix"
    install(prefix, "1.0.0", manifests=root / "packaging/manifests")
    systemd = tmp_path / "systemd"
    systemd.mkdir(mode=0o755)
    os.chmod(systemd, 0o755)
    state = tmp_path / "dashboard-state"
    registry = tmp_path / "operators.json"
    create_operator_registry(state, registry, token="u" * 40)
    units = dashboard_units(prefix / "current", data_dir=tmp_path / "data",
                            socket_dir=tmp_path / "run", state_dir=state, registry_path=registry,
                            user="engineering-gate-dashboard")
    for name, content in units.items():
        (systemd / name).write_text(content)
        os.chmod(systemd / name, 0o644)
    uninstall(prefix, systemd_dir=systemd)
    assert not (systemd / "engineering-gate-dashboard-indexer.service").exists()
    assert not (systemd / "engineering-gate-dashboard-server.service").exists()
    assert registry.exists() and (state / "read-model.json").exists() is False
    assert stat.S_IMODE(registry.stat().st_mode) == 0o600


def test_dashboard_refresh_regenerates_units_for_active_release(tmp_path):
    import os
    from engineering_gate_packaging.cli import dashboard_provision
    from engineering_gate_packaging.dashboard import refresh_dashboard_units
    from engineering_gate_packaging.installer import install, upgrade
    root = Path(__file__).resolve().parents[2]
    prefix = tmp_path / "prefix"
    install(prefix, "1.0.0", manifests=root / "packaging/manifests")
    state = tmp_path / "dashboard-state"
    registry = tmp_path / "operators.json"
    dashboard_provision(prefix, data_dir=tmp_path / "data", socket_dir=tmp_path / "run",
                        state_dir=state, registry_path=registry, token="v" * 40,
                        user="nobody", group="nogroup")
    upgrade(prefix, "1.0.1", manifests=root / "packaging/manifests")
    systemd = tmp_path / "systemd"
    systemd.mkdir(mode=0o755)
    os.chmod(systemd, 0o755)
    calls = []
    release = prefix / "releases" / "1.0.1"
    result = refresh_dashboard_units(prefix, release, systemd_dir=systemd,
                                     apply_system=True, runner=lambda args: calls.append(args))
    assert result["present"] is True and result["applied"] is True
    assert calls == [["systemctl", "daemon-reload"]]
    indexer = (systemd / "engineering-gate-dashboard-indexer.service").read_text()
    assert "WorkingDirectory=" + str(release) in indexer
    assert "EG_RELEASE_VERSION=1.0.1" in indexer
    assert "127.0.0.1" in (systemd / "engineering-gate-dashboard-server.service").read_text()


def test_dashboard_identity_rejects_root_missing_and_conflicting_uids():
    import pytest
    from engineering_gate_oversight_service.provision_dashboard import validate_dashboard_identity
    info = validate_dashboard_identity("nobody", "nogroup")
    assert info["uid"] != 0 and info["gid"] != 0
    with pytest.raises(ValueError):
        validate_dashboard_identity("root", "root")
    with pytest.raises(ValueError):
        validate_dashboard_identity("missing-dashboard-user-xyz", "nogroup")
    with pytest.raises(ValueError):
        validate_dashboard_identity("nobody", "nogroup", forbidden_uids=(info["uid"],))


def test_packaging_cli_wires_oversight_uids_to_install_and_upgrade(monkeypatch, capsys):
    import engineering_gate_packaging.cli as cli
    seen = {}

    def fake_install(*args, **kwargs):
        seen["install"] = kwargs
        return {"ok": True}

    def fake_upgrade(*args, **kwargs):
        seen["upgrade"] = kwargs
        return {"ok": True}

    monkeypatch.setattr(cli, "install", fake_install)
    monkeypatch.setattr(cli, "upgrade", fake_upgrade)
    assert cli.main(["install", "--oversight-uid", "123", "--oversight-uid", "456"]) == 0
    assert seen["install"]["oversight_uids"] == (123, 456)
    capsys.readouterr()
    assert cli.main(["upgrade", "--version", "1.0.1", "--oversight-uid", "789"]) == 0
    assert seen["upgrade"]["oversight_uids"] == (789,)
