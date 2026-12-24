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
