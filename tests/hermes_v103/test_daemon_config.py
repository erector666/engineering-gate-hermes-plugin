"""Strict mode and binding validation for Hermes' non-secret profile task config."""
import json, os
from pathlib import Path
import pytest
from adapters.hermes import _load_config


def _body():
    return {"socket_path": "/run/engineering-gate/daemon.sock", "daemon_key_fingerprint": "a" * 64,
            "task_id": "task-1", "plan_revision": 2, "plan_digest": "b" * 64,
            "approval_request_id": "request-1"}


def _write(path, raw=None):
    path.write_text(raw if raw is not None else json.dumps(_body()), encoding="utf-8")
    os.chmod(path, 0o600)


def test_config_requires_exact_fields_owner_and_private_regular_file(tmp_path):
    path = tmp_path / "engineering-gate-daemon.json"
    _write(path)
    assert _load_config(tmp_path)["task_id"] == "task-1"
    os.chmod(path, 0o644)
    with pytest.raises(PermissionError): _load_config(tmp_path)
    os.chmod(path, 0o600)
    bad_hash = dict(_body(), plan_digest="x" * 64)
    _write(path, json.dumps(bad_hash))
    with pytest.raises(PermissionError): _load_config(tmp_path)
    _write(path, '{"task_id":"one","task_id":"two"}')
    with pytest.raises(ValueError): _load_config(tmp_path)
    path.unlink()
    path.symlink_to(tmp_path / "other")
    with pytest.raises(PermissionError): _load_config(tmp_path)
