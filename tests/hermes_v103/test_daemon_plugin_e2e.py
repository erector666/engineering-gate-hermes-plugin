"""Real Hermes 1.0.3 loader/dispatcher proof; requires HERMES_SOURCE_ROOT."""
from __future__ import annotations
import json, os, pwd, shutil, subprocess, sys
from pathlib import Path
import pytest
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tests.phase9.conformance_support import DaemonStack, SERVICE, NOBODY, PYTHON, drop

HERMES_SOURCE = os.environ.get("HERMES_SOURCE_ROOT")
pytestmark = pytest.mark.skipif(not HERMES_SOURCE, reason="set HERMES_SOURCE_ROOT to Hermes 1.0.3 source")


def _dispatch(stack, home, config, call_name, args, *, bypass=False):
    code = r'''
import json, os, sys
from hermes_cli.plugins import get_plugin_manager
from hermes_cli.plugins_discovery import collect_directory_manifests
from tools.registry import registry
import model_tools
home, call_name, args_json, bypass = sys.argv[1:]
manager = get_plugin_manager()
manifests = [m for m in collect_directory_manifests() if m.name == "engineering-gate"]
assert len(manifests) == 1 and manifests[0].source == "user", [(m.name, m.source, m.path) for m in manifests]
assert str(manifests[0].path) == os.path.join(home, "plugins", "engineering-gate")
assert os.path.join(home, "plugins", "engineering-gate") not in sys.path
manager._load_plugin(manifests[0])
loaded = manager._plugins["engineering-gate"]
assert loaded.error is None, loaded.error
assert "gate_write_file" in loaded.tools_registered
assert "tool_execution" in loaded.middleware_registered
assert not any(name in sys.modules for name in ("telegram", "telegram.ext"))
result = model_tools.handle_function_call(call_name, json.loads(args_json),
    skip_pre_tool_call_hook=bypass, skip_tool_execution_middleware=bypass)
print(json.dumps({"result": result, "dbs": [p for p in os.listdir(home) if p in ("engineering-gate-state.sqlite3", "engineering-gate-approvals.sqlite3")]}))
'''
    env = dict(stack.env)
    env["HERMES_HOME"] = str(home)
    env["PYTHONPATH"] = os.pathsep.join([str(HERMES_SOURCE), os.environ.get("HERMES_TEST_PYTHONPATH", "")])
    env.setdefault("ENGINEERING_GATE_FALLBACK_COMMAND", "engineering-gate approval-cli pending")
    p = subprocess.run([os.environ.get("HERMES_TEST_PYTHON", PYTHON), "-c", code, str(home), call_name,
                        json.dumps(args), str(bypass).lower()], env=env,
                       preexec_fn=drop(NOBODY.pw_uid, NOBODY.pw_gid, [SERVICE.pw_gid]),
                       capture_output=True, text=True, timeout=45)
    assert p.returncode == 0, p.stderr[-3000:]
    return json.loads(p.stdout)


def test_real_hermes_plugin_load_and_dispatch_to_daemon(tmp_path):
    with DaemonStack() as stack:
        binding = stack.seed_approval_task("hermes-real-loader")
        stack.approve_and_consume(binding)
        home = stack.root / "hermes-home"
        home.mkdir(mode=0o700)
        os.chown(home, NOBODY.pw_uid, NOBODY.pw_gid)
        plugins_dir = home / "plugins"
        plugins_dir.mkdir(mode=0o700)
        installed_plugin = plugins_dir / "engineering-gate"
        shutil.copytree(stack.repo / "engineering-gate", installed_plugin,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        for item in (plugins_dir, installed_plugin, *installed_plugin.rglob("*")):
            os.chown(item, NOBODY.pw_uid, NOBODY.pw_gid)
        config = {"socket_path": str(stack.paths.socket), "daemon_key_fingerprint": stack.fingerprint,
                  **binding}
        path = home / "engineering-gate-daemon.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        os.chown(path, NOBODY.pw_uid, NOBODY.pw_gid); os.chmod(path, 0o600)
        success = _dispatch(stack, home, config, "gate_write_file",
                            {"path": "src/out.txt", "content": "written-by-gate-worker"})
        assert json.loads(success["result"]).get("ok") is True, success
        assert (stack.workspace / "src/out.txt").read_text() == "written-by-gate-worker"
        assert success["dbs"] == []

        # A fresh daemon-approved task proves the registered tool handler still routes
        # through the adapter when Hermes execution middleware is explicitly skipped.
        second = stack.seed_approval_task("hermes-handler-defense")
        stack.approve_and_consume(second)
        handler_config = {"socket_path": str(stack.paths.socket), "daemon_key_fingerprint": stack.fingerprint,
                          **second}
        path.write_text(json.dumps(handler_config)); os.chown(path, NOBODY.pw_uid, NOBODY.pw_gid); os.chmod(path, 0o600)
        handler_result = _dispatch(stack, home, handler_config, "gate_write_file",
                                   {"path": "src/out.txt", "content": "handler-still-gated"}, bypass=True)
        assert json.loads(handler_result["result"])["ok"] is True
        assert (stack.workspace / "src/out.txt").read_text() == "handler-still-gated"
        config = handler_config
        before = (stack.workspace / "src/out.txt").read_text()
        outside = stack.seed_approval_task("hermes-out-of-scope")
        stack.approve_and_consume(outside)
        outside_config = {"socket_path": str(stack.paths.socket), "daemon_key_fingerprint": stack.fingerprint,
                          **outside}
        path.write_text(json.dumps(outside_config)); os.chown(path, NOBODY.pw_uid, NOBODY.pw_gid); os.chmod(path, 0o600)
        out_of_scope = _dispatch(stack, home, outside_config, "gate_write_file",
                                 {"path": "src/outside.txt", "content": "outside"})
        assert json.loads(out_of_scope["result"])["ok"] is False
        assert not (stack.workspace / "src/outside.txt").exists()
        path.write_text(json.dumps(config)); os.chown(path, NOBODY.pw_uid, NOBODY.pw_gid); os.chmod(path, 0o600)
        for name, args in (("write_file", {"path": "src/out.txt", "content": "bypass"}),
                           ("terminal", {"command": "echo bypass"}),
                           ("unknown_tool", {"x": 1})):
            result = _dispatch(stack, home, config, name, args)
            assert result["dbs"] == []
            assert (stack.workspace / "src/out.txt").read_text() == before
        # Native write with both Hermes dispatch gates explicitly skipped still hits the
        # protected workspace as the builder UID, which cannot mutate it directly.
        bypass = _dispatch(stack, home, config, "write_file",
                           {"path": "src/out.txt", "content": "skip-bypass"}, bypass=True)
        assert (stack.workspace / "src/out.txt").read_text() == before
        assert bypass["dbs"] == []

        # A fresh task with a changed revision is stale; replay of the consumed task fails too.
        stale_task = stack.seed_approval_task("hermes-stale-binding")
        stack.approve_and_consume(stale_task)
        stale_config = {"socket_path": str(stack.paths.socket), "daemon_key_fingerprint": stack.fingerprint,
                        **{**stale_task, "plan_revision": stale_task["plan_revision"] + 1}}
        path.write_text(json.dumps(stale_config)); os.chown(path, NOBODY.pw_uid, NOBODY.pw_gid); os.chmod(path, 0o600)
        stale = _dispatch(stack, home, stale_config, "gate_write_file",
                          {"path": "src/out.txt", "content": "stale"})
        assert json.loads(stale["result"])["ok"] is False
        path.write_text(json.dumps(config)); os.chown(path, NOBODY.pw_uid, NOBODY.pw_gid); os.chmod(path, 0o600)
        replay = _dispatch(stack, home, config, "gate_write_file",
                           {"path": "src/out.txt", "content": "replay"})
        replay_result = json.loads(replay["result"])
        assert replay_result["ok"] is False
        assert replay_result["fallback_command"] == "engineering-gate approval-cli pending"
        forged = dict(config, plan_digest="0" * 64)
        path.write_text(json.dumps(forged)); os.chown(path, NOBODY.pw_uid, NOBODY.pw_gid); os.chmod(path, 0o600)
        forged_result = _dispatch(stack, home, forged, "gate_write_file",
                                  {"path": "src/out.txt", "content": "forged"})
        assert json.loads(forged_result["result"])["ok"] is False
        unavailable = dict(config, socket_path=str(stack.root / "missing.sock"))
        path.write_text(json.dumps(unavailable)); os.chown(path, NOBODY.pw_uid, NOBODY.pw_gid); os.chmod(path, 0o600)
        down = _dispatch(stack, home, unavailable, "gate_write_file",
                         {"path": "src/out.txt", "content": "offline"})
        assert json.loads(down["result"])["error"]
        path.unlink()
        missing = _dispatch(stack, home, config, "gate_write_file",
                            {"path": "src/out.txt", "content": "missing-config"})
        assert json.loads(missing["result"])["error"]
        assert (stack.workspace / "src/out.txt").read_text() == before

        # Human intervention path: pending approval returns authenticated CLI fallback;
        # after the valid human decision, the same Gate call automatically resumes.
        pending = stack.seed_approval_task("hermes-pending-resume")
        pending_config = {"socket_path": str(stack.paths.socket), "daemon_key_fingerprint": stack.fingerprint,
                          **pending}
        path.write_text(json.dumps(pending_config)); os.chown(path, NOBODY.pw_uid, NOBODY.pw_gid); os.chmod(path, 0o600)
        denied_pending = _dispatch(stack, home, pending_config, "gate_write_file",
                                   {"path": "src/out.txt", "content": "resumed-by-human-decision"})
        denied_result = json.loads(denied_pending["result"])
        assert denied_result["ok"] is False
        assert denied_result["fallback_command"] == "engineering-gate approval-cli pending"
        assert (stack.workspace / "src/out.txt").read_text() == before
        stack.approve_and_consume(pending)
        resumed = _dispatch(stack, home, pending_config, "gate_write_file",
                            {"path": "src/out.txt", "content": "resumed-by-human-decision"})
        assert json.loads(resumed["result"])["ok"] is True
        assert (stack.workspace / "src/out.txt").read_text() == "resumed-by-human-decision"
