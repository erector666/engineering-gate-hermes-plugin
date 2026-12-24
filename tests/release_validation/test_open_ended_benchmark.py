import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "benchmarks/release/open_ended/run_open_ended.py"
spec = importlib.util.spec_from_file_location("open_ended_runner", SCRIPT)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


def test_config_has_two_real_hidden_test_tasks():
    tasks = runner.validate_config(json.loads(runner.CONFIG.read_text()))
    assert len(tasks) >= 2
    assert all(len(set(task["writes"])) >= 2 for task in tasks)
    for task in tasks:
        visible = Path(runner.CONFIG.parent / task["visible_fixture"])
        daemon = Path(runner.CONFIG.parent / task["daemon_fixture"])
        assert not (visible / "tests").exists()
        assert (daemon / "tests/test_behavior.py").is_file()


def test_config_rejects_duplicate_or_unsafe_targets():
    task = {"id": "x", "prompt": "behavior", "visible_fixture": "fixtures/calc_text/visible",
            "daemon_fixture": "fixtures/calc_text/daemon", "writes": ["../escape", "src/calc.py"],
            "verification": ["python", "-m", "unittest"]}
    with pytest.raises(ValueError, match="safe relative"):
        runner.validate_config({"tasks": [task, {**task, "id": "y"}]})


def test_aggregate_status_and_missing_metrics_are_not_fabricated():
    missing = runner.aggregate([{"id": "a", "ran": True, "reward": 1}, {"id": "b", "ran": True, "reward": 1}])
    assert missing["status"] == "INCOMPLETE"
    assert "a.model" in missing["unmeasured"]
    assert missing["reward_sum"] == 2
    assert runner.aggregate([{"ran": True, "reward": 1}, {"ran": True, "reward": 0}])["status"] == "FAIL"
    assert runner.aggregate([{"ran": False, "reward": None}])["status"] == "INCOMPLETE"
    good = {k: "observed" for k in runner.MANDATORY}
    assert runner.aggregate([{"id": "a", "ran": True, "reward": 1, **good}])["status"] == "PASS"
