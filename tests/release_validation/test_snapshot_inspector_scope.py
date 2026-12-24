import pytest

from engineering_gate_core.review_tools import SnapshotAccessError, SnapshotInspector


def make_tree(tmp_path):
    root = tmp_path / "snapshot"
    base = tmp_path / "baseline"
    root.mkdir(); base.mkdir()
    (root / "planned.txt").write_text("new approved content\n", encoding="utf-8")
    (base / "planned.txt").write_text("old approved content\n", encoding="utf-8")
    (root / "unplanned.txt").write_text("unplanned secret phrase\n", encoding="utf-8")
    (base / "unplanned.txt").write_text("old unplanned\n", encoding="utf-8")
    (root / ".env").write_text("TOKEN=dotenv-secret\n", encoding="utf-8")
    (base / ".env").write_text("TOKEN=old-dotenv-secret\n", encoding="utf-8")
    (root / "deploy.key").write_text("private-key-secret\n", encoding="utf-8")
    (base / "deploy.key").write_text("old-private-key-secret\n", encoding="utf-8")
    return root, base


def test_allowlist_read_and_deny_outside(tmp_path):
    root, _ = make_tree(tmp_path)
    inspector = SnapshotInspector(root, allowed_paths=("planned.txt",))
    assert inspector.read("planned.txt") == "new approved content\n"
    with pytest.raises(SnapshotAccessError):
        inspector.read("unplanned.txt")


@pytest.mark.parametrize("path", [".env", "deploy.key"])
def test_sensitive_files_denied_even_if_allowed(tmp_path, path):
    root, _ = make_tree(tmp_path)
    inspector = SnapshotInspector(root, allowed_paths=(path, "planned.txt"))
    with pytest.raises(SnapshotAccessError):
        inspector.read(path)
    without_allowlist = SnapshotInspector(root)
    with pytest.raises(SnapshotAccessError):
        without_allowlist.read(path)


def test_root_list_hides_sensitive_and_unallowed_names(tmp_path):
    root, _ = make_tree(tmp_path)
    inspector = SnapshotInspector(root, allowed_paths=("planned.txt",))
    assert inspector.list(".") == ["planned.txt"]


def test_search_and_diff_only_expose_allowed_non_sensitive_files(tmp_path):
    root, base = make_tree(tmp_path)
    inspector = SnapshotInspector(root, baseline_root=base, allowed_paths=("planned.txt", ".env", "deploy.key"))
    assert inspector.search("unplanned secret phrase") == []
    assert inspector.search("dotenv-secret") == []
    diffs = inspector.diff(".")
    joined = "\n".join(diffs)
    assert "planned.txt" in joined
    assert "new approved content" in joined
    assert "unplanned.txt" not in joined
    assert "unplanned secret phrase" not in joined
    assert ".env" not in joined and "dotenv-secret" not in joined
    assert "deploy.key" not in joined and "private-key-secret" not in joined


def test_diff_rechecks_allowlist_and_allowed_file_diff_works(tmp_path):
    root, base = make_tree(tmp_path)
    inspector = SnapshotInspector(root, baseline_root=base, allowed_paths=("planned.txt",))
    assert "new approved content" in inspector.diff(".")[0]
    with pytest.raises(SnapshotAccessError):
        inspector.diff("unplanned.txt")
