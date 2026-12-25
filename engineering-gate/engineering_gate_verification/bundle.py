"""Resolve and hash the frozen unittest acceptance bundle."""
import ast
from pathlib import Path
from .frozen import digest_file, canonical
import hashlib
import stat

def _safe_file(path, root):
    try:
        from engineering_gate_platform import current_platform
    except ImportError:
        from ..engineering_gate_platform import current_platform
    try: relative=path.relative_to(root)
    except ValueError: return False
    current=root
    platform=current_platform()
    for part in relative.parts:
        current=current/part
        try: st=current.lstat()
        except OSError: return False
        if stat.S_ISLNK(st.st_mode) or platform.is_reparse(current): return False
    return stat.S_ISREG(path.lstat().st_mode)


def resolve_bundle(workspace, argv, operation_targets=()):
    try:
        from engineering_gate_platform import current_platform
    except ImportError:
        from ..engineering_gate_platform import current_platform
    root = Path(workspace).resolve()
    selected = current_platform().unittest_selectors(list(argv))
    files = set()
    module_files = []
    for selector in selected:
        module = selector.split('.')[0] if selector.startswith('test') else selector.rsplit('.', 1)[0]
        # For a module.Class selector, strip class/method suffix until a workspace module exists.
        parts = selector.split('.')
        found = None
        for n in range(len(parts), 0, -1):
            base = root.joinpath(*parts[:n])
            candidates = [base.with_suffix('.py'), base / '__init__.py']
            found = next((p for p in candidates if _safe_file(p,root)), None)
            if found: break
        if found is None: raise ValueError('unittest selector does not resolve to a workspace Python file')
        module_files.append(found)
    target_paths = {str((root / x).resolve()) for x in operation_targets}
    pending = list(module_files)
    while pending:
        path = pending.pop()
        if path in files or not _safe_file(path,root): continue
        if not path.is_relative_to(root): raise ValueError('acceptance bundle escaped workspace')
        files.add(path)
        tree = ast.parse(path.read_text(encoding='utf-8'))
        package = path.parent
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import): names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ''
                if node.level:
                    parent = package
                    for _ in range(node.level - 1): parent = parent.parent
                    base = '.'.join((*parent.relative_to(root).parts, *([base] if base else [])))
                if base: names.append(base)
                if node.module is None or node.level==0:
                    names.extend('.'.join(x for x in (base, alias.name) if x) for alias in node.names if alias.name!='*')
            for name in names:
                candidate = root.joinpath(*name.split('.'))
                for parent in [root.joinpath(*name.split('.')[:i]) / '__init__.py' for i in range(1, len(name.split('.')))]:
                    if _safe_file(parent,root) and str(parent.resolve()) not in target_paths: pending.append(parent)
                for local in (candidate.with_suffix('.py'), candidate / '__init__.py'):
                    if _safe_file(local,root) and str(local.resolve()) not in target_paths: pending.append(local)
        # Fixtures/data beneath a test directory are all part of the frozen bundle.
        if path.parent.name == 'tests' or 'tests' in path.relative_to(root).parts:
            test_root = next((p for p in (path.parent, *path.parents) if p.name == 'tests'), None)
            if test_root:
                for item in test_root.rglob('*'):
                    if '__pycache__' in item.parts or not _safe_file(item,root): continue
                    files.add(item.resolve())
    records = [[p.relative_to(root).as_posix(), digest_file(p)] for p in sorted(files)]
    return records, hashlib.sha256(canonical(records).encode()).hexdigest(), selected
