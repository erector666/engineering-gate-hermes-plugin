"""Protected validation of genuine Python unittest observations."""
import re
from pathlib import Path


def selectors(argv):
    if len(argv) < 5 or not argv[0].startswith('/') or not re.fullmatch(r'python(?:3(?:\.\d+)?)?',Path(argv[0]).name) or not Path(argv[0]).is_file() or not Path(argv[0]).stat().st_mode & 0o111 or argv[1:3] != ['-m', 'unittest'] or argv[3] != '-v':
        raise ValueError('only an absolute Python interpreter -m unittest command is supported')
    if any(x.startswith('-') for x in argv[4:]) or not argv[4:]:
        raise ValueError('unittest commands require explicit selectors and no options')
    return tuple(argv[4:])


def validate(adapter, test_id, argv, transcript):
    if adapter != 'python-unittest':
        return {'adapter': adapter, 'observed_test_ids': [], 'failures': 0, 'skips': 0, 'errors': 1, 'passed': False}
    try:
        expected = selectors(list(argv))
    except (ValueError, TypeError):
        return {'adapter': adapter, 'observed_test_ids': [], 'failures': 0, 'skips': 0, 'errors': 1, 'passed': False}
    # unittest's TextTestRunner emits `test_name (module.Class) ... ok`.
    rows = re.findall(r'^([\w.]+(?: \([\w.]+\))?) \.\.\. (ok|FAIL|ERROR|skipped)(?: .*)?$', transcript, re.M)
    ids = []
    for label, status in rows:
        ids.append(label)
    failures = sum(status == 'FAIL' for _, status in rows)
    errors = sum(status == 'ERROR' for _, status in rows)
    skips = sum(status == 'skipped' for _, status in rows)
    # Match the command selector against the module/class/method identity printed by unittest.
    def matches(selector):
        for label, _ in rows:
            method = label.split(' (', 1)[0]
            qual = label[len(method)+2:-1] if ' (' in label and label.endswith(')') else ''
            candidates = {method, qual, qual + '.' + method if qual else method}
            if selector in candidates or any(x.endswith('.' + selector) for x in candidates):
                return True
        return False
    ran = re.search(r'^Ran (\d+) tests? in [\d.]+s$', transcript, re.M)
    summary_ok = bool(ran and int(ran.group(1)) == len(rows) and re.search(r'^OK$', transcript, re.M))
    matched = [selector for selector in expected if matches(selector)]
    passed = bool(rows) and len(matched)==len(expected) and failures == errors == skips == 0 and summary_ok
    return {'adapter': adapter, 'observed_test_ids': ids, 'matched_selectors': matched, 'failures': failures, 'skips': skips, 'errors': errors, 'passed': passed}
