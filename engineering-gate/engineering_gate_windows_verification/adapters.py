"""Windows-compatible validation of genuine Python unittest observations."""
import os
import re
from pathlib import Path


def selectors(argv):
    if (len(argv) < 5 or type(argv[0]) is not str or not os.path.isabs(argv[0]) or
            not re.fullmatch(r'python(?:3(?:\.\d+)?)?(?:\.exe)?', Path(argv[0]).name, re.I) or
            not Path(argv[0]).is_file() or argv[1:4] != ['-m', 'unittest', '-v']):
        raise ValueError('only an absolute Python interpreter -m unittest command is supported')
    if any(x.startswith('-') for x in argv[4:]) or not argv[4:]:
        raise ValueError('unittest commands require explicit selectors and no options')
    return tuple(argv[4:])


def validate(adapter, test_id, argv, transcript):
    if adapter != 'python-unittest':
        return {'adapter': adapter, 'observed_test_ids': [], 'failures': 0, 'skips': 0, 'errors': 1, 'passed': False}
    transcript = transcript.replace('\r\n', '\n').replace('\r', '\n')
    try:
        expected = selectors(list(argv))
    except (ValueError, TypeError):
        return {'adapter': adapter, 'observed_test_ids': [], 'failures': 0, 'skips': 0, 'errors': 1, 'passed': False}
    rows = re.findall(r'^([\w.]+(?: \([\w.]+\))?) \.\.\. (ok|FAIL|ERROR|skipped)(?: .*)?$', transcript, re.M)
    ids = [label for label, _ in rows]
    failures = sum(status == 'FAIL' for _, status in rows)
    errors = sum(status == 'ERROR' for _, status in rows)
    skips = sum(status == 'skipped' for _, status in rows)

    def matches(selector):
        for label, _ in rows:
            method = label.split(' (', 1)[0]
            qual = label[len(method) + 2:-1] if ' (' in label and label.endswith(')') else ''
            candidates = {method, qual, qual + '.' + method if qual else method}
            if selector in candidates or any(x.endswith('.' + selector) for x in candidates):
                return True
        return False

    ran = re.search(r'^Ran (\d+) tests? in [\d.]+s$', transcript, re.M)
    summary_ok = bool(ran and int(ran.group(1)) == len(rows) and re.search(r'^OK$', transcript, re.M))
    matched = [selector for selector in expected if matches(selector)]
    passed = bool(rows) and len(matched) == len(expected) and failures == errors == skips == 0 and summary_ok
    return {'adapter': adapter, 'observed_test_ids': ids, 'matched_selectors': matched,
            'failures': failures, 'skips': skips, 'errors': errors, 'passed': passed}
