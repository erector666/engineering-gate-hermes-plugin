"""Protected validation of verifier command observations."""
import re


def validate(adapter, test_id, argv, transcript):
    """Return structured evidence only when the required test identity was observed."""
    if adapter == "python-unittest":
        expected = tuple(argv[2:]) if len(argv) >= 3 and tuple(argv[1:2]) == ("-m",) and argv[2] == "unittest" else ()
        # Manifest argv may be `python -m unittest ...`; exact expected identities are
        # the test selectors following `unittest` (or explicit adapter IDs).
        expected = tuple(x for x in argv[3:] if not x.startswith("-")) if expected else ()
        found = re.findall(r"^(.+) \.\.\. (ok|FAIL|ERROR|skipped)(?:.*)?$", transcript, re.M)
        ids = [x[0] for x in found]
        failures = sum(x[1] in ("FAIL", "ERROR") for x in found)
        skips = sum(x[1] == "skipped" for x in found)
        summary_ok = bool(re.search(r"^Ran \d+ tests? in [\d.]+s$", transcript, re.M)) and "OK" in transcript.splitlines()[-2:]
        identity_ok = bool(ids) and (not expected or all(any(selector in observed for observed in ids) for selector in expected))
        return {"adapter": adapter, "observed_test_ids": ids, "failures": failures,
                "skips": skips, "errors": 0, "passed": identity_ok and failures == 0 and skips == 0 and summary_ok}
    if adapter == "generic-exact-argv":
        marker = f"EG_TEST:{test_id}:PASS"
        ids = [test_id] if transcript.splitlines().count(marker) == 1 else []
        return {"adapter": adapter, "observed_test_ids": ids, "failures": 0, "skips": 0,
                "errors": 0, "passed": bool(ids)}
    return {"adapter": adapter, "observed_test_ids": [], "failures": 0, "skips": 0,
            "errors": 1, "passed": False}
