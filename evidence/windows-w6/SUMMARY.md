# W6 Windows conformance — shared governance and negative-case evidence

- Workflow: `.github/workflows/w6-windows-conformance.yml`
- Latest GitHub Actions run: `51724465947` (commit `86baa0e`, 2026-12-25)
- W1/W2 SCM proof rerun on this baseline: `verified_scm_service`
- W3 verification-worker proof rerun on this baseline: `verified_w3_verification`
- W4/W5 regression proofs: W4 conformance `58 passed, 2 skipped`; W4 SCM
  `verified_scm_service`; W5 lifecycle `verified_w5_install`
- W6 shared governance conformance on Windows: `160 passed, 18 skipped,
  77 subtests passed`
- W6 adversarial negative proof: `verified_w6_negative`
  - capability selection fails closed for missing/failed/unverified capabilities
    and selects ENFORCE only with complete verified evidence
  - mutated Hermes adapter manifest claiming an unsupported surface rejected
  - tampered staged release rejected by integrity verification
  - directory junction rejected as private directory (reparse point)
  - broad Users allow ACE rejected by private-directory validation
  - cleanup: junction and temporary root removed

## W6 core conformance selection

- `tests/test_workflow.py`
- `tests/test_phase1_policy_contracts.py`
- `tests/test_policy.py`
- `tests/test_observed_evidence_model.py`
- `tests/test_signed_authorization.py`
- `tests/test_authorization_leases.py`
- `tests/test_verification_execution.py` (POSIX pinned-workspace tests skipped on
  Windows; native verification covered by W3/W4 proofs)
- `tests/test_state_store.py`
- `tests/test_verification_store.py`

Windows test portability fixes: SQLite test connections now close explicitly
before temporary-directory cleanup, and the temporary workspace path is
canonicalized before workspace identity capture.

Remaining W6 work: full real-SCM governed lifecycle E2E (approval -> execution
-> verification -> review -> handoff) through the real Windows service and
worker identities.
