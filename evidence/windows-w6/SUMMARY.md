# W6 Windows conformance — shared governance slice

- Workflow: `.github/workflows/w6-windows-conformance.yml`
- GitHub Actions run: `51722383823` (commit `26731b7`, 2026-12-25)
- W4/W5 regression proofs: W4 conformance `58 passed, 2 skipped`; W4 SCM
  `verified_scm_service`; W5 lifecycle `verified_w5_install`
- W6 shared governance conformance on Windows: `160 passed, 18 skipped,
  77 subtests passed`

## W6 core conformance selection

- `tests/test_workflow.py`
- `tests/test_phase1_policy_contracts.py`
- `tests/test_policy.py`
- `tests/test_observed_evidence_model.py`
- `tests/test_signed_authorization.py`
- `tests/test_authorization_leases.py`
- `tests/test_verification_execution.py` (POSIX pinned-workspace tests are
  skipped on Windows; native Windows verification is covered by W3/W4 worker
  proofs)
- `tests/test_state_store.py`
- `tests/test_verification_store.py`

Windows test portability fixes include closing SQLite connections in
`tests/test_state_store.py` before temporary-directory cleanup and canonicalizing
the temporary workspace path. Raw proof artifacts are copied from the successful
run.

Remaining W6 work: full Windows governed lifecycle E2E (approval -> execution ->
verification -> review -> handoff) and adversarial negative cases through the
real SCM service/identities.
