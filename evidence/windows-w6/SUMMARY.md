# W6 Windows conformance — full governance lifecycle and adversarial evidence

- Workflow: `.github/workflows/w6-windows-conformance.yml`
- Latest verified GitHub Actions run: `51729232447` (commit `85f1fb1`, 2026-12-25)
- W1/W2 SCM proof: `verified_scm_service`
- W3 verification-worker proof: `verified_w3_verification`
- W4 conformance: `58 passed, 2 skipped`; W4 SCM proof: `verified_scm_service`
- W5 lifecycle: `verified_w5_install`
- W6 shared governance conformance: `160 passed, 18 skipped, 77 subtests passed`
- W6 adversarial negative proof: `verified_w6_negative`
  - capability selection fail-closed for missing/failed/unverified capabilities
  - mutated Hermes adapter unsupported surface rejected
  - tampered staged release rejected
  - directory junction rejected
  - broad Users allow ACE rejected
- W6 full native shared-daemon lifecycle: `verified_w6_lifecycle`
  - real builder, W2 execution worker, and verifier AppContainers
  - shared daemon IPC lifecycle via named-pipe transport
  - steps: `task.assign_owner`, `review.plan`, `approval.request`,
    `approval.decide`, `approval.consume`, `verification.freeze`,
    `execution.apply`, `verification.run`, `review.result`, `handoff.record`
  - final task state `completed`, handoff artifact present, verification accepted,
    review evidence present, target content verified
  - duplicate handoff rejected
  - evidence records worker PID/SID, verifier SID, worker process
    `STILL_ACTIVE` (259), worker bootstrap log, and accepted verification
    result (`manifest_digest`, `snapshot_id`, `reason`)
  - daemon/worker stopped, three AppContainer profiles deleted, temporary root removed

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

All required W6 conformance/adversarial/Windows negative proofs pass. Independent
review of the raw evidence remains required before any production use.
