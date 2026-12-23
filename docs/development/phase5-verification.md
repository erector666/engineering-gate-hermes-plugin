# Phase 5 verification boundary

Phase 5 adds canonical read-only workspace snapshots, typed manifests bound to the authoritative plan revision and digest, and a supervisor that validates evidence without executing project commands. The separate `engineering-gate-verifier` identity accepts only authenticated Unix socket peers (SO_PEERCRED), executes the manifest's exact argv with shell disabled, constrained environment, resource limits and process-group timeout handling, and requires `unshare -Urn` for network isolation. Missing isolation support fails closed. Snapshot and referenced test-file digests are checked before and after execution.

The report derives criterion results from complete required test observations, exit status, timeout, skip and output-cap checks. Phase 6 automatic review producers, real deployment, and remote skills are explicitly excluded and not claimed by this implementation.
