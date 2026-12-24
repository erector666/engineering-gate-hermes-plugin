# W3 native Windows verification worker

W3 adds a native Windows verification worker with immutable snapshots, a
least-privilege AppContainer verifier identity, Job Object limits, output/time
caps, signed cancellation and independently validated evidence. It does not
modify the portable governance core or the existing Linux verifier.

## Components

- `engineering_gate_windows_verification/snapshot.py`: canonical snapshot copy
  and tree digest; rejects symlinks/reparse points, hardlinked files, unsafe
  entry types and entry/byte caps. Snapshot ACLs grant the verifier read-only
  access and the controller full access.
- `limits.py`: Windows Job Object creation/query with active-process, process
  memory, job memory, CPU-time and kill-on-close limits.
- `adapters.py`: Windows absolute-Python `-m unittest -v` selector validation
  and genuine verbose unittest result parsing (CRLF normalized).
- `manifest.py`: exact manifest schema and digest binding to snapshot, bundle
  files, acceptance criteria and required tests.
- `worker.py`: validates manifest/snapshot/bundle before execution, assigns
  each test process to a Job Object, enforces timeout/output cap, checks a
  signed cancellation marker, and returns bounded raw observations.
- `evidence.py`: trusted supervisor-side validation of schema, bindings,
  snapshot integrity, required-test coverage, exit/timeout/cancel/output-cap
  flags and genuine unittest rows. Failure never reports pass.

## Proof

Run on a disposable native Windows host (GitHub-hosted `windows-latest` is the
elevated environment used for the committed run):

```powershell
python scripts\windows_w3_verification_proof.py `
  --output evidence\windows-w3\native-proof-github-actions.json
```

The proof creates one verifier AppContainer profile and proves:

1. immutable snapshot creation/digest and read-only access; snapshot and
   workspace writes by the verifier are denied; tampered snapshots are rejected;
2. verifier identity cannot read controller state/secrets;
3. verifier process cannot connect to a local TCP listener (no network
   capability granted);
4. an accepted python-unittest command produces genuine evidence accepted by
   the independent supervisor;
5. timeout, output-cap, memory-limit, cancellation and tampered-snapshot runs
   are rejected and never reported as pass;
6. Job Object query confirms active-process, per-job user-time, process-memory
   and job-memory limits;
7. AppContainer profile and disposable root cleanup are verified.

The worker is a native Windows process under the verifier AppContainer token;
the proof does not claim W3 production packaging, W4 agent adapters, or a W3
verification service installation. No production deployment or master merge is
performed.
