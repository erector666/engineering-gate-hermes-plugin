# W0 native Windows platform proof

## Scope

`scripts/windows_w0_platform_proof.py` is a disposable host proof for the eight W0 platform capabilities. It creates four uniquely named AppContainer profiles, compiles the C# probe helper, configures ACL fixtures under a unique temporary root, launches role helpers through `CreateProcessW` with `STARTUPINFOEX` security capabilities, tests a protected named pipe and a Job Object, and emits a JSON evidence report. It does not change the engineering gate core or provide production enforcement.

The fixture ACLs use SID strings obtained from the current process token and the newly created AppContainer profiles. Helper output is written only to a per-role scratch directory. File reads disclose only byte length and SHA-256. The named pipe uses a protected DACL and `PIPE_REJECT_REMOTE_CLIENTS`; its server bases authorization on the impersonated kernel token. The job proof applies active-process limit 1 and kill-on-close, assigns the suspended worker before resuming it, and checks that child creation fails.

## Integration discovery (read-only, existing Windows environment)

Discovery used native Windows queries from the existing host; no agent process, service, memory store or configuration was modified:

- Host: Microsoft Windows 11 Pro, version `10.0.26200`, build `26200`, 64-bit; Python `3.14.3` at `C:\Python314\python.exe`; `pywin32 311`, `psutil 7.2.2`, `cryptography 46.0.7`.
- Current user: `PRIME-GATE\kango`, SID `S-1-5-21-1872118468-1452402375-2751211115-1001`, medium integrity; `BUILTIN\Administrators` is present but deny-only and the session is **non-elevated** (no enabled admin privileges).
- Existing Hermes environment: `C:\Users\kango\AppData\Local\hermes` (source/install tree under `hermes-agent`, executables under `bin`). Scheduled task `Hermes_Gateway` is Ready, runs as `kango`, Interactive/Limited; no Hermes-named Windows service was present. Credential files, memory databases and configuration contents were not opened.
- The proof records hash-only before/after fingerprints for `config.yaml`, `SOUL.md` and regular files under `skills`; it does not touch `/mnt` paths, WSL processes, Hermes gateway state or memory. No local accounts or SCM services were created. A highest-privilege scheduled-task probe was denied by the current non-elevated token; the proof therefore does not claim elevated-service behavior.

## Required Windows environment and invocation

Target environment: native Windows 11 Pro x64, Python 3.14.3, .NET Framework 4.x `csc.exe`, `icacls`, and the already available pywin32 package. Run from the checkout in PowerShell:

```powershell
C:\Python314\python.exe scripts\windows_w0_platform_proof.py --dave-home "$env:LOCALAPPDATA\hermes" --output "$env:TEMP\engineering-gate-w0-proof.json"
```

This invocation uses native Windows paths only. There is no WSL dependency or supported WSL execution. The proof does not elevate, create accounts, create SCM services, or inspect/edit live service configuration. The report includes read-only before/after fingerprints for `config.yaml`, `SOUL.md`, and regular files beneath the supplied Dave Hermes `skills` directory.

## Capability evidence

Each capability is `verified` only when its stated expectations pass and its evidence array contains the observed values. Any failed assertion leaves that capability failed and the overall report failed; setup/runtime failures leave unfinished entries unavailable and also return nonzero.

| Capability | Required evidence in report |
| --- | --- |
| `separate_security_identities` | `identity_observations.assigned_sids` and each helper's observed `appcontainer_sid` and `is_appcontainer` |
| `authenticated_ipc` | `ipc_observations.server_peers` (kernel-observed token identity), protocol responses, and client results |
| `os_workspace_acl` | `acl_observations` builder/worker/verifier read/write outcomes and protected digest comparison |
| `adapter_bypass_denied` | Builder direct write result plus protected file SHA-256 before and after |
| `approver_impersonation_denied` | Builder forged-role denial and authority-token valid claim acceptance from the pipe protocol |
| `administrator_inheritance_blocked` | Parent membership/elevation facts, builder `is_admin`, and admin-only write result |
| `job_resource_limits` | Queried active process limit/flags and worker spawn result |
| `service_state_acl` | Builder/worker/verifier state read/write denials and current-user state read success |

The administrator result is explicitly a **non-elevated-parent AppContainer proof**. It is not evidence about an elevated service token, a real local service account, or SCM service isolation. AppContainer profiles are disposable OS identities used for the W0 boundary proof; they are not substitutes for production service identities. W0 proves only the listed host behaviors and is not production enforcement.

## Execution record

The harness and C# helper were syntax-reviewed and the Python file was compiled locally. The portable `tests/w0_windows` contract tests are run on the non-Windows development host: **7 passed**. The Windows proof was executed by the parent on the existing native Windows environment using the invocation above; raw JSON is committed at `evidence/w0/raw-w0-platform-proof.json`.

Observed Windows run (`source` branch `w0-windows-platform-proof`):

- Platform: `Windows-11-10.0.26200-SP0`, Python `3.14.3`, user `kango` (`PRIME-GATE`).
- `overall_status: verified`; all eight required capabilities `verified` with evidence.
- Four distinct AppContainer SIDs were created; helper processes observed matching `appcontainer_sid`, `is_appcontainer: true`, `is_admin: false`.
- Builder read succeeded but direct write failed (`UnauthorizedAccessException`); protected file SHA-256 unchanged. Worker write succeeded; verifier read succeeded and write failed.
- Builder/worker/verifier authority-state reads and writes failed; current-user read succeeded.
- Parent token membership in Administrators = `true`, token elevation = `0` (non-elevated); builder admin-only write failed. This is only the non-elevated-parent AppContainer proof, not an elevated service-token proof.
- Named pipe: kernel-observed builder AppContainer SID matched; forged approver claim denied (`role_claim_mismatch`); authority SID valid approver claim accepted; intruder connection denied (`UnauthorizedAccessException`).
- Job: queried active-process limit `1`, flags `0x2008` (`ACTIVE_PROCESS|KILL_ON_JOB_CLOSE`); worker child spawn failed (`Win32Exception`).
- Cleanup: all four AppContainer profiles deleted (`hresult: 0`), temporary root removed, Dave Hermes before/after metadata fingerprints unchanged.

This proves only the listed W0 host behaviors. It does not prove elevated service-token inheritance, SCM service isolation, production deployment, WSL-dependent behavior, or any change to an existing agent harness, memory, skills or configuration.

