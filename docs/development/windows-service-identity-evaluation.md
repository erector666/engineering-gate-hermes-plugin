# Windows service identity evaluation (W1/W2 -> W3)

Status: evaluation for development progression; LocalSystem remains the tested
W1/W2 development proof identity and is **not recommended for production**.

## Options

| Identity | Isolation | Password/rotation | Network logon | Assessment |
| --- | --- | --- | --- | --- |
| LocalSystem (`S-1-5-18`) | Highest; shared system identity | None | Full local; service can access most host resources | Works for disposable proof; excessive production blast radius |
| LocalService (`S-1-5-19`) | Low built-in identity | None | Network anonymous | Better than LocalSystem but shared by other services; state ACL must be explicit |
| Virtual service account (`NT SERVICE\<ServiceName>`) | Per-service SID, created by SCM | None (Windows managed) | No network credentials | **Recommended default** for production authority/worker services; least privilege, no secret to rotate |
| gMSA / dedicated domain service account | Per-service domain identity | Managed/rotated | Domain features available | Use where domain policy or multiple hosts require it; more operational setup |
| Dedicated local user | Per-service local identity | Password must be managed | Local only | Viable fallback when virtual accounts unavailable; requires LSA service-logon right and credential handling |

## Recommendation

Use a **virtual service account** (`NT SERVICE\EngineeringGateAuthority` for
the authority and separate service names for execution and verification
workers) with explicit SID ACLs on state, share, workspace and code. Install
with SCM (`sc.exe config <service> obj= "NT SERVICE\\<service>"` or
`win32serviceutil.ChangeServiceConfig`) and grant the same SID access used in
the provisioned ACL matrix. Fail closed if the service SID cannot be resolved or
if any protected resource still grants an unrelated service identity.

## Required production checks before acceptance

- Resolve the actual service SID from SCM/LSA, not a display name, and prove the
  service process token SID equals the ACL principal.
- Verify state/private-key ACL denies builder, execution and verification
  identities; public share is read-only to the verifier/worker.
- Verify service restart retains the same virtual SID and ACLs.
- Run the same W1/W2 and W3 proofs with the virtual identity on a disposable
  host; LocalSystem results are not a substitute for that proof.
- Do not grant `SeDebugPrivilege`, `SeTakeOwnershipPrivilege` or interactive
  logon to the service identities.

LocalSystem W1/W2 evidence is accepted only for development progression. No
production identity migration has been performed.
