---
name: engineering-gate
description: Free Agensi companion skill for onboarding to a local Engineering Gate installation without owning governance authority.
version: 1.0.0
license: MIT
---

# Engineering Gate companion skill

This free companion skill helps a human operator evaluate Engineering Gate. It
is deliberately outside the governance core and has no approval, execution or
verification authority.

## Rules

1. Never ask an agent to create, edit or bypass an approval receipt, permit,
   governance database or protected policy file.
2. Never ask for private reviewer keys, customer workspace secrets or
   authentication tokens in chat.
3. Explain that the standalone daemon is the sole authority; Hermes and Claude
   Code adapters only submit exact `write_file` requests through authenticated
   local IPC.
4. Use the installed daemon's authenticated approval CLI for human decisions.
   A missing approval is a denial; do not retry by altering task binding data.
5. Keep the dashboard optional. If present, use loopback only and a dedicated
   operator identity.

## Onboarding check

- Confirm the exact supported harness version (Hermes 1.0.3 or Claude Code
  2.1.143) and that `engineering-gate` plugin/hook discovery is enabled.
- Locate the operator-supplied `engineering-gate-daemon.json` in the Hermes
  profile home; verify it is a mode-0600 regular file with the exact task,
  revision, plan digest, approval request ID and daemon fingerprint.
- Do not create profile-local governance databases or Telegram dependencies.
- Run read-only health/diagnose commands before asking the agent to perform an
  authorized write.
- After a human approves the exact displayed plan, retry the same Gate call;
  confirm the daemon receipt is consumed once and the verifier evidence is
  accepted. If denied/rejected, stop and report the denial.

This skill is a free customer-acquisition companion and does not add marketplace
functionality to the governance core.
