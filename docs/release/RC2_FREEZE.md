# RC.2 freeze record

- Candidate commit: `39442bb2ca2208ff4dbb1cacb0438c76d59d0b1d`
- Candidate tag: `v1.0.0-rc.2` (tag object
  `212c5575d192dd44459cd4413cfd066e3cf3428a`)
- Evidence branch head: `d278410` (`evidence/rc2/` and release notes)
- Previous candidate preserved: `v1.0.0-rc.1` at tag object
  `6f720ff498ca6e652a0ad2f598822f09afc02c04` -> commit
  `8c208cd5749cf510a2eb64c845776125e827355d`

## Freeze rules

- Do not amend, rebase or retag `v1.0.0-rc.2`; `release-validation-rc2` is
  retained as the candidate/evidence branch.
- Follow-up investigation (reviewer timing race) and architecture proposals
  live on separate branches; they are not part of the frozen rc.2 candidate.
- Any fix included in a later candidate must be re-validated against that
  later exact clean revision; rc.2 evidence remains rc.2-specific.
- No production deployment and no master merge.
