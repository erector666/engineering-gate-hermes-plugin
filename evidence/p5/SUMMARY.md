# P5 real-world acceptance benchmark evidence

Command (clean worktree, exact source SHA):

```sh
python3 benchmarks/release/open_ended/run_open_ended.py --output /tmp/p5-open-ended.json
```

Result:

- Benchmark: `release-open-ended-pilot`
- Source SHA: `2dad1dbc5ff8ce50f90ebe9b87d634a5d4130787`
- Source dirty: `false`
- Status: **PASS**
- Tasks: **2 / 2**, reward sum **2**, unmeasured **[]**
- Recorded model cost: **$0.42977** total

| Task | Verification accepted | Final state | Reward | Duration (ms) | Cost (USD) |
| --- | --- | --- | --- | --- | --- |
| calc-text-normalization | true | completed | 1 | 36709.64 | 0.207699 |
| records-and-formatting | true | completed | 1 | 41382.21 | 0.222071 |

Raw result: `open-ended-pilot.json`.

Scope limitation: small non-statistically-powered pilot using Claude Code 2.1.143
with the configured DeepSeek Anthropic-compatible endpoint; disposable local
fixtures only. It does not generalize to other builders/providers and does not
replace the frozen Phase 8 scripted evidence.
