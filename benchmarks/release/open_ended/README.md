# Open-ended release validation pilot

This benchmark adds a real-model task shape to the release-validation evidence: the builder reads a small repository, infers the necessary implementation from a behavioral description, and sends changes through the Engineering Gate write tool. The prompt does not prescribe file contents. Each task has a visible fixture without tests and a separate daemon fixture with hidden `unittest` checks. The protected daemon copy begins with the same source as the visible copy.

The two tasks cover signed arithmetic and whitespace-insensitive text matching, then display-name cleanup and summing signed record amounts. Both plans authorize two source-file writes. Daemon verification executes the hidden tests after Claude Code returns; reward is 1 only when verification is accepted and handoff reaches `COMPLETED`.

Run from the repository root on Linux as root, with `claude` installed and `DEEPSEEK_API_KEY` set in `/root/.hermes/.env`:

```sh
python3 benchmarks/release/open_ended/run_open_ended.py --output /tmp/open-ended.json
```

For local source edits, the explicitly test-only dirty-tree override is available:

```sh
python3 benchmarks/release/open_ended/run_open_ended.py --output /tmp/open-ended.json --allow-dirty-for-tests
```

The JSON records source SHA and dirty state, each raw Claude JSON result, reported model/usage/cost, measured duration, gate lifecycle outcomes, hidden verification acceptance, final state, reward, and failure reason. Missing measurements remain `null` and are listed as unmeasured; no metrics or rewards are inferred. Aggregate status is `PASS` only when all tasks complete with reward 1 and required measurements exist, `FAIL` when executed tasks include a zero reward, and `INCOMPLETE` when execution or required measurements are missing.

This is a small pilot, not statistically powered. Real-model output is nondeterministic. It is specific to Claude Code using the DeepSeek Anthropic-compatible endpoint/model configuration and does not generalize to other builders or providers. It uses disposable local fixtures and no production data or Hermes profile state. This benchmark is separate from the frozen scripted Phase 8 suite; it does not rewrite or invalidate that evidence.
