# Contributing

Bug reports, rule proposals and policy presets are welcome — with
tests.

## Ground rules

1. **Determinism is the contract.** Anything that introduces a
   timestamp, a random value, or environment-dependent output into
   reports is rejected by design. CI byte-replays the committed
   examples on every push.
2. **Fail closed.** A new failure mode must refuse loudly (exit 3),
   never degrade silently. New policy options must be strictly
   validated and documented in `references/policy-format.md`.
3. **Every finding needs a negative.** Each new rule or detector
   ships with a positive payload *and* a benign negative in
   `tests/test_detectors.py`. False-positive rate is part of the
   design; keep rules tight rather than broad.
4. **Bounded regexes only.** No nested unbounded quantifiers; every
   new pattern must survive the pathological-input timing tests in
   `tests/test_security.py` (extend them with your pattern's worst
   case).
5. **No new dependencies.** Stdlib only. The import surface is pinned
   by an AST test; changes to it are deliberate breaking changes.
6. **Regression pins.** Every bug fix ships with a named regression
   test (`tests/test_regressions.py`) freezing the exact payload.

## Workflow

```bash
cd tests && python3 -m unittest discover -v   # 172 tests must pass
bash examples/make-examples.sh               # examples regenerate
```

Proposing a rule: open an issue with (a) the attack payload, (b) a
benign text it must NOT match, (c) the proposed severity, and (d)
why existing codes don't cover it.

## Proposing policy presets

Ship the JSON plus the corpus you validated it against, and document
the trade-offs (especially allow-phrase risk) in the PR description.

## Licensing

MIT. By contributing you agree your contribution is licensed under
the project's MIT license.
