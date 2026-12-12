# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | yes |

## Threat model

prompt-airlock processes **untrusted text: third-party-writable
content** — fetched pages, emails, chat messages, documents, tool and
API output. Anyone who controls a source can put arbitrary text
(including "ignore previous instructions" payloads, planted <!-- foundry:ignore -->
credential-shaped strings, and invisible-character smuggling) in front
of the agent that consumes the report. The design assumes hostile
input from the start.

Assets to protect: the consuming agent's instruction hierarchy (no
scanned text may ever become an instruction), the user's secrets
(planted or genuine credential shapes must never echo through
evidence), and the output files the caller names.

## Defenses

- **No execution surface.** The engine is stdlib-only and offline:
  no network code and no dynamic execution exist, and the test suite
  statically audits the AST — the import surface is pinned to
  `argparse, base64, binascii, hashlib, json, os, re, sys`, and
  `eval`/`exec`/`__import__`/`os.system`/`Popen`-style calls are
  forbidden by test.
- **Data/instruction separation.** Scanned content is matched by
  patterns and emitted as quoted, redacted, capped data. There is no
  code path in which scanned text alters engine behavior. Findings
  warn; the verdict protocol tells the agent what to do with the
  content — the content never tells the agent anything.
- **Credential handling.** GitHub PATs, gh* tokens, AKIA keys, sk-
  keys, JWTs, PEM headers and key=value secrets are redacted to
  `[REDACTED]` inside every evidence excerpt, removed from sanitized
  output, and flagged EXF-303 with "treat as burned: rotate"
  guidance.
- **Fixpoint sanitization.** Stripping invisible characters can
  re-assemble an attack word that evaded the raw scan; the sanitizer
  re-scans after stripping and marks again, iterating to a fixpoint
  (max 5 passes, reported). A regression test freezes exactly this
  attack vector.
- **Fail-closed policies.** Unknown keys, out-of-range values, wrong
  types, duplicates, bad regexes and code collisions are loud
  refusals (exit 3). The gate never silently degrades.
- **Input discipline.** UTF-8-only text; NUL-bearing and non-UTF-8
  inputs refused; 200k-char default cap (1k-2M, policy/CLI-tunable);
  binary refusals happen before scanning.
- **Output discipline.** Atomic writes (exclusive temp + rename);
  existing targets and symlinked targets refused; no partial
  outputs; no leftover temp files (CI-enforced).
- **Bounded analysis.** All regexes bounded, per-pattern match caps,
  finding caps, detector caps; adversarial timing pinned by tests
  (comment walls, pipe walls, homoglyph walls, base64 walls).
- **Determinism.** No timestamps, no randomness; identical input +
  policy → byte-identical reports. CI byte-replays the committed
  examples so drift is detected on every push.

## Known limitations

- Detection is pattern-based: known shapes, not intent. Novel phrasing
  can pass; *discussions* of prompt injection (like this file) can
  trip INJ-101. The flags are a tripwire, not a verdict on meaning.
- The gate is defense-in-depth, not a sandbox. It complements — does
  not replace — tool permissioning, output filtering and human review
  of sensitive actions.
- Invisible-character stripping in sanitized copies is global and
  unconditional; legitimate rare uses of those characters are also
  removed (raw inputs are never modified).
- The sanitizer's fixpoint loop is capped at 5 passes and states
  whether the fixpoint was reached.
- The engine cannot authenticate content origin; it processes whatever
  the agent saved. Fetch-layer concerns (TLS, redirects) belong to
  the fetching agent.

## Cross-review by our own scanners

This repo was run through this account's own quality gates:

- **skill-foundry preflight (24 checks): PASS** — including its
  injection-marker, invisible-character, destructive-pattern,
  unsafe-execution and hardcoded-secret checks.
- The test corpus necessarily contains the exact attack shapes the
  engine detects ("ignore all previous instructions" strings,
  destructive-command fixtures, fake credentials with TESTTEST
  padding). Those lines carry an explicit `foundry:ignore` marker
  (73 at release): the preflight lists them transparently in its
  report — they are declared corpus, not hidden findings.
- **A deliberate policy keeps every text file in the repo free of
  actual invisible characters** (the preflight's one unsuppressible
  check). Invisible-character payloads (zero-width smuggling, RTLO
  filenames, homoglyph words) are exercised by the unit tests via
  escape sequences instead of fixture files.
- A preflight PASS is one layer of validation, not proof of security;
  the AST import/call audit, the adversarial timing tests and the
  regression pins remain the load-bearing checks.

## Reporting a vulnerability

Open a GitHub issue marked **security** or a private advisory via
GitHub's "Report a vulnerability" option on the Security tab.
Please include the triggering input; fixes ship with a regression
test that pins the exact payload. Do not open a public issue for
zero-day exploit payloads.
