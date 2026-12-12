# Changelog

All notable changes to this project will be documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-12

### Added

- Single-file deterministic engine (`airlock.py`, stdlib only,
  Python >= 3.10, no network, no subprocess, no dynamic execution).
- 23 built-in finding codes across six families: prompt injection
  (INJ-101..105), tool hijacking (TOOL-201..204), exfiltration <!-- foundry:ignore -->
  (EXF-301..304), credential harvesting (CRD-401), obfuscation
  (OBF-501..505) and hidden markup (MKP-601..604).
- Special detectors: invisible characters, bidi/RTLO controls,
  mixed-script homoglyph words, base64 blobs decoded and inspected,
  HTML comments swept for imperative keywords.
- Scoring model (critical 25 / high 15 / medium 8 / low 3 / info 0,
  capped 0-100) with verdict bands CLEAN / REVIEW / QUARANTINE /
  REFUSE and a stable exit-code contract (0 clean, 2 findings,
  3 refusal, 4 usage).
- Fixpoint sanitizer: invisible characters stripped globally, flagged
  spans replaced with inert `[[AIRLOCK:...]]` markers, iterating
  strip-and-rescan so payloads hidden behind invisible characters
  cannot re-arm after stripping.
- Credential redaction in every evidence excerpt; planted credentials
  removed from sanitized output.
- Strictly validated, fail-closed policy JSON: disable, severity
  overrides, allow-phrases, custom patterns, bounds.
- CLI: `scan` (md/json, stdin, `--sanitize-to`), `sanitize`,
  `codes`, `--version`.
- Atomic, refuse-on-existing/symlink output writes; binary and
  non-UTF-8 input refusals; bounded regexes, input/finding/match caps.
- 172 unit, CLI, adversarial (AST source audit, pathological timing)
  and regression tests; CI matrix 3.10-3.13 with byte-replayed
  committed examples.
