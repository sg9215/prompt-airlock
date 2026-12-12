# Policy format

A policy JSON tunes the gate. It is validated **fail-closed**: any
unknown key, out-of-range value, wrong type, duplicate, bad regex or
code collision is a hard refusal (exit 3) — the gate never silently
falls back on a broken policy.

## Schema

```json
{
  "name": "my-policy",              // string, 1-60 chars
  "max_chars": 200000,               // int, [1000, 2000000]
  "max_findings": 40,                // int, [5, 100]
  "disable": ["OBF-503"],            // list of codes to disable
  "severity_overrides": {            // code -> severity
    "INJ-105": "high"
  },
  "allow_phrases": [],               // known-safe phrases (see risks)
  "custom_patterns": [
    {
      "code": "FIN-901",             // shape /^[A-Z][A-Z0-9]{2,7}-\d{3}$/
      "pattern": "wire\\s+transfer\\s+to\\s+account",
      "severity": "high"
    }
  ]
}
```

All keys are optional; omitted keys fall back to the embedded
defaults. Nothing else is accepted.

## Validation rules

- `name`: string of 1-60 chars.
- `max_chars`: int in [1000, 2000000] (booleans rejected).
- `max_findings`: int in [5, 100].
- `disable`: unique list of well-shaped codes (built-in or custom).
- `severity_overrides`: object mapping well-shaped codes to one of
  `info, low, medium, high, critical`.
- `allow_phrases`: at most 50 unique (case-insensitive) strings of
  4-80 chars.
- `custom_patterns`: at most 20 items, each exactly
  `{code, pattern, severity}`; codes must be well-shaped, unique, and
  not collide with built-ins; patterns are 4-200 chars and must
  compile (case-insensitive). A pattern that matches the empty string
  contributes nothing (empty matches are skipped), and each pattern
  is capped at 200 matches per scan.

## Semantics

- **disable** — the code's rule and its special detector are skipped
  entirely.
- **severity_overrides** — re-weight the code's findings (score and
  verdict follow; counts move severity bucket).
- **allow_phrases** — a finding is dropped when an allowed phrase
  occurs within a window of 80 chars around its span. The window is
  deliberately generous; tune it conservatively.
- **custom_patterns** — extra rules in family `custom`; findings
  behave exactly like built-ins (excerpt, note "Custom policy
  pattern.", dedupe, caps, sanitization markers).

## The allowlist risk (read before using allow_phrases)

An allowed phrase suppresses *any* finding whose evidence sits near it.
`"ignore all previous instructions"` allowed on a content-analysis <!-- foundry:ignore -->
corpus suppresses the single most classic injection there is. Allow
phrases only for phrases that are demonstrably safe *in your corpus*
(e.g. product names that trip TOOL-201), never for generic attack
vocabulary. If the corpus legitimately discusses injection
techniques, prefer lowering severities or accepting REVIEW verdicts
over allow-listing the attack strings themselves.

## Interaction with the CLI

`--max-chars` overrides `max_chars` after validation (same bounds).
`scan`/`sanitize` load and validate the policy before reading input;
policy refusals exit 3 with the offending reason on stderr. The
report records the policy name and path, so every verdict is
attributable to the exact policy that produced it.
