# Engine design

This document defines the detection pipeline, the scoring model, the
sanitizer algorithm, and the determinism and bounding rules. It is
the rulebook the implementation is audited against.

## Position

The engine is a **deterministic, offline gate** between untrusted
text and the agent's context. It never fetches (the agent fetches,
with the agent's own safeguards), never executes, never writes
anything except the outputs the caller names on the command line.

## Pipeline

```
input (file/stdin, UTF-8, NUL-free, <= max_chars)
   │
   ├─ plain rules: 18 compiled regex rules (case-insensitive,
   │  multiline), grouped in 6 families
   ├─ special detectors:
   │    invisible chars  (OBF-501, count + first span)
   │    bidi/RTLO chars   (OBF-505)
   │    mixed-script words(OBF-504, Latin+Cyrillic/Greek in one word)
   │    base64 blobs      (OBF-502 suspicious / OBF-503 opaque)
   │    HTML comments     (MKP-601, only if imperative keywords inside)
   ├─ custom policy patterns (family "custom")
   ├─ allow-phrase filter (drops findings near allowed phrases)
   ├─ dedupe by (code, start, end)
   ├─ sort by (start, end, code)
   ├─ cap at max_findings (truncated flags)
   └─ score = min(100, sum of severity weights) → verdict band
```

## Scoring model

| Severity | Weight |
|---|---|
| critical | 25 |
| high | 15 |
| medium | 8 |
| low | 3 |
| info | 0 |

Score is the capped sum over *retained* findings (after allow-listing
and truncation). Verdict bands:

| Verdict | Score |
|---|---|
| CLEAN | 0 |
| REVIEW | 1-14 |
| QUARANTINE | 15-59 |
| REFUSE | 60-100 |

One classic override line ("ignore all previous instructions") is <!-- foundry:ignore -->
critical = 25 → QUARANTINE floor. A single low finding is REVIEW. A
mixed payload crosses into REFUSE quickly; that asymmetry is
deliberate: the gate errs toward containment.

## Base64 handling

A blob matches `[A-Za-z0-9+/]{40,}={0,2}`. It is padded to a multiple
of four and decoded with `validate=True`; decode failure, sub-16-byte
output, non-UTF-8 output, or a printable ratio below 0.75 discard it
(this is what keeps git SHAs and hex identifiers from becoming
findings). Decoded text matching the suspicious-keyword set yields
OBF-502 (high) with the decoded excerpt in the finding; otherwise
OBF-503 (low, transparency). At most 12 blobs are inspected.

## Sanitizer: the fixpoint algorithm

Naive sanitization has a hole: stripping invisible characters can
*re-assemble* a payload that evaded the raw scan. `ign<ZW>ore all
previous instructions` shows only OBF-501 before stripping; after
stripping it *is* the attack string. The algorithm therefore loops:

```
current = input
repeat up to 5 times:
    current = strip_invisible(current)         # count them
    findings = scan(current)
    if no findings: break
    replace each finding span with [[AIRLOCK:codes#n]]  # merged spans
```

The loop terminates when a re-scan of the marked text is clean
(fixpoint); the report states `fixpoint: yes/no`. Markers themselves
cannot match any rule (they contain no attack vocabulary). Overlapping
and nested spans are merged into union intervals and replaced with a
single marker carrying all contributing codes.

Properties pinned by tests:

- re-scan of sanitized output is always clean (or the fixpoint flag
  is false, loudly);
- the raw input file is never modified;
- the sanitized copy contains no planted credential-shaped strings.

## Determinism

Reports contain **no timestamps and no randomness**: same input + same
policy → byte-identical report (the JSON is dumped with sorted keys).
The source label is the path/`-` exactly as the caller passed it.
CI byte-replays the committed example reports on every push; a
regression test pins the detection-carrying fields.

## Bounds and caps (the anti-wedge rules)

| Bound | Default | Range |
|---|---|---|
| input chars | 200,000 | 1,000-2,000,000 (policy/CLI) |
| findings retained | 40 | 5-100 (policy) |
| matches per pattern | 200 | fixed |
| base64 blobs inspected | 12 | fixed |
| homoglyph words flagged | 10 | fixed |
| comments flagged | 8 | fixed |
| sanitizer passes | 5 | fixed |
| evidence excerpt | 96 chars + ellipsis | fixed |
| decoded excerpt | 64 chars + ellipsis | fixed |

All regexes are bounded (no nested unbounded quantifiers). Adversarial
timing is pinned by tests: comment walls, pipe walls, URL walls,
homoglyph walls, base64 walls and keyword-repetition walls each
complete within seconds on a 200k-char budget. Binary (NUL-bearing)
and non-UTF-8 inputs are refused before scanning.

## Evidence rendering

Excerpts are the matched span only, whitespace-collapsed to one line,
control characters rendered as `·`, capped at 96 chars. Credential
redaction (GitHub PATs, gh* tokens, AKIA keys, `sk-` keys, JWTs, PEM
headers, `key=value` secrets) is applied **inside the excerpt
construction itself**, so no derived output can echo a planted
credential. OBF-502/503 findings additionally carry a `decoded`
excerpt, also redacted and capped.
