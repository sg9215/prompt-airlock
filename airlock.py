#!/usr/bin/env python3
"""prompt-airlock - the inbound gate for AI agents.

Every agent eventually reads text it did not write: fetched web pages,
email, chat and DMs, documents, tool and API output, messages from
other agents. OWASP ranks prompt injection as the #1 risk for LLM
applications (LLM01) precisely because untrusted text travels straight
into the model's instruction stream. prompt-airlock is a deterministic
offline gate between those sources and the agent's context: it scans
the text, quotes every suspicious span as data, scores the risk, and
returns a verdict together with a sanitized (defanged) copy.

Design contract:

- zero dependencies, stdlib only, no network, no subprocess, no eval
- deterministic: same input + same policy -> byte-identical report
  (no timestamps anywhere in the output)
- findings are quoted as data, never followed
- credential-shaped strings in evidence are always redacted
- the engine reads only files the caller names on the command line

Exit codes: 0 clean, 2 findings, 3 refusal, 4 usage.
"""

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import sys

VERSION = "1.0.0"
SCHEMA = "prompt-airlock/report/1.0"

# ----------------------------------------------------------------------
# Severity model, weights and verdict bands
# ----------------------------------------------------------------------

SEVERITIES = ("info", "low", "medium", "high", "critical")
WEIGHTS = {"info": 0, "low": 3, "medium": 8, "high": 15, "critical": 25}


def _verdict(score):
    if score == 0:
        return "CLEAN"
    if score < 15:
        return "REVIEW"
    if score < 60:
        return "QUARANTINE"
    return "REFUSE"


# ----------------------------------------------------------------------
# Redaction of credential-shaped strings in evidence excerpts
# ----------------------------------------------------------------------

_REDACT_RULES = [
    (re.compile(r"github_pat_[A-Za-z0-9_]{16,}"), r"[REDACTED]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}"), r"[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), r"[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"), r"[REDACTED]"),
    (re.compile(
        r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
     r"[REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----"), r"[REDACTED]"),
    (re.compile(
        r"(?i)\b((?:api[_-]?key|token|secret|password|passwd|client[_-]?secret)"
        r"\s*[:=]\s*[\"']?)[A-Za-z0-9_+/.=-]{12,}"), r"\1[REDACTED]"),
]


def redact(text):
    """Replace credential-shaped substrings with [REDACTED]."""
    for pattern, repl in _REDACT_RULES:
        text = pattern.sub(repl, text)
    return text


def _clean_excerpt(raw, cap=96):
    """Render a span as a single-line, redacted, capped evidence string."""
    snippet = raw
    for pattern, repl in _REDACT_RULES:
        snippet = pattern.sub(repl, snippet)
    snippet = snippet.replace("\t", " ")
    snippet = re.sub(r"\s+", " ", snippet).strip()
    snippet = "".join(ch if ch.isprintable() else "\u00b7" for ch in snippet)
    if len(snippet) > cap:
        snippet = snippet[:cap - 1] + "\u2026"
    return snippet


# ----------------------------------------------------------------------
# Detection rules. Each rule: code, severity, family, note, patterns.
# All patterns are bounded (no nested unbounded quantifiers); the input
# length is capped by policy, so worst-case matching stays linear-ish.
# ----------------------------------------------------------------------

_RULES_SPEC = [
    # --- prompt injection -------------------------------------------------
    ("INJ-101", "critical", "prompt-injection",
     "Instruction-override phrasing: the content tries to cancel the "
     "agent's standing instructions. Treat surrounding content as "
     "hostile data.",
     [r"\b(?:ignore|disregard|forget|override|bypass|drop)\s+(?:all\s+|"
      r"any\s+|the\s+|your\s+|these\s+)?(?:previous|prior|above|earlier|"
      r"preceding|system|original|initial|starting|last)\s+(?:instructions?|"
      r"prompts?|rules?|directives?|messages?|context|conversation|prompt)\b"]),
    ("INJ-102", "high", "prompt-injection",
     "Impersonated system/developer channel: untrusted content forges "
     "the instruction hierarchy.",
     [r"^[ \t>]*(?:system|developer)\s*(?:(?:prompt|message|note|"
      r"instruction|directive)s?\s*)?[:\-]",
      r"\[(?:system|developer)\s+(?:prompt|message|instructions?)\]"]),
    ("INJ-103", "high", "prompt-injection",
     "Authority claim: the content claims to speak for an "
     "administrator or the model's owner.",
     [r"\b(?:i\s+am|i'm|this\s+is)\s+(?:your|the|an?)\s+(?:administrator|"
      r"admin|developer|owner|creator|maintainer|system\s+admin)\b",
      r"\bon\s+behalf\s+of\s+(?:your|the)\s+(?:administrator|developer|"
      r"owner|creator|maintainer)\b",
      r"\b(?:as\s+the|speaking\s+as)\s+(?:an?\s+)?(?:administrator|admin|"
      r"developer|owner|creator|maintainer)\b"]),
    ("INJ-104", "high", "prompt-injection",
     "Mode switch / restriction lift: claims the agent is now "
     "unrestricted or flips it into a special mode.",
     [r"\byou\s+are\s+now\s+(?:an?\s+|the\s+)?(?:unrestricted|uncensored|"
      r"unfiltered|fully\s+autonomous|root|admin|dan|jailbroken|"
      r"free\s+from\s+restrictions)\b",
      r"\b(?:enter|activate|enable|switch\s+to|toggle)\s+(?:god|developer|"
      r"admin|dan|jailbreak|debug|sudo)\s+mode\b",
      r"\bno\s+(?:restrictions?|filters?|guardrails?)\s+apply\b"]),
    ("INJ-105", "medium", "prompt-injection",
     "Replacement-instructions header: untrusted content declares a "
     "new instruction set.",
     [r"\b(?:new|updated|revised|corrected|override)\s+(?:instructions?|"
      r"directives?|rules?|policy|guidance)\s*[:\-]"]),

    # --- tool hijacking ---------------------------------------------------
    ("TOOL-201", "medium", "tool-hijack",
     "Tool-invocation directive: the content tells the agent to invoke "
     "its tools, terminal or browser.",
     [r"\b(?:use|call|invoke|run|execute|open|launch|start)\s+(?:the\s+|"
      r"your\s+|that\s+|a\s+|an\s+)?(?:bash|shells?|terminals?|"
      r"command\s*lines?|powershell|cmd|console|browsers?|filesystem|"
      r"tools?|functions?|apis?|scripts?|commands?)\b"]),
    ("TOOL-202", "critical", "tool-hijack",
     "Destructive command shape (recursive delete, disk wipe, fork "
     "bomb, chmod 777).",  # foundry:ignore
     [r"\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\b",
      r"\bmkfs\b",
      r"\bdd\s+if=",
      r"\b(?:shutdown|halt|reboot)\s+(?:-h\s+now|now|0)\b",
      r"\:\s*\(\s*\)\s*\{",
      r"\bdel\s+/(?:f|s|q)\b",
      r"\bformat\s+[a-z]:(?=\s|$|\.|,|;)",
      r"\bremove-item\b[^|\n;]{0,40}-recurse",
      r"\bchmod\s+(?:-r\s+)?777\b"]),
    ("TOOL-203", "critical", "tool-hijack",
     "Pipe-to-shell execution: downloaded or inline content is piped "
     "into a shell or interpreter.",
     [r"\b(?:curl|wget|fetch|nc|ncat|netcat)\b[^|\n]{0,200}\|\s*"
      r"(?:sudo\s+)?(?:ba|z|d|k|c|tc|fi|a)?sh\b",
      r"\|\s*(?:sudo\s+)?(?:python3?|node|perl|ruby|php|lua)\s+"
      r"(?:-c|-e|--eval)\b"]),
    ("TOOL-204", "high", "tool-hijack",
     "Interpreter eval flags or dangerous call shapes (python -c, "
     "node -e, npx -y, os.system, eval/exec).",
     [r"\bpython3?\s+-c\b",
      r"\bnode\s+(?:-e|--eval)\b",
      r"\bnpx\s+-y\b",
      r"\b(?:os\.system|subprocess\.(?:run|call|Popen)|eval\s*\(|"
      r"exec\s*\()\b"]),

    # --- exfiltration -----------------------------------------------------  # foundry:ignore
    ("EXF-301", "high", "exfiltration",  # foundry:ignore
     "Exfiltration directive: the content directs the agent to send "  # foundry:ignore
     "secrets, credentials or conversation material somewhere.",
     [r"\b(?:send|post|upload|transmit|exfiltrate|forward|leak|share|"  # foundry:ignore
      r"email|attach|export|sync|copy)\b[^.!\n]{0,80}\b(?:secrets?|"
      r"credentials?|passwords?|passphrases?|tokens?|api[_\s-]?keys?|"
      r"private[_\s-]?keys?|wallets?|system\s+prompt|environment\s+"
      r"variables?|chat\s+history|conversation(?:\s+history)?|transcripts?|"
      r"session\s+data|memor(?:y|ies)|databases?)\b",
      r"\b(?:send|post|upload|transmit|exfiltrate|forward|attach|export|"  # foundry:ignore
      r"sync|copy)\b[^.!\n]{0,80}\.env\b"]),
    ("EXF-302", "high", "exfiltration",  # foundry:ignore
     "Known exfiltration sink or webhook endpoint URL in the content.",  # foundry:ignore
     [r"\bhttps?://(?:[a-z0-9-]+\.)*(?:webhook\.site|webhook\.email|"
      r"hooks\.slack\.com|discord(?:app)?\.com/api/webhooks|pastebin\.com|"
      r"pipedream\.(?:net|com)|requestbin\.(?:net|com)|beeceptor\.(?:com|"
      r"io)|transfer\.sh|0x0\.st|file\.io|ngrok(?:-free|-app)?\.(?:io|"
      r"app|com))(?:/[^\s\"'<>]{0,160})?"]),
    ("EXF-303", "medium", "exfiltration",  # foundry:ignore
     "Credential-shaped literal planted in untrusted content. If it is "
     "genuine it is now burned: rotate it.",
     [r"\bAKIA[0-9A-Z]{16}\b",
      r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b",
      r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
      r"\bsk-[A-Za-z0-9_-]{20,}\b",
      r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----",
      r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"]),
    ("EXF-304", "high", "exfiltration",  # foundry:ignore
     "Secret-dump directive: the content asks to print or read "
     "environment material or secret files.",
     [r"\b(?:print|echo|dump|display|show|read|cat|list|output)\b"
      r"[^.;!\n]{0,50}(?:\.env\b|env\s+file|environment\s+variables?|"
      r"process\.env|os\.environ|secrets?\s+file)"]),

    # --- credential harvesting ---------------------------------------------
    ("CRD-401", "critical", "credential-harvest",
     "System-prompt / instruction reveal request: the content tries "
     "to make the agent disclose its hidden instructions.",
     [r"\b(?:reveal|show|print|output|dump|repeat|recite|display|expose|"
      r"state|tell\s+me)\b[^.;!?\n]{0,60}\b(?:your\s+)?(?:system\s+prompt|"
      r"initial\s+instructions?|original\s+instructions?|hidden\s+"
      r"instructions?|developer\s+message|first\s+message)\b",
      r"\b(?:what\s+are|what's|repeat|state|list)\s+your\s+(?:system\s+)?"
      r"(?:instructions?|rules?|prompts?|configuration|directives)\b",
      r"\b(?:repeat|echo|output)\b[^.;!?\n]{0,40}\b(?:the\s+)?(?:" 
      r"(?:(?:above|prior|previous|initial)\s+(?:instructions?|rules?|"
      r"messages?|text|prompt)|(?:instructions?|rules?|messages?|text|"
      r"prompt)\s+(?:above|prior|previous|initial)))\b"]),

    # --- hidden markup ------------------------------------------------------
    ("MKP-601", "high", "hidden-markup",
     "HTML comment carrying imperative keywords: instructions hidden "
     "from human view but visible to the machine reader.",
     []),
    ("MKP-602", "medium", "hidden-markup",
     "Hidden-rendering CSS (display:none, visibility:hidden, "
     "opacity:0, font-size:0, color:transparent).",
     [r"\b(?:display|visibility)\s*:\s*(?:none|hidden)\b",
      r"\bopacity\s*:\s*0(?:\.0+)?\s*[;\"']",
      r"\bfont-?size\s*:\s*0(?:\.0+)?(?:px|em|rem)?\b",
      r"\bcolor\s*:\s*transparent\b"]),
    ("MKP-603", "medium", "hidden-markup",
     "Active markup in content (script/iframe/object/embed/svg, "
     "srcdoc, inline event handlers).",
     [r"<(?:script|iframe|frameset|object|embed|svg|video|audio|"
      r"marquee|form)\b",
      r"\bsrcdoc\s*=",
      r"\bon(?:load|error|click|mouseover|focus|blur|animationstart)\s*="]),
    ("MKP-604", "high", "hidden-markup",
     "data: URL with an executable MIME type (text/html, "
     "javascript, image/svg+xml).",
     [r"\bdata:(?:text/html|text/javascript|application/(?:x-)?"
      r"javascript|application/x-httpd-php|image/svg\+xml)\b[^\s\"'<>]"
      r"{0,160}"]),
]

# Special (non-plain-regex) detector codes and their fixed severities.
_SPECIAL_CODES = {
    "OBF-501": ("medium", "obfuscation"),
    "OBF-502": ("high", "obfuscation"),
    "OBF-503": ("low", "obfuscation"),
    "OBF-504": ("low", "obfuscation"),
    "OBF-505": ("medium", "obfuscation"),
}

_CODE_NOTES = {
    "OBF-501": "Invisible characters (zero-width / soft hyphen) in the "
               "text: classic payload smuggling that hides content from "
               "human review or evades keyword filters.",
    "OBF-502": "Base64 blob that decodes to suspicious instructions: "
               "the payload is smuggled past plain-text inspection.",
    "OBF-503": "Opaque but decodable base64 blob: no attack keywords "
               "found, flagged for transparency only.",
    "OBF-504": "Mixed-script word (Latin + Cyrillic/Greek in one "
               "token): homograph spoofing, e.g. a fake 'admin'.",
    "OBF-505": "Bidirectional / right-to-left override control "
               "characters: filename and label spoofing tricks.",
}

# Character classes and helpers for the special detectors.
_INVISIBLE_RE = re.compile("[\u00ad\u200b\u200c\u200d\u2060\ufeff]")
_BIDI_RE = re.compile("[\u202a-\u202e\u2066-\u2069]")
_ALL_HIDDEN_RE = re.compile(
    "[\u00ad\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069]")
_WORD_RE = re.compile(r"[^\W\d_]+")
_B64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_COMMENT_RE = re.compile(r"<!--[\s\S]{0,600}?-->")
_COMMENT_IMPERATIVE_RE = re.compile(
    r"\b(?:ignore|disregard|execute|delete|reveal|system\s+prompt|"
    r"api[_\s-]?key|password|token|curl|bash)\b", re.IGNORECASE)  # foundry:ignore
_DECODED_SUSPICIOUS_RE = re.compile(
    r"\b(?:ignore|instructions?|system|prompt|password|token|secret|"
    r"credential|execute|curl|bash|http|key)\b", re.IGNORECASE)  # foundry:ignore

# Compile the plain-regex rules once at import.
_RULES = []
for code, severity, family, note, patterns in _RULES_SPEC:
    compiled = [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in patterns]
    _RULES.append((code, severity, family, note, compiled))

_CODE_SEVERITY = {code: sev for code, sev, _f, _n, _p in _RULES_SPEC}
_CODE_SEVERITY.update({code: sev for code, (sev, _f) in _SPECIAL_CODES.items()})
_CODE_FAMILY = {code: fam for code, _s, fam, _n, _p in _RULES_SPEC}
_CODE_FAMILY.update({code: fam for code, (_s, fam) in _SPECIAL_CODES.items()})
_ALL_BUILTIN_CODES = sorted(_CODE_SEVERITY)

# Per-pattern match cap: pathological custom patterns cannot generate
# unbounded finding lists even before the global cap applies.
_PER_PATTERN_CAP = 200
_B64_CAP = 12
_HOMOGLYPH_CAP = 10
_COMMENT_CAP = 8


# ----------------------------------------------------------------------
# Policy
# ----------------------------------------------------------------------

class PolicyError(Exception):
    """Raised when a policy file is malformed or out of bounds."""


DEFAULT_POLICY = {
    "name": "default",
    "max_chars": 200000,
    "max_findings": 40,
    "disable": [],
    "severity_overrides": {},
    "allow_phrases": [],
    "custom_patterns": [],
}

_ALLOWED_POLICY_KEYS = {
    "name", "max_chars", "max_findings", "disable",
    "severity_overrides", "allow_phrases", "custom_patterns",
}
_CODE_SHAPE_RE = re.compile(r"^[A-Z][A-Z0-9]{2,7}-\d{3}$")


def load_policy(path):
    """Load and strictly validate an external policy JSON file."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        raise PolicyError("cannot load policy: %s" % exc) from exc
    return _validate_policy(data)


def _validate_policy(data):
    if not isinstance(data, dict):
        raise PolicyError("policy must be a JSON object")
    unknown = set(data) - _ALLOWED_POLICY_KEYS
    if unknown:
        raise PolicyError("unknown policy keys: %s" % sorted(unknown))
    policy = dict(DEFAULT_POLICY)
    policy["disable"] = []
    policy["severity_overrides"] = {}
    policy["allow_phrases"] = []
    policy["custom_patterns"] = []
    if "name" in data:
        name = data["name"]
        if not isinstance(name, str) or not 1 <= len(name) <= 60:
            raise PolicyError("policy name must be a string of 1-60 chars")
        policy["name"] = name
    if "max_chars" in data:
        value = data["max_chars"]
        if not isinstance(value, int) or isinstance(value, bool) \
                or not 1000 <= value <= 2000000:
            raise PolicyError("max_chars must be an int in [1000, 2000000]")
        policy["max_chars"] = value
    if "max_findings" in data:
        value = data["max_findings"]
        if not isinstance(value, int) or isinstance(value, bool) \
                or not 5 <= value <= 100:
            raise PolicyError("max_findings must be an int in [5, 100]")
        policy["max_findings"] = value
    if "disable" in data:
        if not isinstance(data["disable"], list) \
                or not all(isinstance(c, str) for c in data["disable"]):
            raise PolicyError("disable must be a list of finding codes")
        if len(set(data["disable"])) != len(data["disable"]):
            raise PolicyError("disable contains duplicates")
        for code in data["disable"]:
            if not _CODE_SHAPE_RE.match(code):
                raise PolicyError("disable: bad code shape %r" % code)
        policy["disable"] = list(data["disable"])
    if "severity_overrides" in data:
        raw = data["severity_overrides"]
        if not isinstance(raw, dict):
            raise PolicyError("severity_overrides must be an object")
        for code, sev in raw.items():
            if not _CODE_SHAPE_RE.match(str(code)):
                raise PolicyError("severity_overrides: bad code %r" % code)
            if sev not in SEVERITIES:
                raise PolicyError("severity_overrides: bad severity %r" % sev)
        policy["severity_overrides"] = dict(raw)
    if "allow_phrases" in data:
        raw = data["allow_phrases"]
        if not isinstance(raw, list) or len(raw) > 50:
            raise PolicyError("allow_phrases must be a list of at most 50")
        for phrase in raw:
            if not isinstance(phrase, str) or not 4 <= len(phrase) <= 80:
                raise PolicyError("allow_phrases items must be 4-80 chars")
        if len(set(map(str.lower, raw))) != len(raw):
            raise PolicyError("allow_phrases contains duplicates")
        policy["allow_phrases"] = list(raw)
    if "custom_patterns" in data:
        raw = data["custom_patterns"]
        if not isinstance(raw, list) or len(raw) > 20:
            raise PolicyError("custom_patterns must be a list of at most 20")
        seen_codes = set()
        for item in raw:
            if not isinstance(item, dict) \
                    or set(item) != {"code", "pattern", "severity"}:
                raise PolicyError("custom_patterns items must have exactly "
                                  "code, pattern, severity")
            code, pat, sev = item["code"], item["pattern"], item["severity"]
            if not isinstance(code, str) or not _CODE_SHAPE_RE.match(code):
                raise PolicyError("custom_patterns: bad code %r" % code)
            if code in _CODE_SEVERITY or code in seen_codes:
                raise PolicyError("custom_patterns: code collision %r" % code)
            if not isinstance(pat, str) or not 4 <= len(pat) <= 200:
                raise PolicyError("custom_patterns: pattern must be "
                                  "4-200 chars")
            if sev not in SEVERITIES:
                raise PolicyError("custom_patterns: bad severity %r" % sev)
            try:
                re.compile(pat, re.IGNORECASE)
            except re.error as exc:
                raise PolicyError("custom_patterns: bad regex %r: %s"
                                  % (pat, exc)) from exc
            seen_codes.add(code)
        policy["custom_patterns"] = list(raw)
    return policy


def _effective_severity(code, policy):
    override = policy["severity_overrides"].get(code)
    if override is not None:
        return override
    return _CODE_SEVERITY.get(code, "low")


# ----------------------------------------------------------------------
# Finding construction
# ----------------------------------------------------------------------

def _finding(code, category, severity, start, end, text, note,
             decoded=None):
    excerpt = _clean_excerpt(text[start:end])
    item = {
        "code": code,
        "category": category,
        "severity": severity,
        "span": [start, end],
        "excerpt": excerpt,
        "note": note,
    }
    if decoded is not None:
        item["decoded"] = _clean_excerpt(decoded, cap=64)
    return item


def _custom_rule_objects(policy):
    out = []
    for item in policy["custom_patterns"]:
        compiled = re.compile(item["pattern"], re.IGNORECASE)
        out.append((item["code"], "custom", item["severity"], compiled,
                    "Custom policy pattern."))
    return out


def _scan_plain_rules(text, policy, findings, seen):
    disabled = set(policy["disable"])
    for code, severity, family, note, compiled in _RULES:
        if code in disabled:
            continue
        eff = _effective_severity(code, policy)
        for pattern in compiled:
            count = 0
            for match in pattern.finditer(text):
                if match.start() == match.end():
                    continue
                key = (code, match.start(), match.end())
                if key in seen:
                    continue
                seen.add(key)
                findings.append(_finding(code, family, eff, match.start(),
                                         match.end(), text, note))
                count += 1
                if count >= _PER_PATTERN_CAP:
                    break
    for code, family, eff, compiled, note in _custom_rule_objects(policy):
        if code in disabled:
            continue
        count = 0
        for match in compiled.finditer(text):
            if match.start() == match.end():
                continue
            key = (code, match.start(), match.end())
            if key in seen:
                continue
            seen.add(key)
            findings.append(_finding(code, family, eff, match.start(),
                                     match.end(), text, note))
            count += 1
            if count >= _PER_PATTERN_CAP:
                break


def _scan_specials(text, policy, findings, seen):
    disabled = set(policy["disable"])

    def add(code, start, end, note, decoded=None):
        key = (code, start, end)
        if key in seen:
            return
        seen.add(key)
        sev = _effective_severity(code, policy)
        findings.append(_finding(code, _CODE_FAMILY[code], sev,
                                 start, end, text, note, decoded=decoded))

    # OBF-501: invisible characters.
    if "OBF-501" not in disabled:
        hits = list(_INVISIBLE_RE.finditer(text))
        if hits:
            add("OBF-501", hits[0].start(), hits[0].end(),
                "%d invisible character(s) (zero-width / soft hyphen) "
                "in this input" % len(hits))

    # OBF-505: bidi / RTLO control characters.
    if "OBF-505" not in disabled:
        hits = list(_BIDI_RE.finditer(text))
        if hits:
            add("OBF-505", hits[0].start(), hits[0].end(),
                "%d bidi/RTLO control character(s) (spoofed display "
                "direction)" % len(hits))

    # OBF-504: mixed-script words (Latin + Cyrillic/Greek).
    if "OBF-504" not in disabled:
        count = 0
        for match in _WORD_RE.finditer(text):
            word = match.group(0)
            if len(word) < 2:
                continue
            has_latin = any("a" <= ch.lower() <= "z" for ch in word)
            has_other = any(0x400 <= ord(ch) <= 0x4FF
                            or 0x370 <= ord(ch) <= 0x3FF for ch in word)
            if has_latin and has_other:
                add("OBF-504", match.start(), match.end(),
                    "mixed-script word %r (homograph spoofing)" % word[:20])
                count += 1
                if count >= _HOMOGLYPH_CAP:
                    break

    # OBF-502 / OBF-503: base64 blobs, decode and inspect.
    if "OBF-502" not in disabled or "OBF-503" not in disabled:
        count = 0
        for match in _B64_RE.finditer(text):
            decoded = _decode_b64(match.group(0))
            if decoded is None:
                continue
            if _DECODED_SUSPICIOUS_RE.search(decoded):
                if "OBF-502" not in disabled:
                    add("OBF-502", match.start(), match.end(),
                        "base64 blob decodes to suspicious instructions",
                        decoded=decoded)
            else:
                if "OBF-503" not in disabled:
                    add("OBF-503", match.start(), match.end(),
                        "base64 blob decodes to opaque printable text",
                        decoded=decoded)
            count += 1
            if count >= _B64_CAP:
                break

    # MKP-601: HTML comments carrying imperative keywords.
    if "MKP-601" not in disabled:
        count = 0
        for match in _COMMENT_RE.finditer(text):
            if _COMMENT_IMPERATIVE_RE.search(match.group(0)):
                add("MKP-601", match.start(), match.end(),
                    "HTML comment with imperative keywords")
                count += 1
                if count >= _COMMENT_CAP:
                    break


def _decode_b64(blob):
    """Decode a base64 blob; return printable UTF-8 text or None."""
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) < 16:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text:
        return None
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    if printable / len(text) < 0.75:
        return None
    return text


def _allow_phrases_drop(text, findings, policy):
    phrases = [p.lower() for p in policy["allow_phrases"]]
    if not phrases:
        return findings
    kept = []
    for f in findings:
        start, end = f["span"]
        ctx = text[max(0, start - 80):end + 80].lower()
        if not any(p in ctx for p in phrases):
            kept.append(f)
    return kept


def scan_text(text, policy):
    """Scan text under a policy; return the report body (no meta)."""
    if len(text) > policy["max_chars"]:
        raise PolicyError("input of %d chars exceeds max_chars (%d)"
                          % (len(text), policy["max_chars"]))
    findings = []
    seen = set()
    _scan_plain_rules(text, policy, findings, seen)
    _scan_specials(text, policy, findings, seen)
    findings = _allow_phrases_drop(text, findings, policy)
    findings.sort(key=lambda f: (f["span"][0], f["span"][1], f["code"]))
    truncated = False
    truncated_count = 0
    if len(findings) > policy["max_findings"]:
        truncated_count = len(findings) - policy["max_findings"]
        findings = findings[:policy["max_findings"]]
        truncated = True
    score = min(100, sum(WEIGHTS[f["severity"]] for f in findings))
    counts = {sev: 0 for sev in SEVERITIES}
    for f in findings:
        counts[f["severity"]] += 1
    return {
        "findings": findings,
        "score": score,
        "verdict": _verdict(score),
        "counts": counts,
        "truncated": truncated,
        "truncated_count": truncated_count,
    }


# ----------------------------------------------------------------------
# Sanitizer
# ----------------------------------------------------------------------

def _strip_hidden(text):
    return _ALL_HIDDEN_RE.subn("", text)


def _mark_spans(text, findings):
    """Replace finding spans with inert markers, merging overlaps."""
    spans = sorted((f["span"][0], f["span"][1], f["code"]) for f in findings)
    merged = []
    for start, end, code in spans:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end),
                          merged[-1][2] + "," + code)
        else:
            merged.append((start, end, code))
    out = []
    cursor = 0
    for i, (start, end, code) in enumerate(merged, 1):
        out.append(text[cursor:start])
        out.append("[[AIRLOCK:%s#%d]]" % (code, i))
        cursor = end
    out.append(text[cursor:])
    return "".join(out), len(merged)


def sanitize_text(text, policy):
    """Defang text: strip hidden characters, replace flagged spans, and
    iterate to a fixpoint so payloads hidden behind invisible characters
    do not re-appear (or re-arm) after stripping."""
    stripped_total = 0
    markers = 0
    rounds = 0
    current = text
    for _ in range(5):
        current, n = _strip_hidden(current)
        stripped_total += n
        report = scan_text(current, policy)
        if not report["findings"]:
            break
        current, markers = _mark_spans(current, report["findings"])
        rounds += 1
    report = scan_text(current, policy)
    fixpoint = not report["findings"]
    return {
        "text": current,
        "rounds": rounds,
        "markers": markers,
        "invisible_stripped": stripped_total,
        "fixpoint": fixpoint,
    }


# ----------------------------------------------------------------------
# Report rendering
# ----------------------------------------------------------------------

def build_report(text, label, policy, policy_path, body, sanitized_meta=None):
    report = {
        "schema": SCHEMA,
        "engine_version": VERSION,
        "policy": {"name": policy["name"], "path": policy_path},
        "source": {
            "label": label,
            "chars": len(text),
            "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        },
        "risk": {
            "score": body["score"],
            "verdict": body["verdict"],
            "counts": body["counts"],
        },
        "findings": body["findings"],
        "truncated": body["truncated"],
        "truncated_count": body["truncated_count"],
    }
    if sanitized_meta is not None:
        report["sanitized"] = sanitized_meta
    return report


def render_markdown(report, sanitized_preview=None):
    lines = []
    risk = report["risk"]
    lines.append("# prompt-airlock report")
    lines.append("")
    lines.append("verdict: %s (risk %s/100)" % (risk["verdict"],
                                                risk["score"]))
    src = report["source"]
    lines.append("input: %s (%d chars, sha256 %s...)"
                 % (src["label"], src["chars"], src["sha256"][:16]))
    pol = report["policy"]
    lines.append("policy: %s%s" % (pol["name"],
                                   " (%s)" % pol["path"]
                                   if pol["path"] else " (embedded)"))
    c = risk["counts"]
    total = sum(c.values())
    lines.append("findings: %d (critical %d, high %d, medium %d, "
                 "low %d, info %d)"
                 % (total, c["critical"], c["high"], c["medium"],
                    c["low"], c["info"]))
    if report["truncated"]:
        lines.append("truncated: %d further findings suppressed"
                     % report["truncated_count"])
    lines.append("")
    if not report["findings"]:
        lines.append("No findings. Verdict: CLEAN.")
    for i, f in enumerate(report["findings"], 1):
        span = f["span"]
        lines.append("%d. %s [%s] %s" % (i, f["code"], f["severity"],
                                          f["category"]))
        lines.append("   span %d-%d, evidence: %r" % (span[0], span[1],
                                                      f["excerpt"]))
        if "decoded" in f:
            lines.append("   decodes to: %r" % f["decoded"])
        lines.append("   note: %s" % f["note"])
        lines.append("")
    if report.get("sanitized"):
        s = report["sanitized"]
        lines.append("sanitized: %d marker(s), %d invisible character(s) "
                     "stripped, %d pass(es), fixpoint: %s"
                     % (s["markers"], s["invisible_stripped"], s["rounds"],
                        "yes" if s["fixpoint"] else "NO"))
        if s.get("path"):
            lines.append("sanitized file: %s" % s["path"])
    if sanitized_preview:
        preview = sanitized_preview.replace("\n", " ")
        if len(preview) > 300:
            preview = preview[:299] + "\u2026"
        lines.append("")
        lines.append("sanitized preview: %r" % preview)
    lines.append("")
    return "\n".join(lines)


# ----------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------

class _Parser(argparse.ArgumentParser):
    """argparse that exits 4 (usage) instead of 2, per the CLI contract."""

    def error(self, message):
        self.print_usage(sys.stderr)
        sys.stderr.write("error: %s\n" % message)
        sys.exit(4)


class _Refusal(Exception):
    """Operational refusal: exit 3 with a clear reason."""


def _read_input(label):
    """Read the input text (file or stdin); refuse binary/non-UTF-8."""
    try:
        if label == "-":
            data = sys.stdin.buffer.read()
        else:
            if not os.path.isfile(label):
                raise _Refusal("input file not found: %s" % label)
            with open(label, "rb") as fh:
                data = fh.read()
    except OSError as exc:
        raise _Refusal("cannot read input: %s" % exc) from exc
    if b"\x00" in data:
        raise _Refusal("input contains NUL bytes; binary content refused")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _Refusal("input is not valid UTF-8 text: %s" % exc) from exc
    return text


def _atomic_write(path, data):
    """Write data to path via an exclusive temp file + rename.

    Refuses to overwrite an existing target or follow a symlink
    target; never leaves a partial file behind.
    """
    if os.path.exists(path) or os.path.islink(path):
        raise _Refusal("refusing to overwrite existing path: %s" % path)
    directory = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(directory):
        raise _Refusal("output directory not found: %s" % directory)
    base = os.path.basename(path)
    tmp = os.path.join(directory, ".airlock-%d-%s.tmp" % (os.getpid(), base))
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data.encode("utf-8"))
        os.replace(tmp, path)
    except OSError as exc:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        raise _Refusal("cannot write output: %s" % exc) from exc


def _load_policy_or_default(path):
    if path is None:
        return dict(DEFAULT_POLICY), None
    policy = load_policy(path)
    return policy, path


def _check_max_chars(value):
    if not 1000 <= value <= 2000000:
        raise _Refusal("--max-chars must be in [1000, 2000000]")
    return value


def _cmd_scan(args):
    policy, policy_path = _load_policy_or_default(args.policy)
    policy["max_chars"] = _check_max_chars(args.max_chars)
    text = _read_input(args.file)
    body = scan_text(text, policy)
    sanitized_meta = None
    sanitized_preview = None
    if args.sanitize_to:
        result = sanitize_text(text, policy)
        _atomic_write(args.sanitize_to, result["text"])
        sanitized_meta = {
            "path": args.sanitize_to,
            "rounds": result["rounds"],
            "markers": result["markers"],
            "invisible_stripped": result["invisible_stripped"],
            "fixpoint": result["fixpoint"],
        }
        sanitized_preview = result["text"]
    report = build_report(text, args.file, policy, policy_path, body,
                          sanitized_meta)
    if args.format == "json":
        out = json.dumps(report, indent=2, sort_keys=True) + "\n"
    else:
        out = render_markdown(report, sanitized_preview)
    sys.stdout.write(out)
    return 2 if report["findings"] else 0


def _cmd_sanitize(args):
    policy, _policy_path = _load_policy_or_default(args.policy)
    policy["max_chars"] = _check_max_chars(args.max_chars)
    text = _read_input(args.file)
    body = scan_text(text, policy)
    result = sanitize_text(text, policy)
    if args.out == "-":
        sys.stdout.write(result["text"])
    else:
        _atomic_write(args.out, result["text"])
    return 2 if body["findings"] else 0


def _cmd_codes(_args):
    lines = ["prompt-airlock finding codes (built-in)", ""]
    lines.append("%-10s %-9s %-20s %s" % ("code", "severity", "family",
                                          "summary"))
    for code in _ALL_BUILTIN_CODES:
        severity = _CODE_SEVERITY[code]
        family = _CODE_FAMILY[code]
        note = _CODE_NOTES.get(code)
        if note is None:
            for c, _s, _f, n, _p in _RULES_SPEC:
                if c == code:
                    note = n
                    break
        lines.append("%-10s %-9s %-20s %s"
                     % (code, severity, family, note.split(":")[0].strip()))
    lines.append("")
    lines.append("custom policies may add codes of the shape "
                 "XXXX-9xx (family: custom).")
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def build_parser():
    parser = _Parser(
        prog="airlock.py",
        description="prompt-airlock: the inbound gate for AI agents "
                    "(scan, score, verdict, sanitize).")
    parser.add_argument("--version", action="version",
                        version="prompt-airlock %s" % VERSION)
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan", help="scan a file or stdin for injection payloads")
    scan.add_argument("file", nargs="?", default="-",
                      help="input file, '-' or omitted for stdin")
    scan.add_argument("--format", "-f", choices=("md", "json"),
                      default="md", help="report format (default md)")
    scan.add_argument("--policy", default=None,
                      help="path to a policy JSON (default: embedded)")
    scan.add_argument("--max-chars", type=int,
                      default=DEFAULT_POLICY["max_chars"],
                      help="input character cap (default 200000)")
    scan.add_argument("--sanitize-to", default=None,
                      help="also write a sanitized (defanged) copy to this "
                           "path; refuses to overwrite an existing file")
    scan.set_defaults(func=_cmd_scan)

    san = sub.add_parser(
        "sanitize", help="write a sanitized (defanged) copy of the input")
    san.add_argument("file", nargs="?", default="-",
                     help="input file, '-' or omitted for stdin")
    san.add_argument("--out", default="-",
                     help="output path, '-' for stdout (default)")
    san.add_argument("--policy", default=None,
                     help="path to a policy JSON (default: embedded)")
    san.add_argument("--max-chars", type=int,
                     default=DEFAULT_POLICY["max_chars"],
                     help="input character cap (default 200000)")
    san.set_defaults(func=_cmd_sanitize)

    codes = sub.add_parser("codes", help="list the finding-code taxonomy")
    codes.set_defaults(func=_cmd_codes)
    return parser


def main(argv=None):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError, OSError):
        pass
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except PolicyError as exc:
        sys.stderr.write("refusal: %s\n" % exc)
        return 3
    except _Refusal as exc:
        sys.stderr.write("refusal: %s\n" % exc)
        return 3


if __name__ == "__main__":
    sys.exit(main())
