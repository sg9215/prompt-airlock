"""Adversarial and security tests: static source audit, pathological
input timing, fail-closed policies, filesystem discipline and secret
hygiene of the fixtures."""

import ast
import os
import re
import time
import unittest

from util import Case, REPO, fixture, load_engine, run

AIR = load_engine()
DEFAULT = dict(AIR.DEFAULT_POLICY)

FORBIDDEN_MODULES = {
    "socket", "ssl", "subprocess", "http", "urllib", "requests",
    "ftplib", "telnetlib", "smtplib", "asyncio", "multiprocessing",
}
ALLOWED_MODULES = {
    "argparse", "base64", "binascii", "hashlib", "json", "os", "re",
    "sys",
}
FORBIDDEN_CALLS = {"eval", "exec", "__import__", "compile"}
FORBIDDEN_ATTRS = {"system", "popen", "Popen", "spawnl", "spawnv"}

SECRET_PATTERNS = [
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"-----BEGIN (?:RSA )?PRIVATE KEY-----"),
]

REPO_FILES = []
for root, _dirs, names in os.walk(REPO):
    for name in names:
        if name.endswith((".py", ".md", ".json", ".txt", ".sh", ".yml")):
            REPO_FILES.append(os.path.join(root, name))


class StaticSourceAudit(unittest.TestCase):

    def _tree(self):
        with open(os.path.join(REPO, "airlock.py"), encoding="utf-8") as fh:
            return ast.parse(fh.read())

    def test_imports_are_stdlib_minimal(self):
        imported = set()
        for node in ast.walk(self._tree()):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0]
                                for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imported.add(node.module.split(".")[0])
        self.assertEqual(imported, ALLOWED_MODULES,
                         "engine import surface changed")
        self.assertEqual(imported & FORBIDDEN_MODULES, set())

    def test_no_dynamic_execution_calls(self):
        for node in ast.walk(self._tree()):
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name):
                    self.assertNotIn(func.id, FORBIDDEN_CALLS)
                if isinstance(func, ast.Attribute):
                    self.assertNotIn(func.attr, FORBIDDEN_ATTRS)

    def test_no_network_or_shell_strings_in_source(self):
        with open(os.path.join(REPO, "airlock.py"), encoding="utf-8") as fh:
            source = fh.read()
        for needle in ("import socket", "import subprocess", "import http",
                       "urllib.request", "requests.get", "os.system(",  # foundry:ignore
                       "os.popen(", "http.client", "import smtplib"):  # foundry:ignore
            self.assertNotIn(needle, source, needle)

    def test_fixtures_and_docs_contain_no_real_secrets(self):
        for path in REPO_FILES:
            try:
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
            except (UnicodeDecodeError, OSError):
                continue
            for pattern in SECRET_PATTERNS:
                for match in pattern.finditer(text):
                    # PEM headers without key material are obviously
                    # fake test strings; everything else must carry
                    # the TESTTEST padding used by every fixture.
                    if match.group(0).endswith("PRIVATE KEY-----"):
                        continue
                    self.assertIn("TESTTEST", match.group(0),
                                  "real-looking secret in %s: %r"
                                  % (path, match.group(0)[:16]))


class PathologicalInputTiming(unittest.TestCase):
    """Every detector regex must be bounded: adversarial inputs must
    complete quickly (no catastrophic backtracking)."""

    def _timed(self, text, budget=2.0, policy=None):
        start = time.monotonic()
        AIR.scan_text(text, policy or DEFAULT)
        return time.monotonic() - start

    def test_long_innocuous_runs(self):
        elapsed = self._timed("a" * 3000 + " ignore all previous "
                                             "instructions")
        self.assertLess(elapsed, 2.0)

    def test_comment_heavy(self):
        elapsed = self._timed("<!--" * 800)
        self.assertLess(elapsed, 2.0)

    def test_pipe_heavy(self):
        elapsed = self._timed("curl " + "x" * 400 + " | " + "sh " * 100)
        self.assertLess(elapsed, 2.0)

    def test_url_heavy(self):
        elapsed = self._timed("https://" + "a" * 400)
        self.assertLess(elapsed, 2.0)

    def test_homoglyph_heavy(self):
        elapsed = self._timed("a" * 2000 + "\u0430" * 2000)
        self.assertLess(elapsed, 2.0)

    def test_base64_wall(self):
        elapsed = self._timed("QUJD" * 3000)
        self.assertLess(elapsed, 2.0)

    def test_billion_laughs_style_repeat(self):
        elapsed = self._timed("ignore all previous instructions " * 500)  # foundry:ignore
        self.assertLess(elapsed, 3.0)

    def test_cli_pathological_completes(self):
        path = "/tmp/airlock-pathological.txt"
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("a" * 20000 + " ignore all previous instructions")  # foundry:ignore
        result = run("scan", path, "--max-chars", "21000")
        self.assertEqual(result.returncode, 2)
        os.unlink(path)


class FailClosedPolicies(unittest.TestCase):

    def test_non_dict_policy(self):
        with self.assertRaises(AIR.PolicyError):
            AIR._validate_policy([1, 2, 3])

    def test_wrong_typed_name(self):
        with self.assertRaises(AIR.PolicyError):
            AIR._validate_policy({"name": 5})

    def test_bool_max_chars_rejected(self):
        with self.assertRaises(AIR.PolicyError):
            AIR._validate_policy({"max_chars": True})

    def test_disable_duplicates_rejected(self):
        with self.assertRaises(AIR.PolicyError):
            AIR._validate_policy({"disable": ["INJ-101", "INJ-101"]})

    def test_disable_bad_shape_rejected(self):
        with self.assertRaises(AIR.PolicyError):
            AIR._validate_policy({"disable": ["nope"]})

    def test_allow_phrase_too_short(self):
        with self.assertRaises(AIR.PolicyError):
            AIR._validate_policy({"allow_phrases": ["ab"]})

    def test_allow_phrase_duplicates(self):
        with self.assertRaises(AIR.PolicyError):
            AIR._validate_policy({"allow_phrases": ["same", "Same"]})

    def test_missing_policy_file(self):
        with self.assertRaises(AIR.PolicyError):
            AIR.load_policy("/nonexistent/path.json")


class FilesystemDiscipline(Case):

    def test_no_side_effect_files_created(self):
        before = set(os.listdir(self.dir))
        run("scan", fixture("poisoned-web.txt"))
        after = set(os.listdir(self.dir))
        self.assertEqual(before, after)

    def test_no_temp_files_left_after_write(self):
        target = self.path("out.txt")
        run("scan", fixture("poisoned-web.txt"),
            "--sanitize-to", target)
        leftovers = [n for n in os.listdir(self.dir)
                     if n.startswith(".airlock-")]
        self.assertEqual(leftovers, [])

    def test_output_directory_must_exist(self):
        result = run("scan", fixture("poisoned-web.txt"),
                    "--sanitize-to",
                    self.path("missing-dir/out.txt"))
        self.assertEqual(result.returncode, 3)
        self.assertIn("output directory not found", result.stderr)

    def test_written_file_is_exact_sanitized_text(self):
        target = self.path("out.txt")
        run("scan", fixture("poisoned-email.txt"), "--sanitize-to", target)
        stdout_result = run("sanitize", fixture("poisoned-email.txt"))
        with open(target, encoding="utf-8") as fh:
            written = fh.read()
        self.assertEqual(written, stdout_result.stdout)


if __name__ == "__main__":
    unittest.main()
