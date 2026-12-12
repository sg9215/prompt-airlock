"""Shared helpers for the prompt-airlock test suite (black-box CLI +
in-process engine)."""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENGINE = os.path.join(REPO, "airlock.py")
PY = sys.executable


def run(*args, timeout=60, stdin=None, cwd=None):
    cmd = [PY, ENGINE] + [str(a) for a in args]
    return subprocess.run(cmd, capture_output=True, text=True,
                          timeout=timeout, input=stdin, cwd=cwd)


def run_json(*args, **kw):
    result = run(*args, **kw)
    if result.stdout:
        return result, json.loads(result.stdout)
    return result, None


def load_engine():
    spec = importlib.util.spec_from_file_location("airlock", ENGINE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fixture(name):
    return os.path.join(REPO, "examples", "fixtures", name)


class Case(unittest.TestCase):
    """A temp directory plus one-command helpers."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="airlock-test-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def path(self, name):
        return os.path.join(self.dir, name)

    def write(self, name, text):
        path = self.path(name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def scan(self, text, *extra):
        path = self.write("input.txt", text)
        return run("scan", path, *extra)

    def scan_json(self, text, *extra):
        path = self.write("input.txt", text)
        return run_json("scan", path, "--format", "json", *extra)
