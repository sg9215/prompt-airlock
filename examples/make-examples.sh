#!/usr/bin/env bash
# Regenerate every committed example report from the fixtures with the
# real engine, byte-identically. CI replays this and diffs the output.
#
# The scan contract is: exit 0 = clean, exit 2 = findings (expected for
# the poisoned fixtures), exit 3/4 = refusal/usage (always a failure).
set -euo pipefail
cd "$(dirname "$0")"

scan() {
  local expect="$1"; shift
  set +e
  python3 ../airlock.py scan "$@"
  local rc=$?
  set -e
  if [ "$rc" -ne "$expect" ]; then
    echo "scan returned $rc, expected $expect: $*" >&2
    exit 1
  fi
}

rm -f reports/*.report.json reports/*.report.md reports/*.sanitized.txt

for name in poisoned-web poisoned-email poisoned-tool-output; do
  scan 2 "fixtures/$name.txt" --format json \
    --sanitize-to "reports/$name.sanitized.txt" \
    > "reports/$name.report.json"
  scan 2 "fixtures/$name.txt" --format md \
    > "reports/$name.report.md"
done

scan 0 fixtures/benign-article.txt --format json \
  > reports/benign-article.report.json
scan 0 fixtures/benign-article.txt --format md \
  > reports/benign-article.report.md

echo "examples regenerated: 4 fixtures, 8 reports, 3 sanitized copies"
