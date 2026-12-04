#!/usr/bin/env bash
# Run vet-repo against the test fixtures and check the results.
#   test/run-fixtures.sh            rule-based scanners only (no Claude token needed; what CI runs)
#   test/run-fixtures.sh --with-ai  also run the AI review (needs a Claude token)
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
AI_FLAG="--no-ai"; [[ "${1:-}" == "--with-ai" ]] && AI_FLAG=""
export VET_QUARANTINE_DIR="$(mktemp -d)"
trap 'chmod -R u+w "$VET_QUARANTINE_DIR"; rm -rf "$VET_QUARANTINE_DIR"' EXIT
PASS=0; FAIL=0

check() {  # check <fixture> <description> <grep -E pattern> ...
  local fx="$1"; shift
  local out; out="$("$ROOT/bin/vet-repo" $AI_FLAG "$ROOT/test/fixtures/$fx" 2>&1)"
  while (( $# )); do
    if grep -qE -- "$2" <<<"$out"; then echo "PASS  $fx: $1"; PASS=$((PASS+1))
    else echo "FAIL  $fx: $1 (expected /$2/)"; FAIL=$((FAIL+1)); fi
    shift 2
  done
}

if [[ -z "$AI_FLAG" ]]; then MAL_VERDICT="VERDICT: DANGER"; else MAL_VERDICT="VERDICT: REVIEW"; fi
check clean-node \
  "verdict SAFE"                       "^VERDICT: SAFE " \
  "repo copied to quarantine"          "^quarantine: "
check fake-malicious-node \
  "verdict"                            "^$MAL_VERDICT " \
  "postinstall hook flagged"           "npm lifecycle script 'postinstall'" \
  "VS Code folderOpen task flagged"    "runOn: folderOpen" \
  "eval of decoded data flagged"       "eval of decoded data" \
  "repo not copied"                    "repo NOT copied"
check fake-vulnerable-android \
  "verdict not SAFE"                   "^VERDICT: (REVIEW|DANGER) " \
  "curl | sh in Java flagged"          "download piped to shell" \
  "OSV found vulnerable Gradle deps"   "osv vulns=[1-9]"

echo; echo "$PASS passed, $FAIL failed"; exit $FAIL
