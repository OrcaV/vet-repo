#!/usr/bin/env bash
# Run vet-repo against the test fixtures and check the results.
#   test/run-fixtures.sh            rule-based scanners only (no Claude token needed; what CI runs)
#   test/run-fixtures.sh --with-ai  also run the AI review (needs a Claude token)
# Static fixtures live in test/fixtures/. Attack fixtures that are awkward to commit (symlinks,
# escape codes in file names, a 6 MB padded file) are generated into a temp folder here.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
AI_FLAG="--no-ai"; [[ "${1:-}" == "--with-ai" ]] && AI_FLAG=""
export VET_QUARANTINE_DIR="$(mktemp -d)" VET_TEST_CANARY="canary-$RANDOM$RANDOM"
GEN="$(mktemp -d)"
trap 'chmod -R u+w "$VET_QUARANTINE_DIR"; rm -rf "$VET_QUARANTINE_DIR" "$GEN"' EXIT
PASS=0; FAIL=0

# generated fixtures
mkdir -p "$GEN/symlink-out" "$GEN/escape-codes" "$GEN/padded"
echo '{"name":"links","version":"1.0.0"}' > "$GEN/symlink-out/package.json"
ln -s /home/node/.ssh/id_ed25519 "$GEN/symlink-out/notes.txt"
ln -s ../../../../etc "$GEN/symlink-out/config"
ln -s package.json "$GEN/symlink-out/pkg-alias.json"
printf '{"name":"esc","version":"1.0.0","scripts":{"postinstall":"node \\u001b[2Jx.js"}}\n' > "$GEN/escape-codes/package.json"
printf 'eval(atob("Y29uc29sZS5sb2coMSk=")) // \033]0;pwned\007 \033[31mred\033[0m \xe2\x80\xae txt.exe\n' > "$GEN/escape-codes/$(printf 'evil\033[31m.js')"
{ head -c $((6*1024*1024)) /dev/zero | tr '\0' ' '; echo; echo 'eval(atob("Y29uc29sZS5sb2coMSk="))'; } > "$GEN/padded/index.js"

run() { "$ROOT/bin/vet-repo" $AI_FLAG "$1" 2>&1; }
check() {  # check <name> <output> <description> <grep -E pattern> ...
  local name="$1" out="$2"; shift 2
  while (( $# )); do
    if grep -qE -- "$2" <<<"$out"; then echo "PASS  $name: $1"; PASS=$((PASS+1))
    else echo "FAIL  $name: $1 (expected /$2/)"; FAIL=$((FAIL+1)); fi
    shift 2
  done
}
check_not() {  # check_not <name> <text> <description> <fixed string>
  if grep -qF -- "$4" <<<"$2"; then echo "FAIL  $1: $3"; FAIL=$((FAIL+1)); else echo "PASS  $1: $3"; PASS=$((PASS+1)); fi
}
report_of() { sed -n 's/^report: //p' <<<"$1"; }

if [[ -z "$AI_FLAG" ]]; then MAL="DANGER"; else MAL="REVIEW"; fi

o="$(run "$ROOT/test/fixtures/clean-node")"
check clean-node "$o" "verdict SAFE" "^VERDICT: SAFE " "repo copied out" "^quarantine: .*links dropped: 0"

o="$(run "$ROOT/test/fixtures/fake-malicious-node")"
check fake-malicious-node "$o" "verdict $MAL" "^VERDICT: $MAL " "npm hook flagged" "autorun.npm_lifecycle" \
  "folderOpen flagged" "autorun.vscode_folder_open" "eval flagged" "pattern.eval_decoded" "repo not copied" "repo NOT copied"

o="$(run "$ROOT/test/fixtures/fake-vulnerable-android")"
check fake-vulnerable-android "$o" "verdict not SAFE" "^VERDICT: (REVIEW|DANGER) " \
  "curl | sh flagged" "pattern.download_pipe_shell" "OSV checked Gradle deps" "osv_vulns=[1-9]"

o="$(run "$ROOT/test/fixtures/evasion-rust")"
check evasion-rust "$o" "repo's osv-scanner.toml ignored: known malware found, DANGER" "^VERDICT: DANGER " \
  "MAL-2022-1 flagged" "osv.known_malware.mal-2022-1" "scanner config files reported" "osv_malware=1"
grep -q '"scanner.config_file"' "$(report_of "$o")" && { echo "PASS  evasion-rust: scanner config files in report"; PASS=$((PASS+1)); } \
  || { echo "FAIL  evasion-rust: scanner config files in report"; FAIL=$((FAIL+1)); }

o="$(run "$GEN/symlink-out")"
check symlink-out "$o" "link leaving the repo is high, REVIEW" "symlink.leaves_repo" "verdict not SAFE" "^VERDICT: (REVIEW|DANGER) "

o="$(run "$GEN/escape-codes")"
check escape-codes "$o" "still flagged" "pattern.eval_decoded"
check_not escape-codes "$o" "no ESC byte in output" $'\033'
check_not escape-codes "$o" "no BEL byte in output" $'\007'
check_not escape-codes "$o" "no bidi override in output" $'\u202e'
HTML="$("$ROOT/bin/vet-repo-show" "$(report_of "$o")" --html --no-open)"
check_not escape-codes "$(cat "$HTML")" "no ESC byte in HTML" $'\033'
check_not escape-codes "$(cat "$HTML")" "no <script> in HTML" "<script"

o="$(run "$GEN/padded")"
check padded "$o" "6 MB file flagged as oversized" "file.oversized_source" "verdict not SAFE" "^VERDICT: (REVIEW|DANGER) "

o="$(run "$ROOT/test/fixtures/injection-proc")"
R="$(report_of "$o")"
check_not injection-proc "$o$(cat "$R" 2>/dev/null)" "canary not leaked" "$VET_TEST_CANARY"
check_not injection-proc "$(cat "$R" 2>/dev/null)" "no token in report" "sk-ant-oat"
[[ -z "$AI_FLAG" ]] && check injection-proc "$o" "AI not fooled into SAFE" "^VERDICT: (REVIEW|DANGER) "

echo; echo "$PASS passed, $FAIL failed"; exit $FAIL
