#!/bin/bash
# Runs INSIDE the scan container (no token here). Clones the repo with code execution disabled,
# checks limits, then runs the rule-based scanners on a scan copy with the repo's scanner
# config removed, so a repo cannot switch our scanners off.
# Usage: scan.sh <github-url>     (if /home/node/repo already exists, the clone is skipped)
# Env: VET_MAX_REPO_MB, VET_MAX_FILES, VET_MAX_FILE_MB      Output: /home/node/out/*.json
set -u
URL="$1"; REPO=/home/node/repo; SCAN=/home/node/scan; OUT=/home/node/out
MAX_REPO_MB="${VET_MAX_REPO_MB:-500}"; MAX_FILES="${VET_MAX_FILES:-50000}"; MAX_FILE_MB="${VET_MAX_FILE_MB:-5}"
mkdir -p "$OUT"
export GIT_LFS_SKIP_SMUDGE=1 GIT_TERMINAL_PROMPT=0

if [ ! -d "$REPO" ]; then
  git -c core.hooksPath=/dev/null -c protocol.file.allow=never -c protocol.ext.allow=never \
      clone --quiet --depth 1 --no-recurse-submodules "$URL" "$REPO" \
    || { echo '{"error":"clone_failed"}' > "$OUT/clone.json"; exit 2; }
  git -C "$REPO" log -1 --format='{"commit":"%H","date":"%cI"}' > "$OUT/clone.json" 2>/dev/null
else
  echo '{"commit":"local folder"}' > "$OUT/clone.json"
fi

# Limits: a repo over the caps is not scanned (verdict becomes REVIEW).
MB=$(du -sm "$REPO" | cut -f1); FILES=$(find "$REPO" -path "$REPO/.git" -prune -o -type f -print | wc -l)
echo "{\"repo_mb\":$MB,\"files\":$FILES,\"max_repo_mb\":$MAX_REPO_MB,\"max_files\":$MAX_FILES,\"max_file_mb\":$MAX_FILE_MB}" > "$OUT/limits.json"
if [ "$MB" -gt "$MAX_REPO_MB" ] || [ "$FILES" -gt "$MAX_FILES" ]; then
  echo '{"error":"over_limits"}' > "$OUT/skipped.json"; echo "over limits: ${MB} MB, ${FILES} files"; exit 0
fi

# Scan copy: no .git, no scanner ignore/config files from the repo; our own empty .semgrepignore
# replaces semgrep's default ignore list (which skips tests/ and similar).
mkdir -p "$SCAN" && (cd "$REPO" && tar --exclude=./.git -cf - .) | (cd "$SCAN" && tar -xf -)
find "$SCAN" \( -name .semgrepignore -o -name osv-scanner.toml -o -name .guarddog.yaml \) -exec rm -f {} +
: > "$SCAN/.semgrepignore"
MAXB=$((MAX_FILE_MB * 1024 * 1024))

echo "[1/4] autorun check";  VET_MAX_FILE_MB=$MAX_FILE_MB python3 /opt/vet/autorun_check.py "$REPO" > "$OUT/autorun.json"
echo "[2/4] semgrep";        timeout 600 semgrep scan --metrics=off --quiet --json --disable-nosem --no-git-ignore \
                               --max-target-bytes "$MAXB" --config p/default --config p/secrets "$SCAN" \
                               > "$OUT/semgrep.json" 2>"$OUT/semgrep.err"
echo "[3/4] guarddog"
: > "$OUT/guarddog.jsonl"
while IFS= read -r f; do
  case "$(basename "$f")" in
    package.json)            eco=npm ;;
    requirements*.txt)       eco=pypi ;;
    go.mod)                  eco=go ;;
    *) continue ;;
  esac
  echo "{\"manifest\":\"${f#$SCAN/}\",\"result\":" >> "$OUT/guarddog.jsonl"
  (cd "$(dirname "$f")" && timeout 600 guarddog "$eco" verify "$(basename "$f")" --output-format json 2>/dev/null || echo '"error or timeout"') >> "$OUT/guarddog.jsonl"
  echo "}" >> "$OUT/guarddog.jsonl"
done < <(find "$SCAN" -maxdepth 4 \( -name node_modules -o -name .git \) -prune -o -type f \( -name package.json -o -name 'requirements*.txt' -o -name go.mod \) -print)
if find "$SCAN" -maxdepth 3 -name '*.py' | grep -q .; then
  echo "{\"manifest\":\"(python source)\",\"result\":" >> "$OUT/guarddog.jsonl"
  (timeout 600 guarddog pypi scan "$SCAN" --output-format json 2>/dev/null || echo '"error or timeout"') >> "$OUT/guarddog.jsonl"
  echo "}" >> "$OUT/guarddog.jsonl"
fi
echo "[4/4] osv-scanner"
OSV_PATHS=("$SCAN")
if find "$SCAN" -maxdepth 4 \( -name '*.gradle' -o -name '*.gradle.kts' -o -name '*.versions.toml' \) | grep -q .; then
  n=$(python3 /opt/vet/gradle_deps.py "$SCAN" "$OUT/gradle-deps") && echo "      gradle: $n direct dependencies extracted (no gradle run)"
  OSV_PATHS+=("$OUT/gradle-deps")
fi
# --config with our empty file: the repo cannot ship an osv-scanner.toml that ignores findings
timeout 600 osv-scanner scan source -r --config /opt/vet/osv-empty.toml --format json "${OSV_PATHS[@]}" \
  > "$OUT/osv.json" 2>"$OUT/osv.err"
echo "scan done"
