#!/bin/bash
# Runs INSIDE the container. Clones the repo with code execution disabled, runs the rule-based scanners.
# Usage: scan.sh <github-url>   Output: /home/node/out/*.json
set -u
URL="$1"; REPO=/home/node/repo; OUT=/home/node/out
mkdir -p "$OUT"
export GIT_LFS_SKIP_SMUDGE=1 GIT_TERMINAL_PROMPT=0
[ -d "$REPO" ] || git -c core.hooksPath=/dev/null -c protocol.file.allow=never -c protocol.ext.allow=never \
    clone --quiet --depth 1 --no-recurse-submodules "$URL" "$REPO" || { echo '{"error":"clone failed"}' > "$OUT/clone.json"; exit 2; }
git -C "$REPO" log -1 --format='{"commit":"%H","date":"%cI"}' > "$OUT/clone.json" 2>/dev/null || echo '{"commit":"local folder"}' > "$OUT/clone.json"

echo "[1/4] autorun check";  python3 /opt/vet/autorun_check.py "$REPO" > "$OUT/autorun.json"
echo "[2/4] semgrep";        timeout 600 semgrep scan --metrics=off --quiet --json \
                               --config p/default --config p/secrets "$REPO" > "$OUT/semgrep.json" 2>"$OUT/semgrep.err"
echo "[3/4] guarddog"
: > "$OUT/guarddog.jsonl"
while IFS= read -r f; do
  case "$(basename "$f")" in
    package.json)            eco=npm ;;
    requirements*.txt)       eco=pypi ;;
    go.mod)                  eco=go ;;
    *) continue ;;
  esac
  echo "{\"manifest\":\"${f#$REPO/}\",\"result\":" >> "$OUT/guarddog.jsonl"
  (cd "$(dirname "$f")" && timeout 600 guarddog "$eco" verify "$(basename "$f")" --output-format json 2>/dev/null || echo '"error or timeout"') >> "$OUT/guarddog.jsonl"
  echo "}" >> "$OUT/guarddog.jsonl"
done < <(find "$REPO" -maxdepth 4 \( -name node_modules -o -name .git \) -prune -o -type f \( -name package.json -o -name 'requirements*.txt' -o -name go.mod \) -print)
if find "$REPO" -maxdepth 3 -name '*.py' -not -path '*/.git/*' | grep -q .; then
  echo "{\"manifest\":\"(python source)\",\"result\":" >> "$OUT/guarddog.jsonl"
  (timeout 600 guarddog pypi scan "$REPO" --output-format json 2>/dev/null || echo '"error or timeout"') >> "$OUT/guarddog.jsonl"
  echo "}" >> "$OUT/guarddog.jsonl"
fi
echo "[4/4] osv-scanner"
OSV_PATHS=("$REPO")
if find "$REPO" -maxdepth 4 -not -path '*/.git/*' \( -name '*.gradle' -o -name '*.gradle.kts' -o -name '*.versions.toml' \) | grep -q .; then
  n=$(python3 /opt/vet/gradle_deps.py "$REPO" "$OUT/gradle-deps") && echo "      gradle: $n direct dependencies extracted (no gradle run)"
  OSV_PATHS+=("$OUT/gradle-deps")
fi
timeout 600 osv-scanner scan source -r --format json "${OSV_PATHS[@]}" > "$OUT/osv.json" 2>"$OUT/osv.err"
echo "scan done"
