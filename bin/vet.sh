#!/usr/bin/env bash
# Vet a GitHub repo (or local folder) for malware inside a throwaway container.
# Usage: vet.sh [--no-ai] <https://github.com/owner/repo | local-folder>
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/config.sh"

NO_AI=""
[[ "${1:-}" == "--no-ai" ]] && { NO_AI=1; shift; }
URL="${1:-}"; URL="${URL%/}"; LOCAL=""
if [[ -n "$URL" && -d "$URL" ]]; then
  LOCAL="$(cd "$URL" && pwd)"; NAME="local__$(basename "$LOCAL")"
else
  URL="${URL%.git}"
  [[ "$URL" =~ ^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$ ]] \
    || { echo "Usage: vet.sh [--no-ai] <https://github.com/owner/repo | local-folder>"; exit 1; }
  NAME="${BASH_REMATCH[1]}__${BASH_REMATCH[2]}"
fi

docker info >/dev/null 2>&1 || { echo "Docker is not running. Start Docker, or run /vet-repo-setup."; exit 1; }
if ! docker image inspect "$VET_IMAGE" >/dev/null 2>&1; then
  if [[ "$VET_IMAGE" == "$VET_LOCAL_IMAGE" ]]; then
    echo "Building $VET_IMAGE (first run only, about 5 min)..."
    docker build -q -t "$VET_LOCAL_IMAGE" "$VET_ROOT/docker" >/dev/null
  else
    echo "Image $VET_IMAGE not found locally. Run: $VET_ROOT/bin/image.sh prebuilt"; exit 1
  fi
fi
[[ -n "$NO_AI" ]] || load_token

Q="$VET_QUARANTINE_DIR/$NAME-$(date +%Y%m%d-%H%M%S)"
CID="vet-$$-$RANDOM"
trap 'docker rm -f "$CID" >/dev/null 2>&1 || true' EXIT

docker run -d --name "$CID" --cap-drop ALL --security-opt no-new-privileges \
  --memory 4g --pids-limit 512 "$VET_IMAGE" sleep 3600 >/dev/null
[[ -n "$LOCAL" ]] && docker cp -q "$LOCAL" "$CID:/home/node/repo"   # scan.sh skips the clone when repo exists
docker exec "$CID" bash /opt/vet/scan.sh "$URL" || true
mkdir -p "$Q"

if [[ -n "$NO_AI" ]]; then
  echo '{"verdict":"SAFE","summary":"AI review skipped (--no-ai). Verdict is from the rule-based scanners only.","findings":[]}' > "$Q/ai.raw"
else
  echo "[AI] read-only review"
  docker exec -e CLAUDE_CODE_OAUTH_TOKEN -e ANTHROPIC_API_KEY -w /home/node "$CID" sh -c \
    'claude -p "$(cat /opt/vet/review_prompt.md)" --add-dir /home/node/repo /home/node/out --setting-sources user \
     --allowedTools "Read,Grep,Glob" --disallowedTools "Bash,Edit,Write,NotebookEdit,WebFetch,WebSearch,Task,Agent" \
     --max-turns 60' > "$Q/ai.raw" 2>&1 || true
fi
unset CLAUDE_CODE_OAUTH_TOKEN ANTHROPIC_API_KEY
docker cp -q "$Q/ai.raw" "$CID:/home/node/out/ai.json"
docker exec "$CID" python3 /opt/vet/excerpts.py || true
docker cp -q "$CID:/home/node/out" "$Q/report"

echo
VERDICT_OUT="$(python3 -I "$VET_ROOT/bin/verdict.py" "$Q/report" "$URL" || true)"
echo "$VERDICT_OUT" | tee "$Q/report/summary.txt"
if [[ "$VERDICT_OUT" == "VERDICT: SAFE "* ]]; then
  docker cp -q "$CID:/home/node/repo" "$Q/repo"
  chmod -R a-w "$Q/repo"
  echo "quarantine: $Q/repo (read-only)"
  echo "code dir: $VET_CODE_DIR"
else
  echo "repo NOT copied to host (verdict not SAFE). Report only: $Q/report"
fi
