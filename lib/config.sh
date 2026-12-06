# Sourced by bin/vet-repo, bin/vet-repo-doctor and bin/vet-repo-image. Loads settings in this order (first one wins):
#   1. environment variables   2. config file   3. defaults below
# The config file is parsed, never executed: only VET_*=value lines are read.

VET_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VET_CONFIG="${VET_CONFIG:-${XDG_CONFIG_HOME:-$HOME/.config}/vet-repo/config}"

# Published image and the identity that signs it (GitHub Actions release workflow of this repo).
VET_PUBLISHED_IMAGE="${VET_PUBLISHED_IMAGE:-docker.io/earthpv/vet-repo}"
VET_SIGNER_IDENTITY='^https://github.com/OrcaV/vet-repo/.github/workflows/release.yml@refs/(tags/v.+|heads/main)$'
VET_SIGNER_ISSUER='https://token.actions.githubusercontent.com'
VET_LOCAL_IMAGE='vet-repo:local'

if [[ -f "$VET_CONFIG" ]]; then
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ "$line" =~ ^[[:space:]]*(VET_[A-Z_]+)=(.*)$ ]] || continue
    key="${BASH_REMATCH[1]}"; val="${BASH_REMATCH[2]}"
    val="${val%%[[:space:]]#*}"                                   # strip trailing " # comment"
    val="${val#"${val%%[![:space:]]*}"}"; val="${val%"${val##*[![:space:]]}"}"  # trim
    val="${val#\"}"; val="${val%\"}"; val="${val#\'}"; val="${val%\'}"
    [[ -z "${!key+x}" ]] && printf -v "$key" '%s' "$val"         # env var wins if already set
  done < "$VET_CONFIG"
fi

VET_TOKEN_SOURCE="${VET_TOKEN_SOURCE:-env}"                       # env | op | keychain
VET_OP_REF="${VET_OP_REF:-}"                                      # e.g. op://Private/Claude Code Token/credential
VET_KEYCHAIN_SERVICE="${VET_KEYCHAIN_SERVICE:-claude-code-oauth-token}"
VET_CODE_DIR="${VET_CODE_DIR:-$HOME/code}"
VET_QUARANTINE_DIR="${VET_QUARANTINE_DIR:-$HOME/.vet-quarantine}"
VET_IMAGE="${VET_IMAGE:-$VET_LOCAL_IMAGE}"                        # vet-repo:local, or <published>@sha256:...
VET_REDACT_PATTERNS_FILE="${VET_REDACT_PATTERNS_FILE:-}"          # extra secret patterns, one regex per line
VET_TIMEOUT_SEC="${VET_TIMEOUT_SEC:-1800}"                        # whole scan, both containers
VET_MAX_REPO_MB="${VET_MAX_REPO_MB:-500}"                         # bigger repos are not scanned (REVIEW)
VET_MAX_FILES="${VET_MAX_FILES:-50000}"
VET_MAX_FILE_MB="${VET_MAX_FILE_MB:-5}"                           # bigger source files are flagged, not scanned

expand_home() { local p="$1"; [[ "$p" == "~"* ]] && p="$HOME${p:1}"; printf '%s' "$p"; }
VET_CODE_DIR="$(expand_home "$VET_CODE_DIR")"
VET_QUARANTINE_DIR="$(expand_home "$VET_QUARANTINE_DIR")"
VET_REDACT_PATTERNS_FILE="$(expand_home "$VET_REDACT_PATTERNS_FILE")"
for _k in VET_TIMEOUT_SEC VET_MAX_REPO_MB VET_MAX_FILES VET_MAX_FILE_MB; do
  [[ "${!_k}" =~ ^[0-9]+$ ]] || { echo "$_k must be a whole number, got '${!_k}'." >&2; exit 1; }
done

# Reads the Claude credential into the shell variables VET_TOKEN and VET_TOKEN_KIND (oauth | api).
# They are NOT exported: the token reaches Claude only through a pipe (file descriptor).
load_token() {
  VET_TOKEN=""; VET_TOKEN_KIND=oauth
  case "$VET_TOKEN_SOURCE" in
    env)
      if [[ -n "${CLAUDE_CODE_OAUTH_TOKEN:-}" ]]; then VET_TOKEN="$CLAUDE_CODE_OAUTH_TOKEN"
      elif [[ -n "${ANTHROPIC_API_KEY:-}" ]]; then VET_TOKEN="$ANTHROPIC_API_KEY"; VET_TOKEN_KIND=api
      else echo "No Claude credential: set CLAUDE_CODE_OAUTH_TOKEN (from 'claude setup-token') or ANTHROPIC_API_KEY, or run /vet-repo:setup." >&2; return 1; fi ;;
    op)
      command -v op >/dev/null || { echo "VET_TOKEN_SOURCE=op but the 1Password CLI (op) is not installed." >&2; return 1; }
      [[ -n "$VET_OP_REF" ]] || { echo "VET_TOKEN_SOURCE=op but VET_OP_REF is empty in $VET_CONFIG." >&2; return 1; }
      VET_TOKEN="$(op read "$VET_OP_REF")" || { echo "Could not read $VET_OP_REF (is 1Password unlocked?)." >&2; return 1; } ;;
    keychain)
      if [[ "$(uname -s)" == Darwin ]]; then
        VET_TOKEN="$(security find-generic-password -a "$USER" -s "$VET_KEYCHAIN_SERVICE" -w 2>/dev/null)"
      elif command -v secret-tool >/dev/null; then
        VET_TOKEN="$(secret-tool lookup service "$VET_KEYCHAIN_SERVICE" 2>/dev/null)"
      else echo "VET_TOKEN_SOURCE=keychain needs macOS Keychain or secret-tool (libsecret) on Linux." >&2; return 1; fi
      [[ -n "$VET_TOKEN" ]] || { echo "No keychain entry for service '$VET_KEYCHAIN_SERVICE'. Run /vet-repo:setup." >&2; return 1; } ;;
    *) echo "VET_TOKEN_SOURCE must be env, op or keychain, got '$VET_TOKEN_SOURCE'." >&2; return 1 ;;
  esac
  [[ "$VET_TOKEN" == sk-ant-api* ]] && VET_TOKEN_KIND=api
  return 0
}
