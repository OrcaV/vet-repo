# Sourced by bin/vet-repo, bin/vet-repo-doctor and bin/vet-repo-image. Loads settings in this order (first one wins):
#   1. environment variables   2. config file   3. defaults below
# The config file is parsed, never executed: only VET_*=value lines are read.

VET_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VET_CONFIG="${VET_CONFIG:-${XDG_CONFIG_HOME:-$HOME/.config}/vet-repo/config}"

# Published image and the identity that signs it (GitHub Actions release workflow of this repo).
VET_PUBLISHED_IMAGE="${VET_PUBLISHED_IMAGE:-docker.io/earthpv/vet-repo}"
VET_SIGNER_IDENTITY='^https://github.com/OrcaV/vet-repo/.github/workflows/release.yml@refs/tags/v'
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

VET_TOKEN_SOURCE="${VET_TOKEN_SOURCE:-env}"                       # env | op
VET_OP_REF="${VET_OP_REF:-}"                                      # e.g. op://Private/Claude Code Token/credential
VET_CODE_DIR="${VET_CODE_DIR:-$HOME/code}"
VET_QUARANTINE_DIR="${VET_QUARANTINE_DIR:-$HOME/.vet-quarantine}"
VET_IMAGE="${VET_IMAGE:-$VET_LOCAL_IMAGE}"                        # vet-repo:local, or <published>@sha256:...

expand_home() { local p="$1"; [[ "$p" == "~"* ]] && p="$HOME${p:1}"; printf '%s' "$p"; }
VET_CODE_DIR="$(expand_home "$VET_CODE_DIR")"
VET_QUARANTINE_DIR="$(expand_home "$VET_QUARANTINE_DIR")"

# Puts the Claude credential into this process's environment, or explains what is missing.
load_token() {
  case "$VET_TOKEN_SOURCE" in
    env)
      [[ -n "${CLAUDE_CODE_OAUTH_TOKEN:-}${ANTHROPIC_API_KEY:-}" ]] && return 0
      echo "No Claude credential: set CLAUDE_CODE_OAUTH_TOKEN (from 'claude setup-token') or ANTHROPIC_API_KEY, or run /vet-repo-setup." >&2
      return 1 ;;
    op)
      command -v op >/dev/null || { echo "VET_TOKEN_SOURCE=op but the 1Password CLI (op) is not installed." >&2; return 1; }
      [[ -n "$VET_OP_REF" ]] || { echo "VET_TOKEN_SOURCE=op but VET_OP_REF is empty in $VET_CONFIG." >&2; return 1; }
      CLAUDE_CODE_OAUTH_TOKEN="$(op read "$VET_OP_REF")" || { echo "Could not read $VET_OP_REF (is 1Password unlocked?)." >&2; return 1; }
      export CLAUDE_CODE_OAUTH_TOKEN ;;
    *) echo "VET_TOKEN_SOURCE must be env or op, got '$VET_TOKEN_SOURCE'." >&2; return 1 ;;
  esac
}
