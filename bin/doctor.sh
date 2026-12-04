#!/usr/bin/env bash
# Check everything vet-repo needs. One line per check: OK / WARN / FAIL, then how to fix it.
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/config.sh"
FAILS=0
ok()   { echo "OK    $1"; }
warn() { echo "WARN  $1"; [[ -n "${2:-}" ]] && echo "      fix: $2"; }
fail() { echo "FAIL  $1"; [[ -n "${2:-}" ]] && echo "      fix: $2"; FAILS=$((FAILS+1)); }
OS="$(uname -s)"

case "$OS" in Darwin|Linux) ok "OS: $OS" ;; *) warn "OS: $OS is untested (macOS and Linux are supported; WSL2 may work)" ;; esac
command -v python3 >/dev/null && ok "python3: $(python3 --version 2>&1)" \
  || fail "python3 not found" "$( [[ $OS == Darwin ]] && echo 'xcode-select --install' || echo 'install python3 with your package manager')"

if ! command -v docker >/dev/null; then
  fail "docker not installed" "$( [[ $OS == Darwin ]] && echo 'brew install --cask docker   (or OrbStack: brew install --cask orbstack)' || echo 'curl -fsSL https://get.docker.com | sh   (then: sudo usermod -aG docker $USER, log out and in)')"
elif ! docker info >/dev/null 2>&1; then
  fail "docker installed but not running" "$( [[ $OS == Darwin ]] && echo 'open -a Docker   (or start OrbStack/Colima)' || echo 'sudo systemctl start docker')"
else
  ok "docker: $(docker version --format '{{.Server.Version}}' 2>/dev/null) running"
fi

[[ -f "$VET_CONFIG" ]] && ok "config: $VET_CONFIG" || warn "config: none at $VET_CONFIG (defaults in use)" "run /vet-repo-setup"
echo "      VET_TOKEN_SOURCE=$VET_TOKEN_SOURCE  VET_CODE_DIR=$VET_CODE_DIR  VET_QUARANTINE_DIR=$VET_QUARANTINE_DIR"
echo "      VET_IMAGE=$VET_IMAGE"

case "$VET_TOKEN_SOURCE" in
  env)
    if [[ -n "${CLAUDE_CODE_OAUTH_TOKEN:-}" ]]; then ok "token: CLAUDE_CODE_OAUTH_TOKEN is set"
    elif [[ -n "${ANTHROPIC_API_KEY:-}" ]]; then ok "token: ANTHROPIC_API_KEY is set (API billing)"
    else fail "token: CLAUDE_CODE_OAUTH_TOKEN not set in this shell" "run 'claude setup-token', then export it (see README: Token setup)"; fi ;;
  op)
    if ! command -v op >/dev/null; then fail "token: 1Password CLI (op) not installed" "$( [[ $OS == Darwin ]] && echo 'brew install 1password-cli' || echo 'see https://developer.1password.com/docs/cli/get-started/')"
    elif [[ -z "$VET_OP_REF" ]]; then fail "token: VET_OP_REF is empty" "set VET_OP_REF=op://<vault>/<item>/<field> in $VET_CONFIG"
    elif [[ "${VET_DOCTOR_SKIP_OP:-}" == 1 ]]; then warn "token: op read skipped"
    elif op read "$VET_OP_REF" 2>/dev/null | grep -qE '^sk-ant-'; then ok "token: $VET_OP_REF readable"
    else fail "token: cannot read $VET_OP_REF, or it does not start with sk-ant-" "unlock 1Password, check the reference with: op read \"$VET_OP_REF\" | cut -c1-12"; fi ;;
  *) fail "VET_TOKEN_SOURCE must be env or op" ;;
esac

if docker image inspect "$VET_IMAGE" >/dev/null 2>&1; then ok "image: $VET_IMAGE present"
elif [[ "$VET_IMAGE" == "$VET_LOCAL_IMAGE" ]]; then warn "image: not built yet (built automatically on first run, about 5 min)" "$VET_ROOT/bin/image.sh local"
else fail "image: $VET_IMAGE not pulled" "$VET_ROOT/bin/image.sh prebuilt"; fi

if [[ "$VET_IMAGE" != "$VET_LOCAL_IMAGE" ]]; then
  command -v cosign >/dev/null && ok "cosign: installed (needed to verify image updates)" \
    || warn "cosign not installed (needed to verify the prebuilt image)" "$( [[ $OS == Darwin ]] && echo 'brew install cosign' || echo 'see https://docs.sigstore.dev/cosign/system_config/installation/')"
fi

echo; [[ $FAILS -eq 0 ]] && echo "READY" || echo "NOT READY: $FAILS problem(s)"
exit $FAILS
