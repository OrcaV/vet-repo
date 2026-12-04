#!/usr/bin/env bash
# Get the scanner image and print the VET_IMAGE value to put in the config.
#   image.sh local              build from ./docker (about 5 min, nothing to trust but this repo)
#   image.sh prebuilt [tag]     pull the published image, verify its cosign signature, pin it by digest
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/config.sh"
MODE="${1:-}"; TAG="${2:-latest}"

case "$MODE" in
  local)
    docker build -t "$VET_LOCAL_IMAGE" "$VET_ROOT/docker" >&2
    echo "VET_IMAGE=$VET_LOCAL_IMAGE" ;;
  prebuilt)
    command -v cosign >/dev/null || { echo "cosign is required to verify the image signature (macOS: brew install cosign; Linux: see https://docs.sigstore.dev/cosign/system_config/installation/)." >&2; exit 1; }
    REF="$VET_PUBLISHED_IMAGE:$TAG"
    docker pull -q "$REF" >&2
    DIGEST="$(docker image inspect --format '{{index .RepoDigests 0}}' "$REF")"   # repo@sha256:...
    echo "Verifying signature of $DIGEST ..." >&2
    cosign verify "$DIGEST" --certificate-identity-regexp "$VET_SIGNER_IDENTITY" \
      --certificate-oidc-issuer "$VET_SIGNER_ISSUER" >/dev/null \
      || { echo "SIGNATURE CHECK FAILED for $DIGEST. Do not use this image." >&2; docker rmi "$REF" >/dev/null 2>&1; exit 1; }
    echo "Signature OK: built and signed by the OrcaV/vet-repo release workflow." >&2
    echo "VET_IMAGE=$DIGEST" ;;
  *) echo "Usage: image.sh local | prebuilt [tag]" >&2; exit 1 ;;
esac
