# vet-repo scanner image. Build from the repo root: docker build -f docker/Dockerfile .
# Every input is pinned so local builds and the published image match.
# To update a pin, see "Updating pinned versions" in README.md.
FROM node:22-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb

ARG TARGETARCH
ARG OSV_VERSION=v2.7.1
ARG OSV_SHA256_amd64=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8
ARG OSV_SHA256_arm64=983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81
ARG CLAUDE_CODE_VERSION=2.1.333

# apt-get upgrade pulls current Debian security fixes (git, openssl, ...) at build time;
# the weekly release rebuild keeps the published image patched.
RUN apt-get update && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends git ca-certificates curl python3 python3-venv \
 && rm -rf /var/lib/apt/lists/*

# semgrep + guarddog and all their dependencies, pinned by version and hash
COPY docker/requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/py \
 && /opt/py/bin/pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt \
 && chown -R node "$(/opt/py/bin/python -c "import guarddog,os;print(os.path.dirname(guarddog.__file__))")/analyzer/metadata/resources"

# osv-scanner binary, verified against its published SHA256
RUN case "$TARGETARCH" in amd64) SUM=$OSV_SHA256_amd64 ;; arm64) SUM=$OSV_SHA256_arm64 ;; *) echo "unsupported arch $TARGETARCH"; exit 1 ;; esac \
 && curl -fsSL -o /usr/local/bin/osv-scanner \
      "https://github.com/google/osv-scanner/releases/download/${OSV_VERSION}/osv-scanner_linux_${TARGETARCH}" \
 && echo "$SUM  /usr/local/bin/osv-scanner" | sha256sum -c - \
 && chmod +x /usr/local/bin/osv-scanner

RUN npm install -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" && npm cache clean --force

ENV PATH=/opt/py/bin:$PATH \
    DISABLE_AUTOUPDATER=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
COPY docker/autorun_check.py docker/gradle_deps.py docker/excerpts.py docker/scan.sh docker/review_prompt.md \
     docker/osv-empty.toml lib/sanitize.py lib/untar_safe.py /opt/vet/
USER node
RUN mkdir -p /home/node/work
WORKDIR /home/node
