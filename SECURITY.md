# Security

## Reporting a vulnerability

Please report a vulnerability in vet-repo itself privately, through GitHub's **Security → Report a
vulnerability** form in this repository. Don't open a public issue.

Examples of what counts:
- a way for a scanned repo to run code on the host or escape a container
- a way to read the Claude token
- a way to get repo-controlled text into the `agent` part of the report
- a way to get a malicious repo marked SAFE that the documented gaps don't already cover

Missed malware that falls under the documented gaps is welcome as a normal issue, ideally with an
inert fixture that reproduces it.

## Threat model

- **Trusted:**
  - your machine and your user account
  - this repo's code
  - the pinned tool versions
  - Docker
  - the Claude API
- **Untrusted:**
  - everything in the scanned repo
  - everything derived from it: scanner output, the AI review's text, code excerpts, file and dependency names
- **Attacker assumed:** knows exactly how vet-repo works.

## Guardrails (all enforced in code, none by a model)

- **Nothing from the repo is ever run.** Clone uses `--depth 1`, hooks off, no submodules, no LFS, and no `file://` or `ext::` protocols.
- **Two containers.** The scan container never receives a token. The AI review runs in a fresh container, so files or processes left behind by the scan stage can't reach it.
  - Both: no host mounts, all capabilities dropped, `no-new-privileges`, memory and process limits, overall timeout.
- **Files only, no links.** Between containers and to the host, the repo and reports are re-packed by [lib/untar_safe.py](lib/untar_safe.py).
  - It keeps only regular files and directories.
  - It drops symlinks, hard links, devices and FIFOs.
  - It rejects absolute paths and `..`.
  - It never overwrites an existing file, never writes through a link, and enforces size and file-count caps.
- **Scanner evasion blocked.**
  - The repo's `.semgrepignore`, `osv-scanner.toml` and `.guarddog.yaml` are removed from the scan copy.
  - Semgrep runs with `--disable-nosem` and `--no-git-ignore`, using our own empty ignore file.
  - osv-scanner runs with our own empty `--config`.
  - Source files over the size limit are flagged high instead of silently skipped.
- **Rule-based minimum.** High rule flags set a minimum verdict that the AI can't lower.
- **Agent output separation.** `vet-repo` prints only the `agent` part of `report.json`: fixed vocabulary, with paths limited to `[A-Za-z0-9._/-]` or replaced by a hash. The scan skill is told never to read the `untrusted` part.
- **Cleaning.** Every untrusted string goes through an allow-list of printable Unicode categories ([lib/sanitize.py](lib/sanitize.py)), so escape codes, control characters, bidi and zero-width characters can't reach a terminal or the HTML. The HTML report is escaped and served with a CSP that blocks all scripts.
- **Safe copy-out.** Only SAFE repos are copied to the host, as regular files, read-only.

## Claude token: what is covered

1. **Scan stage:** the token never enters the scan container.
2. **Planted files and processes:** the AI review runs in a fresh container that receives only the repo and reports, as regular files.
3. **Environment:** the token reaches Claude through a pipe on file descriptor 3 (`CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` / `CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR`), not an environment variable. It isn't in `/proc/<pid>/environ` or `ps`, child processes don't inherit it, and the pipe is empty after Claude reads it.
4. **Reviewer reads:** reads are allowed only under the repo and reports folders. `/proc`, `/sys`, `/dev`, `/etc`, `/opt`, `/usr`, `/tmp` and Claude's own config are denied by Claude Code's permission rules. Symlinks pointing out were already dropped.
5. **Reviewer actions:** Read, Grep and Glob only. It can't run commands, write files or use the web.
6. **Repo-supplied config:** hooks are disabled (`disableAllHooks`), there's no MCP (`--strict-mcp-config`), and project settings aren't loaded.
7. **Files:** the token is never in a command line, the config file or the report. The exact token value and known secret patterns are removed from everything the AI returns before it's written.
8. **At rest:** with `keychain` or `op`, the token stays in the OS keychain or 1Password. vet-repo reads it only for a scan and never exports it.

## Claude token: known gaps

1. **Process memory.** A code-execution bug in Claude Code or Node, triggered while reading the repo, could read the token from the reviewer's memory.
2. **Open internet.** The AI container can still reach any host until the network allow-list in [TODO.md](TODO.md) is built. That's what would turn gap 1 into a sent-out token.
3. **Permission rules are Claude Code's code.** A bug in Claude Code's permission checks could bypass the read denies.
4. **The file descriptor variable isn't documented.** A future Claude Code version could drop it. Claude Code is pinned, and `test/run-fixtures.sh --with-ai` must pass before each bump.
5. **Removing secrets is best-effort.** An encoded, split or reversed token wouldn't match. In this design the reviewer can't read the token in the first place.
6. **Your own machine.** Malware or root on your machine can read process memory, the keychain, 1Password sessions and Docker. That's out of scope.
7. **Docker access.** Anyone in the `docker` group is effectively root, and could `docker exec` into the AI container during a scan.
8. **Container escape.** A Linux kernel or Docker bug could break out of the container.
9. **What a leaked token gives.** A `claude setup-token` OAuth token is full Claude-account access for up to a year. Use a token dedicated to vet-repo, and revoke it if in doubt.
10. **Anthropic receives the token.** That's inherent in using the API.
11. **`env` mode.** An exported `CLAUDE_CODE_OAUTH_TOKEN` can be read by every program started from that shell, including a malicious `npm install` in another project. `vet-repo-doctor` warns about this; `keychain` or `op` avoids it.

## Image integrity

- **Local builds** pin every input: base image by digest, Python packages by hash, the osv-scanner binary by SHA256, Claude Code by exact version. `apt-get upgrade` brings in current Debian security fixes, so local builds aren't bit-for-bit reproducible.
- **The published image** (`docker.io/earthpv/vet-repo`) is built for amd64 and arm64 by this repo's release workflow, with SBOM and provenance. It's signed with cosign (keyless, GitHub OIDC) and rebuilt weekly. `bin/vet-repo-image prebuilt` checks the signature against this repo's workflow identity and pins the image by digest.
