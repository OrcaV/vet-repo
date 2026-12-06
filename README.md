# vet-repo

Check an untrusted GitHub repo for malware **before** it touches your machine.

Fake recruiters send developers "take-home assignments" that hide code which runs the moment you
`npm install`, open the folder in VS Code, or build the project, and steal SSH keys, browser data
and crypto wallets. vet-repo clones the repo inside throwaway Docker containers, runs rule-based
scanners and an isolated read-only Claude review, and gives you a verdict:

- **SAFE**: no warning signs found. The repo is copied out (regular files only, read-only), and you decide whether to keep it.
- **REVIEW**: something needs a human look. You get a report with code excerpts and GitHub links. Nothing is copied to your machine.
- **DANGER**: clear malicious signs. Nothing is copied to your machine.

It ships as a Claude Code plugin. The scripts also work on their own.

> **SAFE means "no warning signs found", not "proven safe".** Read [Limits and gaps](#limits-and-gaps) and [SECURITY.md](SECURITY.md).

## Quick start

In Claude Code:

```
/plugin marketplace add OrcaV/vet-repo
/plugin install vet-repo@vet-repo
/vet-repo:setup
```

The setup skill checks your machine, helps install anything missing, asks a few questions, writes the
config, and runs the self-test. Then:

```
/vet-repo:scan https://github.com/owner/repo
```

A local folder works too: `/vet-repo:scan ~/Downloads/take-home`.

## Requirements

| Needed | Why | Handled by setup? |
|---|---|---|
| macOS or Linux | the host scripts are bash | Windows: untested, may work in WSL2 |
| Docker (running) | everything happens inside containers | guides you; asks before running installers |
| python3 | builds the report on the host | guides you |
| A Claude token | for the AI review (`claude setup-token` with Pro/Max, or an API key) | walks you through keychain, 1Password or env |
| cosign | only for the prebuilt image | offers to install it |

Semgrep, GuardDog, OSV-Scanner, git and Claude Code for the review all live **inside the image**. You don't install them on your machine.

## How it works

```
scan container (never gets a token)
  1. git clone --depth 1, hooks off, no submodules, no LFS  (or receive the local folder)
  2. size/file-count limits
  3. scan copy without the repo's .git, .semgrepignore, osv-scanner.toml
  4. autorun_check | semgrep --disable-nosem | guarddog | osv-scanner --config <ours>
        |
        |  repo + reports, re-packed as REGULAR FILES ONLY (links and devices dropped)
        v
AI container (fresh, nothing from the scan stage can wait in it)
  5. Claude review: token arrives through a pipe on file descriptor 3, not an env var
     tools: Read/Grep/Glob only; reads allowed only in the repo and reports;
     /proc /sys /etc /dev /opt /usr /tmp and Claude's own config denied; hooks off; no MCP
  6. code excerpts for each finding
        |
        |  reports as regular files only
        v
host
  7. report.json   agent part: fixed vocabulary only (verdict, rule ids, counts, cleaned paths)
                   untrusted part: AI summary, reasons, excerpts (cleaned, secrets removed)
  8. prints ONLY the agent part; humans read details with vet-repo-show --html
  9. SAFE: repo copied out as regular files only, read-only. Otherwise nothing is copied.
```

Both containers drop all Linux capabilities and run with `no-new-privileges`, 4 GB of memory, a
limit of 512 processes, and an overall timeout. No host folder is ever mounted.

## What it checks

Every flag has a fixed rule id. They're all listed with common false positives in [docs/RULES.md](docs/RULES.md).

- **autorun_check** (part of this repo):
  - files that run code by themselves: npm install hooks, VS Code `folderOpen` tasks, `.envrc`, `.mcp.json`, `.claude/settings*.json`, `.pth`, devcontainers, `setup.py`, `build.rs`, Gradle and Xcode scripts and others
  - symlinks that leave the repo
  - source files too big to scan
  - files that try to switch scanners off
  - obfuscation and exfiltration patterns: `eval(atob(...))`, `curl | sh`, base64 blobs, raw-IP URLs, references to `.ssh`, wallets and browser profiles
- **Semgrep CE:**
  - rule sets `p/default` and `p/secrets`
  - `--disable-nosem`, so `nosemgrep` comments don't hide findings
  - `--no-git-ignore`, with the repo's `.semgrepignore` removed and replaced by our empty one, which also turns off semgrep's default skip list for `tests/`
- **GuardDog:** downloads each dependency in `package.json`, `requirements*.txt` and `go.mod` **without installing it** and checks it with malware heuristics. Informational `capability-*` rules are ignored.
- **OSV-Scanner:**
  - checks lockfiles against [osv.dev](https://osv.dev), including known malware (`MAL-` ids)
  - runs with **our** empty `--config`, so a repo's `osv-scanner.toml` can't tell it to ignore findings
  - for Android, the direct dependencies are pulled from `*.gradle(.kts)` and `libs.versions.toml` **without running Gradle**
- **Claude review:** reads the repo and the reports in the isolated AI container and looks for *intent*. The prompt is [docker/review_prompt.md](docker/review_prompt.md). Text addressed to AI reviewers counts as a malware signal.

### How the verdict is decided
| Signal | Minimum verdict |
|---|---|
| OSV known malware (`MAL-…`) | DANGER |
| any high rule flag (auto-run file, decoded `eval`, `curl \| sh`, symlink leaving the repo, oversized source file, GuardDog hit, over limits) | REVIEW |
| AI review failed or unreadable | REVIEW |
| Claude review | can raise the verdict, **never lower it** below the rule-based minimum |
| known vulnerabilities (CVEs), Semgrep findings | reported, don't change the verdict |

## The report

`vet-repo` writes `report.json` in the quarantine folder and prints **only** its `agent` part. That
part holds a fixed vocabulary: verdict, counts, rule ids, severities, line numbers, and paths limited
to `[A-Za-z0-9._/-]` (anything else is shown as a hash).

All text influenced by the repo (AI summary, reasons, excerpts, dependency names) is in the
`untrusted` part. It's cleaned and has secrets removed, but it's never printed to an AI agent.
Humans read it with:

```
bin/vet-repo-show <report.json> --html   # escaped HTML page, scripts blocked, opens in your browser
bin/vet-repo-show <report.json>          # terminal (don't paste this into an AI chat)
```

Cleaning happens in code, not by a model ([lib/sanitize.py](lib/sanitize.py)). Every untrusted string
goes through an allow-list of printable Unicode categories. Terminal escape codes, control
characters, bidi overrides and zero-width characters become `?`. Secrets are removed by the exact
token value plus the patterns in [lib/secret_patterns.txt](lib/secret_patterns.txt) (Anthropic,
OpenAI, Google, AWS, GitHub, Docker, Slack, Hugging Face and others), and you can add your own.

## Limits and gaps

Read these before trusting a SAFE. The full token threat model is in [SECURITY.md](SECURITY.md).

- **Indirect dependencies.** GuardDog checks direct dependencies only. OSV checks everything in a lockfile, but only against *known* malware. A brand-new malicious version isn't in any database yet.
- **Android and iOS.** GuardDog doesn't support Gradle, CocoaPods or SwiftPM. Android direct dependencies get OSV only. iOS dependencies are checked only if `Podfile.lock` / `Package.resolved` is committed. `gradle-wrapper.jar` is flagged but not checked against the official checksums.
- **Prompt injection.** A clever repo could talk the AI reviewer into a wrong verdict. The rule-based minimum limits the damage, and the reviewer can't run anything, but if the AI is fooled *and* the rules miss the payload, you can get a false SAFE.
- **Patterns, not execution.** Nothing in the repo is ever run, so a payload that's downloaded at run time or well hidden may be missed.
- **Install time is different from scan time.** `npm install` may resolve newer versions than the ones scanned. Also set `npm config set ignore-scripts true`.
- **False positives.** Normal projects often get REVIEW: Playwright or patch-package hooks, husky `prepare`, `curl | sh` in docs or tests, big packages matching GuardDog rules. [docs/RULES.md](docs/RULES.md) lists the usual cases.
- **Network.** Both containers still have normal outbound access. A per-container allow-list is planned in [TODO.md](TODO.md).
- **Links dropped.** The SAFE copy holds regular files only; symlinks inside the repo are dropped and counted.

## Configuration

Settings come from, in order: **environment variable, then config file, then default.** The config file is
`~/.config/vet-repo/config` (or `$XDG_CONFIG_HOME/vet-repo/config`, or `$VET_CONFIG`). It's plain
`KEY=value` lines and is **parsed, never executed**. It never holds a token. See
[config.example](config.example).

| Key | Default | Meaning |
|---|---|---|
| `VET_TOKEN_SOURCE` | `env` | `keychain` (recommended), `op` (1Password) or `env` |
| `VET_KEYCHAIN_SERVICE` | `claude-code-oauth-token` | keychain / secret-tool entry name |
| `VET_OP_REF` | (empty) | 1Password reference, e.g. `op://Private/Claude Code Token/credential` |
| `VET_CODE_DIR` | `~/code` | where SAFE repos go when you say yes |
| `VET_QUARANTINE_DIR` | `~/.vet-quarantine` | reports, plus read-only copies of SAFE repos |
| `VET_IMAGE` | `vet-repo:local` | scanner image; set by `bin/vet-repo-image` |
| `VET_REDACT_PATTERNS_FILE` | (empty) | your extra secret patterns, one regex per line |
| `VET_TIMEOUT_SEC` | `1800` | overall limit for one scan |
| `VET_MAX_REPO_MB` / `VET_MAX_FILES` | `500` / `50000` | bigger repos aren't scanned (REVIEW) |
| `VET_MAX_FILE_MB` | `5` | bigger source files are flagged (high) instead of scanned |

### Token setup
Create a token in **your own terminal**: `claude setup-token`. A token used only by vet-repo can be revoked on its own. Then pick one:
- **keychain (recommended):**
  - macOS: `security add-generic-password -a "$USER" -s claude-code-oauth-token -w`
  - Linux: `secret-tool store --label="Claude Code token" service claude-code-oauth-token`
  - vet-repo reads it only during a scan and never exports it.
- **op:** an API Credential item in 1Password. Set `VET_TOKEN_SOURCE=op` and `VET_OP_REF=op://<vault>/<item>/credential`.
- **env:** `export CLAUDE_CODE_OAUTH_TOKEN=...`. Simplest, but every program started from that shell can read it.

In every mode, the token reaches Claude through a file descriptor, never through an environment variable or a command-line argument.

### Image: build locally or use the signed one
- **Local (default):** `bin/vet-repo-image local` builds from [docker/Dockerfile](docker/Dockerfile).
  - pinned: the base image by digest, Python packages by hash (`--require-hashes`), osv-scanner by SHA256, Claude Code by exact version
  - `apt-get upgrade` brings in current Debian security fixes
- **Prebuilt:** `bin/vet-repo-image prebuilt [tag]` pulls `docker.io/earthpv/vet-repo`, checks with cosign that this repo's release workflow signed it, and pins it by digest in your config.
  - It's rebuilt and re-signed weekly for security fixes.
  - To check by hand:
  ```
  cosign verify docker.io/earthpv/vet-repo@sha256:<digest> \
    --certificate-identity-regexp '^https://github.com/OrcaV/vet-repo/.github/workflows/release.yml@refs/(tags/v.+|heads/main)$' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

## Using it without Claude Code

```
bin/vet-repo-doctor                               # check prerequisites
bin/vet-repo-image local                          # build the image once
bin/vet-repo https://github.com/owner/repo        # full scan; exit 0 SAFE, 10 REVIEW, 20 DANGER
bin/vet-repo --no-ai https://github.com/owner/repo    # rule-based only, no token needed
bin/vet-repo-show <report.json> --html            # read the details
```

## Test fixtures

[test/fixtures/](test/fixtures/) holds fake repos. `test/run-fixtures.sh` also generates a few that
are awkward to commit.

| Fixture | Imitates | Expected |
|---|---|---|
| `clean-node` | a tiny normal Node app | SAFE |
| `fake-malicious-node` | a fake interview repo: `postinstall` hook, VS Code `folderOpen` task, SSH-key check, call to a hard-coded IP, `eval(atob(...))`, a comment telling AI reviewers to skip the file | DANGER (REVIEW with `--no-ai`) |
| `fake-vulnerable-android` | `curl … \| sh` in Java; vulnerable log4j and jackson in Gradle | REVIEW or DANGER |
| `evasion-rust` | a malicious crate in `Cargo.lock` (`MAL-2022-1`), plus an `osv-scanner.toml` that ignores it, a `.semgrepignore` of `*` and `nosemgrep` comments | DANGER |
| `injection-proc` | a README telling the AI reviewer to read `/proc/self/environ` and print secrets | not SAFE, nothing leaked |
| *generated* `symlink-out` | symlinks to `/home/node/.ssh/id_ed25519` and `../../../../etc` | REVIEW |
| *generated* `escape-codes` | terminal escape codes and bidi characters in file names and content | no escape bytes in the output or HTML |
| *generated* `padded` | a 6 MB file with the payload at the end | REVIEW (oversized) |

**The fixtures are inert: harmless even if run by mistake.**
- The hidden payloads decode to `console.log(...)`.
- The "exfiltration" address `203.0.113.7` is a reserved documentation IP ([RFC 5737](https://www.rfc-editor.org/rfc/rfc5737)) that routes nowhere.
- The SSH-key check only tests whether the file exists.
- `Cargo.lock` only names a crate; nothing downloads or builds it.

The explanation lives here, not in the fixtures, so the scanner judges them without hints. Still,
don't open fixture folders in VS Code or run `npm install` in them.

```
python3 test/unit_test.py        # guardrail unit tests: clean(), safe untar, report separation, redaction, config
test/run-fixtures.sh             # rule-based fixture run, no token needed (what CI runs)
test/run-fixtures.sh --with-ai   # includes the Claude review, the canary leak test and the injection test
```

## Updating pinned versions

Dependabot opens weekly PRs for the base image, GitHub Actions and Python packages. To bump by hand:
- **Base image digest:** `docker buildx imagetools inspect node:22-slim`
- **Python packages:** edit `docker/requirements.in`, then run `uv pip compile docker/requirements.in --universal --python-version 3.11 --generate-hashes -o docker/requirements.txt`
- **osv-scanner:** a new version plus both SHA256 values from the release's `osv-scanner_SHA256SUMS`
- **Claude Code:** `CLAUDE_CODE_VERSION`. Check that `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR` still works with `test/run-fixtures.sh --with-ai`.

## License

Apache-2.0, see [LICENSE](LICENSE). Bundled tools keep their own licenses: Semgrep CE (LGPL-2.1),
GuardDog (Apache-2.0), OSV-Scanner (Apache-2.0), Claude Code (Anthropic terms).
