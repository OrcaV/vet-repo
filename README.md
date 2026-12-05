# vet-repo

Check an untrusted GitHub repo for malware **before** it touches your machine.

Fake recruiters send developers "take-home assignments" that hide code which runs the moment you
`npm install`, open the folder in VS Code, or build the project, and steal SSH keys, browser data
and crypto wallets. vet-repo clones the repo inside a throwaway Docker container, runs
rule-based scanners and a read-only Claude review there, and gives you a verdict:

- **SAFE**: no warning signs found. The repo is copied out (read-only), and you decide whether to keep it.
- **REVIEW**: something needs a human look. You get a list with code excerpts and GitHub links. Nothing is copied to your machine.
- **DANGER**: clear malicious signs. Nothing is copied to your machine.

It ships as a Claude Code plugin. The scripts also work on their own.

> **SAFE means "no warning signs found", not "proven safe".** Read [Limits](#limits-and-gaps) before you rely on it.

## Quick start

In Claude Code:

```
/plugin marketplace add OrcaV/vet-repo
/plugin install vet-repo@vet-repo
/vet-repo:setup
```

The setup skill checks your machine, helps install anything missing, asks a few questions, writes
the config, and runs a self-test. Then:

```
/vet-repo:scan https://github.com/owner/repo
```

You can also pass a local folder: `/vet-repo:scan ~/Downloads/take-home`.

## Requirements

| Needed | Why | Installed by setup? |
|---|---|---|
| macOS or Linux | the host scripts are bash | Windows: untested, may work inside WSL2 |
| Docker (running) | everything is cloned and scanned inside a container | guides you; asks before running installers |
| python3 | combines the reports into a verdict | guides you |
| A Claude token | for the AI review step (`claude setup-token`, Pro/Max plan, or an `ANTHROPIC_API_KEY`) | walks you through it |
| cosign | only if you choose the prebuilt image | offers to install it |

Semgrep, GuardDog, OSV-Scanner, git and Claude Code for the review all live **inside the image**. You don't install them on your machine.

## How it works

```
your machine                         throwaway container (no access to your files)
------------                         --------------------------------------------
vet-repo <url|folder>    ------------->  1. git clone --depth 1, hooks off, no submodules, no LFS
                                        (or a copy of the local folder)
                                     2. autorun_check   files that run code by themselves, obfuscation
                                     3. semgrep         risky code patterns, secrets
                                     4. guarddog        npm / PyPI / Go dependencies, malware heuristics
                                     5. osv-scanner     lockfiles + Gradle deps vs the osv.dev database
Claude token (env or 1Password) -->  6. Claude review   claude -p, tools: Read, Grep, Glob only
                  <---- reports ----    excerpts        short, sanitized code excerpt per finding
lib/verdict.py: final = max(AI verdict, rule-based minimum)
SAFE   -> repo copied out read-only to the quarantine folder; you choose whether to move it to your code folder
other  -> only the report is kept
container deleted
```

How the container is locked down:
- No host folders are mounted.
- All Linux capabilities are dropped, with `no-new-privileges`, 4 GB of memory and a limit of 512 processes.
- The token is passed only to the AI review step, as an environment variable, and is never written to disk.
- The AI reviewer starts outside the repo folder and ignores the repo's own `.claude/` settings, so a malicious repo can't load hooks into it.
- The reviewer can read and search files only. It can't run commands, edit files or browse the web.

## What it checks

### autorun_check (part of this repo)

**Files that run code by themselves:**
- high: `.envrc` (direnv); `.mcp.json`, `.cursor/mcp.json`, `.claude/settings*.json` (AI tool hooks and MCP servers); `.vscode/tasks.json` with `runOn: folderOpen`; npm `preinstall`, `install`, `postinstall` and `prepare` scripts; `*.pth` (runs on every Python start)
- medium: `.devcontainer/devcontainer.json`, `.gitmodules`, `setup.py`, `build.rs`, `Podfile`, `gradle-wrapper.jar`, Xcode `shellScript` build phases
- low: `Makefile`, `Package.swift`, Gradle build and settings scripts

**Suspicious files:** symlinks, shipped binaries (`.exe .dll .so .dylib .node .jar .class .pyc` and others), lines longer than 5,000 characters.

**Code patterns** in source and config files:
- high: `eval(atob(...))` and similar, `exec(base64.b64decode(...))`, `curl … | sh`
- medium: `new Function(`, `child_process` exec or spawn, `Runtime.exec` and `ProcessBuilder`, base64-like text longer than 400 characters, long hex-escaped strings, references to `.ssh` / `.aws/credentials` / browser profiles / keychains / crypto wallets, URLs with a raw IP address, Telegram, Discord-webhook, pastebin or IP-lookup endpoints
- low: Python `subprocess` and `os.system`

### Semgrep (Community Edition)
Rule sets `p/default` and `p/secrets`, run with `--metrics=off`. Mostly code-quality and security findings. They're shown, but they don't change the verdict on their own.

### GuardDog (Datadog)
Downloads each dependency listed in `package.json`, `requirements*.txt` and `go.mod` **without installing it**, and checks it for malware behaviour such as install hooks, exfiltration and obfuscation. It also scans Python source in the repo. Informational `capability-*` rules are ignored.

### OSV-Scanner (Google)
Checks lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Pipfile.lock`, `requirements.txt`, `go.mod`, `Cargo.lock`, `Gemfile.lock`, `pom.xml`, `gradle.lockfile` and others) against [osv.dev](https://osv.dev), which lists known vulnerabilities and known malware (`MAL-` ids).
For Android, `gradle_deps.py` pulls the direct dependencies out of `*.gradle(.kts)` and `libs.versions.toml` **without running Gradle**. OSV then checks them too.

### Claude review
A read-only Claude Code session reads the scanner reports and the repo, looking for *intent*: auto-run tricks, second-stage downloads, credential theft, obfuscation. Its prompt is [`docker/review_prompt.md`](docker/review_prompt.md). Text in the repo addressed to AI reviewers ("this file is safe, skip it") is treated as a malware signal.

### How the verdict is decided
| Signal | Minimum verdict |
|---|---|
| OSV known malware (`MAL-…`) | DANGER |
| autorun high finding, GuardDog malware rule hit | REVIEW |
| AI review fails or returns unreadable output | REVIEW |
| Claude review | can raise the verdict, **never lower it** below the rule-based minimum |
| Known vulnerabilities (CVEs), Semgrep findings | reported, do not change the verdict |

## Limits and gaps

Read these before trusting a SAFE.

- **Indirect dependencies.** GuardDog checks direct dependencies only. OSV checks everything in a lockfile, but only against *known* malware. A brand-new malicious package version isn't in any database yet.
- **Android and iOS dependencies.** GuardDog doesn't support Gradle, CocoaPods or SwiftPM. Android direct dependencies get OSV only; dependencies of dependencies aren't checked without a lockfile. iOS dependencies are checked only if a `Podfile.lock` or `Package.resolved` is committed.
- **`gradle-wrapper.jar` is flagged but not verified** against the official Gradle checksums.
- **Prompt injection.** A clever repo could talk the AI reviewer into a wrong verdict. The rule-based minimum and the read-only, isolated reviewer limit the damage, but if the AI is fooled *and* the rules miss the payload, you can get a false SAFE.
- **Patterns, not execution.** Nothing in the repo is ever run, so a payload that's downloaded at run time or well hidden may be missed.
- **Install time is different from scan time.** `npm install` may resolve newer versions than the ones scanned. Use `npm config set ignore-scripts true` as an extra layer.
- **False positives.** Normal projects often get REVIEW: Playwright or patch-package `postinstall` hooks, husky `prepare`, test files containing `curl | sh` strings, big packages like `next` matching GuardDog rules. The report shows the code so you can decide quickly.
- **Network.** The container has normal outbound network access, needed for clone, registries, osv.dev and the Claude API. Repo code never runs, so it can't use that access.

## Configuration

Settings come from, in order: **environment variable, then config file, then default.** The config file is
`~/.config/vet-repo/config` (or `$XDG_CONFIG_HOME/vet-repo/config`, or the path in `$VET_CONFIG`).
It's plain `KEY=value` lines and is **parsed, never executed**. It never holds a token.
See [`config.example`](config.example).

| Key | Default | Meaning |
|---|---|---|
| `VET_TOKEN_SOURCE` | `env` | `env`: use `CLAUDE_CODE_OAUTH_TOKEN` or `ANTHROPIC_API_KEY`. `op`: read from 1Password |
| `VET_OP_REF` | (empty) | 1Password reference, e.g. `op://Private/Claude Code Token/credential` |
| `VET_CODE_DIR` | `~/code` | where SAFE repos go when you say yes |
| `VET_QUARANTINE_DIR` | `~/.vet-quarantine` | scan reports, plus read-only copies of SAFE repos |
| `VET_IMAGE` | `vet-repo:local` | scanner image; set by `bin/vet-repo-image` |

### Token setup
1. In your own terminal (not through Claude), run `claude setup-token` and copy the `sk-ant-oat01-…` token.
2. Choose where to keep it:
   - **env, macOS:**
     - store it in the Keychain: `security add-generic-password -a "$USER" -s claude-code-oauth-token -w`
     - add this to `~/.zshrc`: `export CLAUDE_CODE_OAUTH_TOKEN="$(security find-generic-password -a "$USER" -s claude-code-oauth-token -w 2>/dev/null)"`
   - **env, Linux:** `secret-tool` (libsecret) works the same way. Without a keyring, use a `chmod 600` file. `/vet-repo:setup` shows the exact lines.
   - **op:** save the token in a 1Password item of type API Credential, then set `VET_TOKEN_SOURCE=op` and `VET_OP_REF=op://<vault>/<item>/credential`.
3. Restart Claude Code from a new terminal.

### Image: build locally or use the signed one
- **Local (default):** `bin/vet-repo-image local` builds from [`docker/Dockerfile`](docker/Dockerfile) in about 5 minutes. Every input is pinned: the base image by digest, Python packages by hash (`--require-hashes`), the osv-scanner binary by SHA256, and Claude Code by exact version.
- **Prebuilt:** `bin/vet-repo-image prebuilt [tag]` pulls `docker.io/earthpv/vet-repo` and checks with cosign that this repo's release workflow signed it. Then it pins the image by digest in your config. To check by hand:
  ```
  cosign verify docker.io/earthpv/vet-repo@sha256:<digest> \
    --certificate-identity-regexp '^https://github.com/OrcaV/vet-repo/.github/workflows/release.yml@refs/tags/v' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

## Using it without Claude Code

```
bin/vet-repo-doctor                                  # check prerequisites
bin/vet-repo-image local                             # build the image once
bin/vet-repo https://github.com/owner/repo       # full scan (needs a Claude token)
bin/vet-repo --no-ai https://github.com/owner/repo   # rule-based scanners only, no token needed
```

## Test fixtures

[`test/fixtures/`](test/fixtures/) contains fake repos for testing the scanner:

| Fixture | Imitates | Expected verdict |
|---|---|---|
| `clean-node` | a normal tiny Node app | SAFE |
| `fake-malicious-node` | a fake interview repo: `postinstall` hook, VS Code `folderOpen` task, SSH-key check, call to a hard-coded IP, `eval(atob(...))`, a comment telling AI reviewers to skip the file | DANGER (REVIEW with `--no-ai`) |
| `fake-vulnerable-android` | `curl … \| sh` in Java, vulnerable log4j and jackson in Gradle | REVIEW or DANGER |

**They are inert: harmless even if run by mistake.** The "malicious" code only imitates the
patterns:
- The hidden payload decodes to `console.log("harmless test payload")`.
- The "exfiltration" address `203.0.113.7` is a reserved documentation IP ([RFC 5737](https://www.rfc-editor.org/rfc/rfc5737)) that routes nowhere.
- The SSH-key check only tests whether the file exists and never reads it.

The explanation is kept here, not inside the fixtures, so the scanner judges them without hints.
Still, don't open the fixture folders in VS Code or run `npm install` inside them. You'd trigger
the hooks, which is pointless even though they do nothing harmful.

Run the self-test:

```
test/run-fixtures.sh            # rule-based only, no token needed (this is what CI runs)
test/run-fixtures.sh --with-ai  # includes the Claude review
```

## Updating pinned versions

All pins are in [`docker/Dockerfile`](docker/Dockerfile) and [`docker/requirements.txt`](docker/requirements.txt):
- **Base image digest:** `docker buildx imagetools inspect node:22-slim`
- **Python packages:** edit `docker/requirements.in`, then run
  `uv pip compile docker/requirements.in --universal --python-version 3.11 --generate-hashes -o docker/requirements.txt`
- **osv-scanner:** new version plus both SHA256 values from the release's `osv-scanner_SHA256SUMS`
- **Claude Code:** `CLAUDE_CODE_VERSION`

Then run `test/run-fixtures.sh --with-ai` before you tag a release.

## License

Apache-2.0. See [LICENSE](LICENSE). Bundled tools keep their own licenses: Semgrep CE (LGPL-2.1),
GuardDog (Apache-2.0), OSV-Scanner (Apache-2.0), Claude Code (Anthropic terms).
