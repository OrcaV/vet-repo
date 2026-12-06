---
name: setup
description: Set up the vet-repo plugin. Checks prerequisites (Docker, python3, the Claude token, the scanner image), helps install what is missing, asks the user how they want it configured, writes the config file, and runs the self-test. Use when the user types /vet-repo:setup, or when a vet-repo scan reports a missing prerequisite or config.
---

# vet-repo: setup

The plugin's scripts are in `bin/`, two folders above this skill's base directory (`<base>/../../bin`). Call that `BIN`, and the plugin root `ROOT` (`<base>/../..`).

Rules for the whole setup:
- **Never let a token appear in the chat, in a command line, or in a file you write.** When the user must handle a token, tell them to do it in their own terminal window, not with the `!` prefix, because `!` output lands in the conversation.
- Install software only after the user says yes to the exact command. Docker Desktop and similar installers need admin rights and sometimes a GUI step. Explain that, then let the user run the command if it asks for a password.
- Keep each message short: one step at a time, and say which step of 6 you are on.

## Step 1 of 6: check the machine

Run `BIN/vet-repo-doctor`. Each line is OK, WARN or FAIL, and the `fix:` line under it gives the command.
Go through every FAIL, starting with Docker:
- **Docker not installed.** macOS: `brew install --cask docker` (Docker Desktop) or `brew install --cask orbstack` (lighter). Then open the app once. Linux: `curl -fsSL https://get.docker.com | sh`, then `sudo usermod -aG docker $USER` and log out and in. No Homebrew on macOS: https://docs.docker.com/desktop/setup/install/mac-install/
- **Docker not running.** macOS: `open -a Docker` (or start OrbStack/Colima). Linux: `sudo systemctl start docker`. Wait until `docker info` works.
- **python3 missing.** macOS: `xcode-select --install`. Linux: the package manager.

Leave token, config and image lines for later steps.

## Step 2 of 6: ask how they want it set up

Use AskUserQuestion with these questions in one call. Put the recommended option first.
1. **Where should the Claude token come from?**
   - `keychain` (recommended): macOS Keychain, or secret-tool on Linux. vet-repo reads it only while scanning, and no other program sees it.
   - `op`: 1Password CLI. Same protection; needs 1Password.
   - `env`: an exported environment variable. Simplest, but every program started from that shell can read it, including a malicious `npm install` in some other project.
2. **Where should repos go when a scan says SAFE and you choose to keep it?** Default `~/code`.
3. **Where should scan reports (quarantine) be kept?** Default `~/.vet-quarantine`.
4. **Which scanner image?**
   - `local` (recommended): built on this machine from the plugin's Dockerfile. About 5 min once. You trust only this repo's code.
   - `prebuilt`: the published image from Docker Hub, checked with cosign. Faster, but needs cosign.

Mention the limits (timeout 1800 s, repo 500 MB / 50,000 files, file 5 MB). Change them only if the user asks.

## Step 3 of 6: set up the token (guide for the chosen option)

First the user creates a token in **their own terminal**: `claude setup-token`. It opens the browser and prints a token starting with `sk-ant-oat01-`. It uses their Claude Pro/Max plan. API-billing users can use an `sk-ant-api…` key instead. Suggest a token dedicated to vet-repo, so it can be revoked on its own.

**If `keychain`:**
- macOS. The user runs this and pastes the token when asked (it isn't echoed):
  ```
  security add-generic-password -a "$USER" -s claude-code-oauth-token -w
  ```
- Linux (needs `libsecret-tools`):
  ```
  secret-tool store --label="Claude Code token" service claude-code-oauth-token
  ```
- Nothing goes into a shell profile. vet-repo reads the entry at scan time.

**If `op`:**
1. Install the CLI. macOS: `brew install 1password-cli`. Linux: https://developer.1password.com/docs/cli/get-started/
2. In the 1Password app, go to Settings > Developer and turn on "Integrate with 1Password CLI".
3. Create an item of type **API Credential**, any vault, titled for example `Claude Code Token`. Paste the token into the **credential** field.
4. Ask for the vault and item names. Build `op://<vault>/<item>/credential`, then check it yourself without showing the token: `op read "<ref>" | cut -c1-12`. It should print `sk-ant-oat01`.

**If `env`:** say once that the token will be readable by every program started from that shell. Then they add `export CLAUDE_CODE_OAUTH_TOKEN=...` to their shell profile themselves, or better, `export CLAUDE_CODE_OAUTH_TOKEN="$(security find-generic-password -a "$USER" -s claude-code-oauth-token -w)"` after storing it in the keychain. Then they restart Claude Code from a new terminal and run `/vet-repo:setup` again.

## Step 4 of 6: get the image

- `local`: `BIN/vet-repo-image local` (Bash timeout 900000). It prints `VET_IMAGE=vet-repo:local`.
- `prebuilt`: needs cosign. If missing, offer `brew install cosign` (macOS) or link https://docs.sigstore.dev/cosign/system_config/installation/. Then run `BIN/vet-repo-image prebuilt`. It verifies that the OrcaV/vet-repo release workflow signed the image and prints `VET_IMAGE=docker.io/...@sha256:...`. If verification fails, stop and offer `local`.

## Step 5 of 6: write the config

Write `~/.config/vet-repo/config` (create the folder), using `ROOT/config.example` as the template. Fill in the answers and the `VET_IMAGE` line. Never put a token in it. If a config already exists, show the differences and ask before overwriting. Show the user the final file.

## Step 6 of 6: verify

1. `BIN/vet-repo-doctor` must end with `READY`.
2. `python3 ROOT/test/unit_test.py` must say `all passed`.
3. `ROOT/test/run-fixtures.sh` (rule-based self-test against inert fake repos) must report 0 failed. Bash timeout 1800000.
4. Offer the full self-test with the AI review: `ROOT/test/run-fixtures.sh --with-ai`.

Finish with one line: how to use it, `/vet-repo:scan <github-url>`.
