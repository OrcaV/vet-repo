---
name: setup
description: Set up the vet-repo plugin. Checks prerequisites (Docker, python3, the Claude token, the scanner image), helps install what is missing, asks the user how they want it configured, writes the config file, and runs the self-test. Use when the user types /vet-repo:setup, or when a vet-repo scan reports a missing prerequisite or config.
---

# vet-repo: setup

The plugin's scripts are in `bin/`, two folders above this skill's base directory (`<base>/../../bin`). Call that `BIN`, and the plugin root `ROOT` (`<base>/../..`).

Rules for the whole setup:
- **Never let a token appear in the chat, in a command line or in a file you write.** When the user must handle a token, tell them to do it in their own terminal window, not with the `!` prefix, because `!` output lands in the conversation.
- Install software only after the user says yes to the exact command. Docker Desktop and similar installers need admin rights and sometimes a GUI step. Explain that, then let the user run the command if it asks for a password.
- Keep each message short: one step at a time, and say which step of 6 you are on.

## Step 1 of 6: check the machine

Run `BIN/vet-repo-doctor`. Each line is OK, WARN or FAIL, and a `fix:` line under it gives the command.
Go through every FAIL, starting with Docker:
- **Docker not installed.** macOS: `brew install --cask docker` (Docker Desktop), or `brew install --cask orbstack` (lighter). Then open the app once. Linux: `curl -fsSL https://get.docker.com | sh`, then `sudo usermod -aG docker $USER` and log out and back in. If there's no Homebrew on macOS, point the user to https://docs.docker.com/desktop/setup/install/mac-install/.
- **Docker not running.** macOS: `open -a Docker` (or start OrbStack/Colima). Linux: `sudo systemctl start docker`. Wait until `docker info` works.
- **python3 missing.** macOS: `xcode-select --install`. Linux: the package manager.

Leave the token FAIL for step 3. Run doctor again until only token, config or image lines are left.

## Step 2 of 6: ask how they want it set up

Use AskUserQuestion with these questions in one call. Put the recommended option first.
1. **Where should the Claude token come from?**
   - `env`: an environment variable. Works everywhere, nothing extra to install.
   - `op`: 1Password CLI. The token stays in 1Password and is read at scan time.
2. **Where should repos go when a scan says SAFE and you choose to keep it?** Default `~/code`.
3. **Where should scan results (quarantine) be kept?** Default `~/.vet-quarantine`.
4. **Which scanner image?**
   - `local` (recommended): build it on this machine from the plugin's Dockerfile. About 5 min once. You trust only this repo's code.
   - `prebuilt`: download the published image from Docker Hub and verify its signature with cosign. Faster, but needs cosign installed.

## Step 3 of 6: set up the token (guide for the chosen option)

First the user creates a token in **their own terminal**: `claude setup-token`. It opens the browser and prints a token starting with `sk-ant-oat01-`. This uses their Claude Pro or Max plan. Someone using API billing can use an `ANTHROPIC_API_KEY` instead.

**If `env`:** the variable must be set in the shell that starts Claude Code. Recommend storing it in the OS keychain, not as plain text in a shell file.
- macOS. Store it, then paste the token when asked (it is not echoed):
  ```
  security add-generic-password -a "$USER" -s claude-code-oauth-token -w
  ```
  Then add this line to `~/.zshrc`, or `~/.bashrc` for bash:
  ```
  export CLAUDE_CODE_OAUTH_TOKEN="$(security find-generic-password -a "$USER" -s claude-code-oauth-token -w 2>/dev/null)"
  ```
- Linux with a desktop keyring (libsecret). Store it with `secret-tool store --label="Claude Code token" service claude-code-oauth-token`, then add `export CLAUDE_CODE_OAUTH_TOKEN="$(secret-tool lookup service claude-code-oauth-token)"` to `~/.bashrc`.
- Linux without a keyring. Save it to `~/.config/vet-repo/token` with `chmod 600`, then add `export CLAUDE_CODE_OAUTH_TOKEN="$(cat ~/.config/vet-repo/token)"` to `~/.bashrc`. Say plainly that this is a plain-text file protected only by file permissions.
- Then the user must **restart Claude Code from a new terminal** so it sees the variable. Tell them to run `/vet-repo:setup` again afterwards. The doctor will pick up where they left off.

**If `op`:**
1. Install the CLI. macOS: `brew install 1password-cli`. Linux: https://developer.1password.com/docs/cli/get-started/
2. In the 1Password app, go to Settings > Developer and turn on "Integrate with 1Password CLI", so unlocking uses Touch ID or the system password.
3. In the app, create an item: type **API Credential**, any vault, title for example `Claude Code Token`. Paste the token into the **credential** field.
4. The reference is `op://<vault>/<item title>/credential`. Check it without showing the token: `op read "op://<vault>/<item>/credential" | cut -c1-12` should print `sk-ant-oat01`. Ask the user for the vault and item names, build the reference, and run that check yourself.

## Step 4 of 6: get the image

- `local`: run `BIN/vet-repo-image local` (Bash timeout 600000). It prints `VET_IMAGE=vet-repo:local`.
- `prebuilt`: cosign is needed. If it's missing, offer `brew install cosign` (macOS) or point to https://docs.sigstore.dev/cosign/system_config/installation/. Then run `BIN/vet-repo-image prebuilt`. It pulls the image, verifies that the OrcaV/vet-repo release workflow signed it, and prints `VET_IMAGE=docker.io/...@sha256:...`. If verification fails, stop, tell the user, and offer `local` instead.

## Step 5 of 6: write the config

Write `~/.config/vet-repo/config` (create the folder). Use `ROOT/config.example` as the template and fill in the answers plus the `VET_IMAGE` line from step 4. Never put a token in it. If a config already exists, show the differences and ask before overwriting. Show the user the final file.

## Step 6 of 6: verify

1. `BIN/vet-repo-doctor`: it must end with `READY`.
2. `ROOT/test/run-fixtures.sh`: rule-based self-test against the harmless fake repos. All checks must pass.
3. Offer a full run with the AI review: `BIN/vet-repo ROOT/test/fixtures/fake-malicious-node`. Expect DANGER.

Finish with one line: how to use it, `/vet-repo:scan <github-url>`.
