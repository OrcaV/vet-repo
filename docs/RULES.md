# Rule ids

Every flag and finding in `vet-repo` output uses one of these ids. They are fixed vocabulary, safe for
an AI agent to read and explain.

## Raise the verdict
| Rule id | Severity | Minimum verdict | Meaning | Common false positives |
|---|---|---|---|---|
| `osv.known_malware.mal-*` | high | DANGER | a dependency version is in the OSV malicious-packages list | none known |
| `autorun.npm_lifecycle` | high | REVIEW | `preinstall`, `install`, `postinstall` or `prepare` script in a `package.json` | Playwright browser download, `patch-package`, `husky`, React Native `pod-install` |
| `autorun.vscode_folder_open` | high | REVIEW | VS Code task with `runOn: folderOpen` | rare in legit repos |
| `autorun.envrc` | high | REVIEW | `.envrc` runs when direnv users `cd` into the folder | Nix flakes (`use flake`) |
| `autorun.mcp_config` | high | REVIEW | `.mcp.json` / `.cursor/mcp.json` starts MCP servers on open | repos built for AI agents |
| `autorun.claude_settings` | high | REVIEW | `.claude/settings*.json`, which can define hooks that run shell | repos built for Claude Code |
| `autorun.python_pth` | high | REVIEW | `.pth` file, runs on every Python start | very rare in source repos |
| `pattern.eval_decoded` | high | REVIEW | `eval(atob(...))` or similar: runs decoded data | some bundled/minified libraries |
| `pattern.exec_decoded` | high | REVIEW | Python `exec` of decoded/decompressed data | rare |
| `pattern.download_pipe_shell` | high | REVIEW | `curl ... \| sh` style download piped to a shell | install docs, Dockerfiles, test strings |
| `symlink.leaves_repo` | high | REVIEW | a symlink points outside the repo (zipping the repo would include that file) | rare |
| `file.oversized_source` | high | REVIEW | a source/config file is over the scan size limit, so it was not scanned | generated or vendored files |
| `guarddog.*` | high | REVIEW | GuardDog malware heuristic on a dependency (rule name after the dot) | large packages (next, playwright, pdfjs) |
| `limits.over_limits` | high | REVIEW | repo over the size or file-count limit, not scanned | big monorepos (raise `VET_MAX_REPO_MB` / `VET_MAX_FILES`) |
| `ai.unreadable` | high | REVIEW | the AI review failed or returned unreadable output | network or token problems |

## Informational (shown, do not raise the verdict alone)
| Rule id | Severity | Meaning |
|---|---|---|
| `autorun.devcontainer` | medium | devcontainer lifecycle commands run on open |
| `autorun.submodules` | medium | `.gitmodules` pulls extra repos (not cloned during vetting) |
| `autorun.vscode_config` | low | VS Code tasks/settings without auto-run |
| `build.setup_py`, `build.cargo_build_rs`, `build.podfile` | medium | runs code on install/build |
| `build.gradle_wrapper_jar` | medium | `gradle-wrapper.jar` executed by `./gradlew`; not checksum-verified |
| `build.xcode_run_script` | medium | Xcode Run Script build phase |
| `build.makefile`, `build.swiftpm`, `build.gradle_script` | low | build files that can run code |
| `scanner.config_file` | medium | `.semgrepignore`, `osv-scanner.toml` or `.guarddog.yaml`; removed/overridden before scanning |
| `scanner.nosem_comment` | low | `nosemgrep` comment; ignored (we scan with `--disable-nosem`) |
| `file.binary` | medium | binary file shipped in the repo |
| `file.very_long_line` | medium | line over 5,000 characters (minified or hidden code) |
| `symlink.inside_repo` | low | symlink that stays inside the repo (dropped when copied out) |
| `pattern.dynamic_function`, `pattern.shell_spawn`, `pattern.shell_spawn_jvm` | medium | dynamic code or shell commands |
| `pattern.base64_blob`, `pattern.hex_blob` | medium | long encoded blobs |
| `pattern.credential_paths` | medium | mentions `.ssh`, `.aws/credentials`, browser profiles, keychains, wallets |
| `pattern.ip_url`, `pattern.exfil_endpoint` | medium | raw-IP URLs, Telegram, Discord webhooks, pastebin, IP-lookup services |
| `pattern.shell_spawn_py` | low | Python `subprocess` / `os.system` |
| `ai.finding` | any | a finding from the AI review; its reason is in the human report only |

## Errors
| Id | Meaning |
|---|---|
| `clone_failed` | private repo, wrong URL or network problem |
| `over_limits` | not scanned, see `limits.over_limits` |
| `ai_unreadable` | see `ai.unreadable` |
