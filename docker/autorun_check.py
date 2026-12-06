#!/usr/bin/env python3
"""Flag files that run code automatically (install hooks, editor tasks, build scripts), symlinks that
leave the repo, oversized source files, files that switch scanners off, and common obfuscation patterns.
Every finding has a fixed rule id (see docs/RULES.md).
Usage: autorun_check.py <repo_dir>  -> JSON list on stdout.  Env: VET_MAX_FILE_MB (default 5)."""
import json, os, re, sys

ROOT = os.path.realpath(sys.argv[1])
MAX_FILE = int(os.environ.get("VET_MAX_FILE_MB", "5")) * 1024 * 1024
SKIP_DIRS = {".git", "node_modules", "vendor", "Pods", ".venv", "venv", "target", "build", "dist"}
findings = []

def add(rule, sev, path, line, why):
    findings.append({"rule": rule, "severity": sev, "file": os.path.relpath(path, ROOT), "line": line, "why": why})

# (path suffix, rule id, severity, reason)
AUTORUN_FILES = [
    (".envrc", "autorun.envrc", "high", "direnv runs this when you cd into the folder"),
    (".mcp.json", "autorun.mcp_config", "high", "MCP servers start when Claude Code opens the folder"),
    (".claude/settings.json", "autorun.claude_settings", "high", "Claude Code project settings (can define hooks that run shell)"),
    (".claude/settings.local.json", "autorun.claude_settings", "high", "Claude Code local settings (can define hooks)"),
    (".cursor/mcp.json", "autorun.mcp_config", "high", "Cursor MCP servers start on open"),
    (".devcontainer/devcontainer.json", "autorun.devcontainer", "medium", "devcontainer lifecycle commands run on open"),
    (".gitmodules", "autorun.submodules", "medium", "submodules pull extra repos (not cloned during vetting)"),
    ("Makefile", "build.makefile", "low", "make targets run arbitrary shell"),
    ("setup.py", "build.setup_py", "medium", "runs on pip install"),
    ("build.rs", "build.cargo_build_rs", "medium", "Rust build script runs on cargo build"),
    ("Podfile", "build.podfile", "medium", "CocoaPods hooks run Ruby on pod install"),
    ("Package.swift", "build.swiftpm", "low", "SwiftPM manifest (plugins can run code)"),
    ("gradle-wrapper.jar", "build.gradle_wrapper_jar", "medium", "binary executed by ./gradlew; verify checksum vs official Gradle"),
    ("build.gradle", "build.gradle_script", "low", "Gradle build script runs on IDE sync/build"),
    ("build.gradle.kts", "build.gradle_script", "low", "Gradle build script runs on IDE sync/build"),
    ("settings.gradle", "build.gradle_script", "low", "Gradle settings script runs on IDE sync"),
    ("settings.gradle.kts", "build.gradle_script", "low", "Gradle settings script runs on IDE sync"),
]
# Files that tell a scanner to skip things. Removed from the scan copy; reported here.
SCANNER_CONFIG = {".semgrepignore": "semgrep ignore file (removed before scanning)",
                  "osv-scanner.toml": "osv-scanner config, can ignore findings (replaced by ours before scanning)",
                  ".guarddog.yaml": "guarddog config"}
NPM_HOOKS = {"preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare"}

# (regex, rule id, severity, reason)
PATTERNS = [
    (r"eval\s*\(\s*(atob|Buffer\.from|decodeURIComponent|unescape)", "pattern.eval_decoded", "high", "eval of decoded data"),
    (r"new\s+Function\s*\(", "pattern.dynamic_function", "medium", "dynamic Function constructor"),
    (r"(exec|eval)\s*\(\s*(base64\.b64decode|codecs\.decode|zlib\.decompress|marshal\.loads)", "pattern.exec_decoded", "high", "exec of decoded data"),
    (r"(curl|wget)[^\n|]{0,200}\|\s*(ba|z)?sh", "pattern.download_pipe_shell", "high", "download piped to shell"),
    (r"child_process.{0,80}(exec|spawn)", "pattern.shell_spawn", "medium", "spawns shell commands"),
    (r"subprocess\.(Popen|call|run)|os\.system\(", "pattern.shell_spawn_py", "low", "spawns shell commands"),
    (r"Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder\(", "pattern.shell_spawn_jvm", "medium", "Java/Kotlin spawns shell commands"),
    (r"[A-Za-z0-9+/=]{400,}", "pattern.base64_blob", "medium", "very long base64-like blob"),
    (r"\\x[0-9a-fA-F]{2}(\\x[0-9a-fA-F]{2}){60,}", "pattern.hex_blob", "medium", "long hex-escaped string"),
    (r"(\.ssh/|id_rsa|id_ed25519|\.aws/credentials|Login Data|Local State|keychain|wallet|metamask|solana)", "pattern.credential_paths", "medium", "touches credentials/wallets"),
    (r"https?://\d{1,3}(\.\d{1,3}){3}", "pattern.ip_url", "medium", "hard-coded IP URL"),
    (r"(ipify|ipinfo\.io|api\.telegram\.org|discord(app)?\.com/api/webhooks|pastebin\.com/raw)", "pattern.exfil_endpoint", "medium", "exfil/C2-style endpoint"),
    (r"\bnosem(grep)?\b", "scanner.nosem_comment", "low", "comment that tells semgrep to skip this line (ignored: we scan with --disable-nosem)"),
]
TEXT_EXT = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".sh", ".rb", ".go", ".rs", ".kt",
            ".kts", ".gradle", ".java", ".swift", ".json", ".yml", ".yaml", ".toml", ".ps1", ".bat", ".cmd", ".php", ""}
BINARY_EXT = {".exe", ".dll", ".so", ".dylib", ".bin", ".node", ".jar", ".class", ".pyc", ".scr", ".msi", ".dmg", ".app"}


def link_leaves_repo(path):
    target = os.readlink(path)
    resolved = os.path.normpath(os.path.join(os.path.dirname(path), target))
    return os.path.isabs(target) or not (resolved == ROOT or resolved.startswith(ROOT + os.sep)), target


for dirpath, dirnames, filenames in os.walk(ROOT):
    for d in list(dirnames):
        if os.path.islink(os.path.join(dirpath, d)):
            filenames.append(d)              # report directory symlinks like file symlinks, never descend
            dirnames.remove(d)
    dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
    for fn in filenames:
        path = os.path.join(dirpath, fn)
        rel = os.path.relpath(path, ROOT)
        ext = os.path.splitext(fn)[1].lower()
        if os.path.islink(path):
            leaves, target = link_leaves_repo(path)
            if leaves:
                add("symlink.leaves_repo", "high", path, 0, f"symlink points outside the repo -> {target} (a zip of the repo would include that file)")
            else:
                add("symlink.inside_repo", "low", path, 0, f"symlink -> {target}")
            continue
        for name, rule, sev, why in AUTORUN_FILES:
            if rel == name or rel.endswith("/" + name):
                add(rule, sev, path, 0, why)
        if fn in SCANNER_CONFIG:
            add("scanner.config_file", "medium", path, 0, SCANNER_CONFIG[fn])
        if ext in BINARY_EXT:
            add("file.binary", "medium", path, 0, "binary file shipped in repo")
        if fn.endswith(".pth"):
            add("autorun.python_pth", "high", path, 0, ".pth files run on every Python start")
        if rel.endswith(".vscode/tasks.json") or rel.endswith(".vscode/settings.json"):
            txt = open(path, errors="ignore").read(MAX_FILE)
            if "folderOpen" in txt:
                add("autorun.vscode_folder_open", "high", path, 0, "VS Code task runs automatically on folder open (runOn: folderOpen)")
            else:
                add("autorun.vscode_config", "low", path, 0, "VS Code tasks/settings present")
        if rel.endswith("project.pbxproj"):
            if "shellScript" in open(path, errors="ignore").read(MAX_FILE):
                add("build.xcode_run_script", "medium", path, 0, "Xcode Run Script build phase")
        if fn == "package.json":
            try:
                scripts = json.load(open(path)).get("scripts", {}) or {}
            except Exception:
                scripts = {}
            for k, v in (scripts.items() if isinstance(scripts, dict) else []):
                if k in NPM_HOOKS:
                    add("autorun.npm_lifecycle", "high", path, 0, f"npm lifecycle script '{k}': {str(v)[:200]}")
        if ext in TEXT_EXT:
            size = os.path.getsize(path)
            if size > MAX_FILE:
                add("file.oversized_source", "high", path, 0, f"source/config file of {size // (1024*1024)} MB is over the {MAX_FILE // (1024*1024)} MB scan limit, so it was not scanned (padding is a known way to hide payloads)")
                continue
            try:
                lines = open(path, errors="ignore").read().splitlines()
            except Exception:
                continue
            for i, line in enumerate(lines, 1):
                if len(line) > 5000:
                    add("file.very_long_line", "medium", path, i, f"very long line ({len(line)} chars), possible minified/obfuscated payload")
                for rx, rule, sev, why in PATTERNS:
                    if re.search(rx, line[:20000]):
                        add(rule, sev, path, i, why)

order = {"high": 0, "medium": 1, "low": 2}
findings.sort(key=lambda f: (order[f["severity"]], f["file"], f["line"]))
print(json.dumps(findings, indent=1))
