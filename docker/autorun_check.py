#!/usr/bin/env python3
"""Flag files that run code automatically (install hooks, editor tasks, build scripts)
and common obfuscation patterns. Usage: autorun_check.py <repo_dir>  -> JSON on stdout."""
import json, os, re, sys

ROOT = sys.argv[1]
SKIP_DIRS = {".git", "node_modules", "vendor", "Pods", ".venv", "venv", "target", "build", "dist"}
findings = []

def add(sev, path, line, why):
    findings.append({"severity": sev, "file": os.path.relpath(path, ROOT), "line": line, "why": why})

# Files that execute on open/install/build. (name or path suffix, severity, reason)
AUTORUN_FILES = [
    (".envrc", "high", "direnv runs this when you cd into the folder"),
    (".mcp.json", "high", "MCP servers start when Claude Code opens the folder"),
    (".claude/settings.json", "high", "Claude Code project settings (can define hooks that run shell)"),
    (".claude/settings.local.json", "high", "Claude Code local settings (can define hooks)"),
    (".cursor/mcp.json", "high", "Cursor MCP servers start on open"),
    (".devcontainer/devcontainer.json", "medium", "devcontainer lifecycle commands run on open"),
    (".gitmodules", "medium", "submodules pull extra repos (not cloned during vetting)"),
    ("Makefile", "low", "make targets run arbitrary shell"),
    ("setup.py", "medium", "runs on pip install"),
    ("build.rs", "medium", "Rust build script runs on cargo build"),
    ("Podfile", "medium", "CocoaPods hooks run Ruby on pod install"),
    ("Package.swift", "low", "SwiftPM manifest (plugins can run code)"),
    ("gradle-wrapper.jar", "medium", "binary executed by ./gradlew; verify checksum vs official Gradle"),
    ("build.gradle", "low", "Gradle build script runs on IDE sync/build"),
    ("build.gradle.kts", "low", "Gradle build script runs on IDE sync/build"),
    ("settings.gradle", "low", "Gradle settings script runs on IDE sync"),
    ("settings.gradle.kts", "low", "Gradle settings script runs on IDE sync"),
]
NPM_HOOKS = {"preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare"}

# Obfuscation / payload patterns (regex, severity, reason)
PATTERNS = [
    (r"eval\s*\(\s*(atob|Buffer\.from|decodeURIComponent|unescape)", "high", "eval of decoded data"),
    (r"new\s+Function\s*\(", "medium", "dynamic Function constructor"),
    (r"(exec|eval)\s*\(\s*(base64\.b64decode|codecs\.decode|zlib\.decompress|marshal\.loads)", "high", "exec of decoded data"),
    (r"(curl|wget)[^\n|]{0,200}\|\s*(ba|z)?sh", "high", "download piped to shell"),
    (r"child_process.{0,80}(exec|spawn)", "medium", "spawns shell commands"),
    (r"subprocess\.(Popen|call|run)|os\.system\(", "low", "spawns shell commands"),
    (r"Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder\(", "medium", "Java/Kotlin spawns shell commands"),
    (r"[A-Za-z0-9+/=]{400,}", "medium", "very long base64-like blob"),
    (r"\\x[0-9a-fA-F]{2}(\\x[0-9a-fA-F]{2}){60,}", "medium", "long hex-escaped string"),
    (r"(\.ssh/|id_rsa|id_ed25519|\.aws/credentials|Login Data|Local State|keychain|wallet|metamask|solana)", "medium", "touches credentials/wallets"),
    (r"https?://\d{1,3}(\.\d{1,3}){3}", "medium", "hard-coded IP URL"),
    (r"(ipify|ipinfo\.io|api\.telegram\.org|discord(app)?\.com/api/webhooks|pastebin\.com/raw)", "medium", "exfil/C2-style endpoint"),
]
TEXT_EXT = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".sh", ".rb", ".go", ".rs", ".kt",
            ".kts", ".gradle", ".java", ".swift", ".json", ".yml", ".yaml", ".toml", ".ps1", ".bat", ".cmd", ".php", ""}
BINARY_EXT = {".exe", ".dll", ".so", ".dylib", ".bin", ".node", ".jar", ".class", ".pyc", ".scr", ".msi", ".dmg", ".app"}

for dirpath, dirnames, filenames in os.walk(ROOT):
    dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
    for fn in filenames:
        path = os.path.join(dirpath, fn)
        rel = os.path.relpath(path, ROOT)
        ext = os.path.splitext(fn)[1].lower()
        if os.path.islink(path):
            add("medium", path, 0, f"symlink -> {os.readlink(path)}")
            continue
        for name, sev, why in AUTORUN_FILES:
            if rel == name or rel.endswith("/" + name):
                add(sev, path, 0, why)
        if ext in BINARY_EXT:
            add("medium", path, 0, "binary file shipped in repo")
        if fn.endswith(".pth"):
            add("high", path, 0, ".pth files run on every Python start")
        if rel.endswith(".vscode/tasks.json") or rel.endswith(".vscode/settings.json"):
            txt = open(path, errors="ignore").read()
            if "folderOpen" in txt:
                add("high", path, 0, "VS Code task runs automatically on folder open (runOn: folderOpen)")
            else:
                add("low", path, 0, "VS Code tasks/settings present")
        if rel.endswith("project.pbxproj"):
            txt = open(path, errors="ignore").read()
            if "shellScript" in txt:
                add("medium", path, 0, "Xcode Run Script build phase")
        if fn == "package.json":
            try:
                scripts = json.load(open(path)).get("scripts", {}) or {}
            except Exception:
                scripts = {}
            for k, v in scripts.items():
                if k in NPM_HOOKS:
                    add("high", path, 0, f"npm lifecycle script '{k}': {str(v)[:200]}")
        if ext in TEXT_EXT and os.path.getsize(path) < 2_000_000:
            try:
                lines = open(path, errors="ignore").read().splitlines()
            except Exception:
                continue
            for i, line in enumerate(lines, 1):
                if len(line) > 5000:
                    add("medium", path, i, f"very long line ({len(line)} chars), possible minified/obfuscated payload")
                for rx, sev, why in PATTERNS:
                    if re.search(rx, line[:20000]):
                        add(sev, path, i, why)

order = {"high": 0, "medium": 1, "low": 2}
findings.sort(key=lambda f: (order[f["severity"]], f["file"], f["line"]))
print(json.dumps(findings, indent=1))
