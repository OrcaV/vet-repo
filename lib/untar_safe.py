#!/usr/bin/env python3
"""Extract a tar stream from stdin into DEST, keeping ONLY regular files and directories.
Drops symlinks, hard links, devices and FIFOs. Rejects absolute paths and '..'. Never follows
or creates links. Enforces size and file-count caps. Prints a JSON summary on stdout.

Usage: untar_safe.py DEST [--max-mb N] [--max-files N]
Exit: 0 ok, 3 a cap was hit (partial extraction, see summary)."""
import json
import os
import sys
import tarfile


def main(argv):
    dest = os.path.realpath(argv[0])
    max_bytes = int(_opt(argv, "--max-mb", "500")) * 1024 * 1024
    max_files = int(_opt(argv, "--max-files", "50000"))
    os.makedirs(dest, exist_ok=True)
    summary = {"files": 0, "bytes": 0, "dropped": [], "rejected": [], "cap_hit": None}
    total = 0
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)

    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|*") as tar:
        for m in tar:
            name = m.name.replace("\\", "/")
            parts = [p for p in name.split("/") if p not in ("", ".")]
            if not parts and not name.startswith("/"):
                continue                         # the archive root itself (".")
            if name.startswith("/") or ".." in parts:
                summary["rejected"].append(name[:200])
                continue
            target = os.path.join(dest, *parts)
            if m.isdir():
                _mkdirs(dest, parts)
                continue
            if not m.isreg():
                summary["dropped"].append({"name": name[:200], "type": _kind(m)})
                continue
            if summary["files"] + 1 > max_files:
                summary["cap_hit"] = "max_files"
                break
            if total + m.size > max_bytes:
                summary["cap_hit"] = "max_bytes"
                break
            _mkdirs(dest, parts[:-1])
            src = tar.extractfile(m)
            try:
                fd = os.open(target, flags, 0o755 if m.mode & 0o111 else 0o644)
            except OSError:                      # duplicate name or something already there
                summary["rejected"].append(name[:200])
                continue
            with os.fdopen(fd, "wb") as out:
                while True:
                    chunk = src.read(1 << 20)
                    if not chunk:
                        break
                    out.write(chunk)
            total += m.size
            summary["files"] += 1
    summary["bytes"] = total
    print(json.dumps(summary))
    return 3 if summary["cap_hit"] else 0


def _mkdirs(dest, parts):
    path = dest
    for p in parts:
        path = os.path.join(path, p)
        if os.path.islink(path):
            raise SystemExit(f"refusing to write through a link: {path}")
        if not os.path.isdir(path):
            os.mkdir(path, 0o755)


def _kind(m):
    return "symlink" if m.issym() else "hardlink" if m.islnk() else "device" if (m.ischr() or m.isblk()) \
        else "fifo" if m.isfifo() else "other"


def _opt(argv, flag, default):
    return argv[argv.index(flag) + 1] if flag in argv else default


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
