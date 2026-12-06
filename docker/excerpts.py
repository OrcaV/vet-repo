#!/usr/bin/env python3
"""Runs INSIDE the AI container after the review. For every AI finding and every high rule finding,
cut a short code excerpt from the repo. Output: /home/node/out/excerpts.json
All text is cleaned with sanitize.clean() (no control/escape characters)."""
import json, os, sys
sys.path.insert(0, "/opt/vet")
from sanitize import clean, safe_int

REPO, OUT = "/home/node/repo", "/home/node/out"
CTX, HEAD = 3, 12  # lines of context; lines shown for whole-file findings


def load(p, d):
    try:
        raw = open(p, errors="replace").read()
        return json.loads(raw[raw.index("{"): raw.rindex("}") + 1]) if p.endswith("ai.json") else json.loads(raw)
    except Exception:
        return d


items, seen = [], set()
ai = load(f"{OUT}/ai.json", {})
for f in (ai.get("findings") or []) if isinstance(ai, dict) else []:
    if isinstance(f, dict):
        items.append(("ai", f))
ai_files = {str(f.get("file")) for _, f in items}
for f in load(f"{OUT}/autorun.json", []):
    if f.get("severity") == "high" and f.get("file") not in ai_files:
        items.append(("rule", f))

out = []
for src, f in items[:30]:
    rel, line = str(f.get("file", "")), safe_int(f.get("line"))
    if (rel, line) in seen:
        continue
    seen.add((rel, line))
    path = os.path.realpath(os.path.join(REPO, rel))
    code = []
    if path.startswith(REPO + "/") and os.path.isfile(path) and not os.path.islink(os.path.join(REPO, rel)):
        if b"\0" in open(path, "rb").read(8192):
            code = [[0, "(binary file, no excerpt)"]]
        else:
            lines = open(path, errors="replace").read().splitlines()
            lo, hi = (max(1, line - CTX), min(len(lines), line + CTX)) if line > 0 else (1, min(len(lines), HEAD))
            code = [[n, clean(lines[n - 1], 200)] for n in range(lo, hi + 1)]
    out.append({"source": src, "severity": str(f.get("severity", "")), "rule": str(f.get("rule", "")),
                "file": rel, "line": line, "why": clean(f.get("why", ""), 400), "code": code})

json.dump(out, open(f"{OUT}/excerpts.json", "w"), indent=1)
