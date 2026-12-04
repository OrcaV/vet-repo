#!/usr/bin/env python3
"""Runs INSIDE the container after the AI review. For every AI finding and every high autorun
finding, cut a short code excerpt from the repo. Output: /home/node/out/excerpts.json
Excerpt text is sanitized (no control/escape characters) so it is safe to print in a terminal."""
import json, os, re

REPO, OUT = "/home/node/repo", "/home/node/out"
CTX, MAXW, HEAD = 3, 200, 12  # lines of context, max chars per line, lines shown for whole-file findings

def load(p, d):
    try:
        raw = open(p).read()
        return json.loads(raw[raw.index("{"): raw.rindex("}") + 1]) if p.endswith("ai.json") else json.loads(raw)
    except Exception:
        return d

def clean(s):
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩]", "?", s)
    return s if len(s) <= MAXW else s[:MAXW] + " ...[cut]"

items, seen = [], set()
ai = load(f"{OUT}/ai.json", {})
for f in ai.get("findings", []) if isinstance(ai, dict) else []:
    if isinstance(f, dict):
        items.append(("ai", f))
ai_files = {str(f.get("file")) for _, f in items}
for f in load(f"{OUT}/autorun.json", []):
    if f.get("severity") == "high" and f.get("file") not in ai_files:  # skip files the AI already covered
        items.append(("rule", f))

out = []
for src, f in items[:30]:
    rel = str(f.get("file", ""))
    try:
        line = int(f.get("line") or 0)
    except (TypeError, ValueError):
        line = 0
    key = (rel, line)
    if key in seen:
        continue
    seen.add(key)
    path = os.path.realpath(os.path.join(REPO, rel))
    code = []
    if path.startswith(REPO + "/") and os.path.isfile(path) and not os.path.islink(os.path.join(REPO, rel)):
        if b"\0" in open(path, "rb").read(8192):
            out.append({"source": src, "severity": f.get("severity"), "file": clean(rel), "line": line,
                        "why": clean(str(f.get("why", ""))), "code": [[0, "(binary file, no excerpt)"]]})
            continue
        lines = open(path, errors="replace").read().splitlines()
        lo, hi = (max(1, line - CTX), min(len(lines), line + CTX)) if line > 0 else (1, min(len(lines), HEAD))
        code = [[n, clean(lines[n - 1])] for n in range(lo, hi + 1)]
    out.append({"source": src, "severity": f.get("severity"), "file": clean(rel), "line": line,
                "why": clean(str(f.get("why", ""))), "code": code})

json.dump(out, open(f"{OUT}/excerpts.json", "w"), indent=1)
