#!/usr/bin/env python3
"""Combine scanner output + AI verdict into a final verdict. Usage: verdict.py <report_dir>
Rule-based results set a minimum level the AI cannot lower."""
import json, os, sys

D = sys.argv[1]
LEVELS = ["SAFE", "REVIEW", "DANGER"]

def load(name, default=None):
    try:
        return json.load(open(os.path.join(D, name)))
    except Exception:
        return default

def objects(path):  # concatenated JSON objects
    try:
        txt = open(path).read()
    except Exception:
        return []
    dec, i, out = json.JSONDecoder(), 0, []
    while i < len(txt):
        while i < len(txt) and txt[i].isspace():
            i += 1
        if i >= len(txt):
            break
        try:
            obj, i = dec.raw_decode(txt, i)
            out.append(obj)
        except ValueError:
            break
    return out

def walk(o):
    yield o
    if isinstance(o, dict):
        for v in o.values(): yield from walk(v)
    elif isinstance(o, list):
        for v in o: yield from walk(v)

floor, reasons = "SAFE", []
def raise_to(level, why):
    global floor
    reasons.append(f"{level}: {why}")
    if LEVELS.index(level) > LEVELS.index(floor):
        floor = level

clone = load("clone.json", {})
if "error" in clone:
    print("VERDICT: ERROR - clone failed (private repo, wrong URL, or network)"); sys.exit(2)

autorun = load("autorun.json", [])
highs = [f for f in autorun if f["severity"] == "high"]
for f in highs[:10]:
    raise_to("REVIEW", f"autorun {f['file']}:{f['line']} {f['why']}")

osv = load("osv.json", {}) or {}
vuln_ids = {v.get("id", "") for o in walk(osv) if isinstance(o, dict) and "vulnerabilities" in o
            for v in (o["vulnerabilities"] or [])}
for vid in sorted(i for i in vuln_ids if i.startswith("MAL-")):
    raise_to("DANGER", f"osv known malware {vid}")

def gd_hits(r):  # capability-* rules are informational (e.g. express uses http); ignore them
    res = r.get("results") if isinstance(r, dict) else None
    return sorted(k for k, v in res.items() if v and not k.startswith("capability-")) if isinstance(res, dict) else []

for rec in objects(os.path.join(D, "guarddog.jsonl")):
    res, man = rec.get("result"), rec.get("manifest")
    entries = ([(f"{d.get('dependency')}@{d.get('version')}", d.get("result")) for d in res if isinstance(d, dict)]
               if isinstance(res, list) else [(res.get("package") or "(source)", res)] if isinstance(res, dict) else [])
    for name, r in entries:
        hits = gd_hits(r)
        if hits:
            raise_to("REVIEW", f"guarddog {man} -> {name}: {', '.join(hits)}")

sem = load("semgrep.json", {}) or {}
sem_err = sum(1 for r in sem.get("results", []) if r.get("extra", {}).get("severity") == "ERROR")

ai = None
try:
    raw = open(os.path.join(D, "ai.json")).read()
    ai = json.loads(raw[raw.index("{"): raw.rindex("}") + 1])
    assert ai.get("verdict") in LEVELS
except Exception:
    ai = {"verdict": "REVIEW", "summary": "AI review failed or returned unreadable output.", "findings": []}
    reasons.append("REVIEW: AI review output unreadable")

final = max(ai["verdict"], floor, key=LEVELS.index)
print(f"VERDICT: {final}   (AI: {ai['verdict']}, rule-based minimum: {floor})")
print(f"commit: {clone.get('commit','?')}  ({clone.get('date','?')})")
print(f"\nAI summary: {ai.get('summary','')}")
URL = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2].startswith("https://github.com/") else ""
commit = clone.get("commit", "")
excerpts = load("excerpts.json", None)
if excerpts:
    print("\nTo review:")
    for i, f in enumerate(excerpts, 1):
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        print(f"\n {i}. [{f['severity']}] {loc}  ({'AI' if f['source'] == 'ai' else 'rule'})")
        print(f"    {f['why']}")
        if URL and len(commit) == 40:
            print(f"    {URL}/blob/{commit}/{f['file']}" + (f"#L{f['line']}" if f["line"] else ""))
        for n, code in f["code"]:
            print(f"    {'>' if n == f['line'] else ' '}{n:5} | {code}")
elif ai.get("findings"):
    print("\nAI findings:")
    for f in ai["findings"][:15]:
        print(f"  [{f.get('severity')}] {f.get('file')}:{f.get('line')}  {f.get('why')}")
if reasons:
    print("\nRule-based flags:")
    for r in reasons[:20]: print("  " + r)
print(f"\nCounts: autorun high={len(highs)} total={len(autorun)} | semgrep ERROR={sem_err} total={len(sem.get('results', []))} "
      f"| osv vulns={len(vuln_ids)} (malware={sum(i.startswith('MAL-') for i in vuln_ids)})")
