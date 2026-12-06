#!/usr/bin/env python3
"""Combine scanner output and the AI review into report.json and print the agent view.

report.json has two parts:
  agent      fixed vocabulary only (verdict, counts, rule ids, severities, cleaned paths, line numbers).
             This is the ONLY part an AI agent may read, and the only part printed on stdout.
  untrusted  text influenced by the scanned repo (AI summary, reasons, excerpts, dependency names),
             cleaned and with secrets removed. Shown to humans by bin/vet-repo-show.

Usage: report.py <pulled_out_dir> <report.json> [--url URL] [--patterns FILE]...
Exit code: 0 SAFE, 10 REVIEW, 20 DANGER."""
import json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sanitize import clean, safe_path, safe_id, safe_int, enum

LEVELS = ["SAFE", "REVIEW", "DANGER"]
SEVS = ["high", "medium", "low"]
VERSION = "0.2.0"


def main(argv):
    d, out_path = argv[0], argv[1]
    url = argv[argv.index("--url") + 1] if "--url" in argv else ""
    patterns = load_patterns([argv[i + 1] for i, a in enumerate(argv) if a == "--patterns"])
    redact = lambda s, n=400: clean(apply_patterns(s if isinstance(s, str) else str(s), patterns), n)

    def load(name, default):
        try:
            return json.load(open(os.path.join(d, name), errors="replace"))
        except Exception:
            return default

    floor, flags, errors = "SAFE", [], []

    def raise_to(level, rule, sev, path="", line=0):
        nonlocal floor
        flags.append({"rule": safe_id(rule), "severity": sev, "path": safe_path(path) if path else "", "line": safe_int(line)})
        if LEVELS.index(level) > LEVELS.index(floor):
            floor = level

    clone = load("clone.json", {})
    if clone.get("error"):
        errors.append("clone_failed")
    limits = load("limits.json", {})
    if load("skipped.json", {}).get("error") == "over_limits":
        errors.append("over_limits")
        raise_to("REVIEW", "limits.over_limits", "high")

    autorun = load("autorun.json", [])
    autorun = autorun if isinstance(autorun, list) else []
    for f in autorun:
        if f.get("severity") == "high":
            raise_to("REVIEW", f.get("rule", "autorun.unknown"), "high", f.get("file", ""), f.get("line", 0))

    osv = load("osv.json", {}) or {}
    vuln_ids = set()
    for o in walk(osv):
        if isinstance(o, dict) and isinstance(o.get("vulnerabilities"), list):
            for v in o["vulnerabilities"]:
                if isinstance(v, dict) and re.fullmatch(r"[A-Za-z0-9._:-]{1,64}", str(v.get("id", ""))):
                    vuln_ids.add(v["id"])
    for vid in sorted(i for i in vuln_ids if i.startswith("MAL-")):
        raise_to("DANGER", "osv.known_malware." + vid, "high")

    gd_untrusted = []
    for rec in json_objects(os.path.join(d, "guarddog.jsonl")):
        res, man = rec.get("result"), rec.get("manifest", "")
        entries = ([(f"{x.get('dependency')}@{x.get('version')}", x.get("result")) for x in res if isinstance(x, dict)]
                   if isinstance(res, list) else [(res.get("package") or "(source)", res)] if isinstance(res, dict) else [])
        for name, r in entries:
            hits = guarddog_hits(r)
            for h in hits:
                raise_to("REVIEW", "guarddog." + h, "high", man)
            if hits:
                gd_untrusted.append({"manifest": redact(man, 200), "dependency": redact(name, 200), "rules": [safe_id(h) for h in hits]})

    sem = load("semgrep.json", {}) or {}
    sem_results = sem.get("results", []) if isinstance(sem, dict) else []
    sem_err = sum(1 for r in sem_results if isinstance(r, dict) and r.get("extra", {}).get("severity") == "ERROR")

    ai, ai_ok = None, True
    try:
        raw = open(os.path.join(d, "ai.json"), errors="replace").read()
        ai = json.loads(raw[raw.index("{"): raw.rindex("}") + 1])
        assert isinstance(ai, dict) and enum(ai.get("verdict"), LEVELS, None)
    except Exception:
        ai, ai_ok = {"verdict": "REVIEW", "summary": "AI review failed or returned unreadable output.", "findings": []}, False
        errors.append("ai_unreadable")
        raise_to("REVIEW", "ai.unreadable", "high")
    ai_verdict = enum(ai.get("verdict"), LEVELS, "REVIEW")
    skipped_ai = bool(ai.get("skipped"))

    final = max(ai_verdict, floor, key=LEVELS.index)
    excerpts = load("excerpts.json", [])
    excerpts = excerpts if isinstance(excerpts, list) else []
    commit = clone.get("commit", "") if re.fullmatch(r"[0-9a-f]{40}", str(clone.get("commit", ""))) else ""

    findings_agent, findings_untrusted = [], []
    for i, f in enumerate(excerpts[:30], 1):
        if not isinstance(f, dict):
            continue
        path, line = str(f.get("file", "")), safe_int(f.get("line"))
        findings_agent.append({"id": i, "source": "ai" if f.get("source") == "ai" else "rule",
                               "rule": safe_id(f.get("rule") or "ai.finding"),
                               "severity": enum(f.get("severity"), SEVS, "medium"), "path": safe_path(path), "line": line})
        link = ""
        if url.startswith("https://github.com/") and commit and safe_path(path) == path:
            link = f"{url}/blob/{commit}/{path}" + (f"#L{line}" if line else "")
        code = [[safe_int(n), redact(c, 220)] for n, c in (f.get("code") or []) if isinstance(c, str)][:20]
        findings_untrusted.append({"id": i, "path": redact(path, 300), "why": redact(f.get("why", ""), 500),
                                   "link": link, "code": code})

    report = {
        "schema": 1, "tool_version": VERSION,
        "agent": {
            "verdict": final, "ai_verdict": "SKIPPED" if skipped_ai else ai_verdict, "rule_minimum": floor,
            "target": {"kind": "github" if url.startswith("https://github.com/") else "local",
                       "url": url if re.fullmatch(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", url) else "",
                       "commit": commit},
            "counts": {"autorun_high": sum(1 for f in autorun if f.get("severity") == "high"), "autorun_total": len(autorun),
                       "semgrep_error": sem_err, "semgrep_total": len(sem_results),
                       "osv_vulns": len(vuln_ids), "osv_malware": sum(i.startswith("MAL-") for i in vuln_ids),
                       "guarddog_flagged_deps": len(gd_untrusted),
                       "repo_mb": safe_int(limits.get("repo_mb")), "repo_files": safe_int(limits.get("files"))},
            "flags": flags[:60], "findings": findings_agent, "errors": errors,
        },
        "untrusted": {
            "ai_summary": redact(ai.get("summary", ""), 1200),
            "findings": findings_untrusted,
            "rule_reasons": [{"rule": safe_id(f.get("rule", "")), "path": redact(f.get("file", ""), 300),
                              "line": safe_int(f.get("line")), "why": redact(f.get("why", ""), 400)} for f in autorun[:200]],
            "guarddog": gd_untrusted[:100],
        },
    }
    tmp = out_path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(report, fh, indent=1)
    os.replace(tmp, out_path)
    print_agent(report["agent"])
    return {"SAFE": 0, "REVIEW": 10, "DANGER": 20}[final]


def print_agent(a):
    """Fixed-vocabulary view. Never prints untrusted text."""
    print(f"VERDICT: {a['verdict']}   (AI: {a['ai_verdict']}, rule minimum: {a['rule_minimum']})")
    t = a["target"]
    print(f"target: {t['kind']} {t['url']} {t['commit']}".rstrip())
    print("counts: " + " ".join(f"{k}={v}" for k, v in a["counts"].items()))
    if a["errors"]:
        print("errors: " + " ".join(a["errors"]))
    if a["flags"]:
        print("rule flags:")
        for f in a["flags"]:
            loc = f"{f['path']}:{f['line']}" if f["line"] else f["path"]
            print(f"  [{f['severity']}] {f['rule']}  {loc}".rstrip())
    if a["findings"]:
        print("findings:")
        for f in a["findings"]:
            loc = f"{f['path']}:{f['line']}" if f["line"] else f["path"]
            print(f"  {f['id']}. [{f['severity']}] {f['source']} {f['rule']}  {loc}")


def guarddog_hits(r):  # capability-* rules are informational (e.g. express uses http); ignore them
    res = r.get("results") if isinstance(r, dict) else None
    return sorted(k for k, v in res.items() if v and not str(k).startswith("capability-")) if isinstance(res, dict) else []


def walk(o):
    yield o
    if isinstance(o, dict):
        for v in o.values():
            yield from walk(v)
    elif isinstance(o, list):
        for v in o:
            yield from walk(v)


def json_objects(path):  # concatenated JSON objects
    try:
        txt = open(path, errors="replace").read()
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
            if isinstance(obj, dict):
                out.append(obj)
        except ValueError:
            break
    return out


def load_patterns(files):
    pats = []
    for f in files:
        if not f or not os.path.isfile(f):
            continue
        for line in open(f):
            line = line.strip()
            if line and not line.startswith("#"):
                try:
                    pats.append(re.compile(line))
                except re.error:
                    print(f"warning: bad redaction pattern skipped in {f}", file=sys.stderr)
    return pats


def apply_patterns(s, pats):
    for p in pats:
        s = p.sub("[REDACTED]", s)
    return s


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
