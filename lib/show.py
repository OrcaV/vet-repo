#!/usr/bin/env python3
"""Render report.json for a human. Everything is cleaned again before output.
  show.py REPORT            print to the terminal
  show.py REPORT --html     write REPORT.html (escaped, no scripts allowed) and print its path"""
import html, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sanitize import clean


def main(argv):
    path = argv[0]
    r = json.load(open(path))
    a, u = r.get("agent", {}), r.get("untrusted", {})
    if "--html" in argv:
        out = os.path.splitext(path)[0] + ".html"
        tmp = out + ".tmp"
        with open(tmp, "w") as fh:
            fh.write(render_html(a, u))
        os.replace(tmp, out)
        print(out)
    else:
        print(render_text(a, u))


def render_text(a, u):
    L = [f"VERDICT: {clean(a.get('verdict'))}   (AI: {clean(a.get('ai_verdict'))}, rule minimum: {clean(a.get('rule_minimum'))})",
         f"target: {clean(a.get('target', {}).get('url') or 'local folder')} {clean(a.get('target', {}).get('commit', ''))}",
         "", "AI summary (influenced by the scanned repo):", "  " + clean(u.get("ai_summary", ""), 1200)]
    for f in u.get("findings", []):
        L += ["", f" {f.get('id')}. {clean(f.get('path'))}", f"    {clean(f.get('why'), 500)}"]
        if f.get("link"):
            L.append(f"    {clean(f['link'])}")
        L += [f"    {n:5} | {clean(c, 220)}" for n, c in f.get("code", [])]
    if u.get("guarddog"):
        L += ["", "GuardDog flagged dependencies:"]
        L += [f"  {clean(g.get('manifest'))} -> {clean(g.get('dependency'))}: {', '.join(clean(x) for x in g.get('rules', []))}" for g in u["guarddog"]]
    return "\n".join(L)


def render_html(a, u):
    e = lambda s, n=500: html.escape(clean(s, n))
    rows = []
    for f in u.get("findings", []):
        code = "\n".join(f"{n:5} | {clean(c, 220)}" for n, c in f.get("code", []))
        link = f.get("link", "")
        link_html = f'<a href="{html.escape(link)}" rel="noreferrer noopener">{e(link)}</a>' if link.startswith("https://github.com/") else ""
        rows.append(f"<section><h3>{e(f.get('id'))}. {e(f.get('path'))}</h3><p>{e(f.get('why'))}</p>"
                    f"<p>{link_html}</p><pre>{html.escape(code)}</pre></section>")
    gd = "".join(f"<li>{e(g.get('manifest'))} &rarr; {e(g.get('dependency'))}: {e(', '.join(g.get('rules', [])))}</li>"
                 for g in u.get("guarddog", []))
    verdict = e(a.get("verdict"))
    return f"""<!doctype html><html><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>vet-repo report</title>
<style>body{{font:15px/1.5 system-ui,sans-serif;max-width:980px;margin:24px auto;padding:0 16px;color:#1b1b1b;background:#fff}}
pre{{background:#f4f4f4;padding:10px;overflow-x:auto}}h1 span{{padding:2px 10px;border-radius:6px;color:#fff;background:{'#2e7d32' if verdict=='SAFE' else '#b26a00' if verdict=='REVIEW' else '#c62828'}}}
.warn{{color:#666;font-size:13px}}@media(prefers-color-scheme:dark){{body{{background:#161616;color:#e8e8e8}}pre{{background:#222}}}}</style></head><body>
<h1>Verdict: <span>{verdict}</span></h1>
<p>AI: {e(a.get('ai_verdict'))} &middot; rule minimum: {e(a.get('rule_minimum'))} &middot; {e(a.get('target', {}).get('url') or 'local folder')} {e(a.get('target', {}).get('commit', ''))}</p>
<p class="warn">Text below comes from or was influenced by the scanned repo. It has been cleaned, but treat it as untrusted.</p>
<h2>AI summary</h2><p>{e(u.get('ai_summary', ''), 1200)}</p>
<h2>To review</h2>{''.join(rows) or '<p>No findings.</p>'}
{'<h2>GuardDog flagged dependencies</h2><ul>' + gd + '</ul>' if gd else ''}
</body></html>"""


if __name__ == "__main__":
    main(sys.argv[1:])
