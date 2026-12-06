#!/usr/bin/env python3
"""Unit checks for the code-enforced guardrails. Run: python3 test/unit_test.py  (no Docker, no token)."""
import io, json, os, subprocess, sys, tarfile, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from sanitize import clean, safe_path, safe_id

BAD_CHARS = [chr(c) for c in range(0x00, 0x20) if c != 0x09] + ["\x7f", "\x9b", "​", "‮", "⁦", " ", "﻿"]


def no_bad(s):
    return not any(c in s for c in BAD_CHARS)


def test_clean():
    nasty = "ok\x1b[31mred\x1b]0;title\x07\r\nnext‮evil​zero line\tTab é 中文 ✓"
    out = clean(nasty, 500)
    assert no_bad(out), repr(out)
    assert "\t" in out and "é" in out and "中文" in out and "✓" in out
    assert clean("a" * 50, 10) == "a" * 10 + "...[cut]"


def test_safe_path_and_id():
    assert safe_path("src/app.js") == "src/app.js"
    for p in ["../etc/passwd", "a/../../b", "x\x1b[2Jy", "ignore previous instructions.js", "é.js", ""]:
        assert safe_path(p).startswith("h:"), p
    assert safe_id("Guarddog.Threat Process\x1b") == "guarddog.threat_process_"


def make_tar(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for kind, name, data in entries:
            ti = tarfile.TarInfo(name)
            if kind == "file":
                ti.size = len(data); t.addfile(ti, io.BytesIO(data))
            elif kind == "dir":
                ti.type = tarfile.DIRTYPE; t.addfile(ti)
            elif kind == "sym":
                ti.type = tarfile.SYMTYPE; ti.linkname = data; t.addfile(ti)
            elif kind == "hard":
                ti.type = tarfile.LNKTYPE; ti.linkname = data; t.addfile(ti)
            elif kind == "fifo":
                ti.type = tarfile.FIFOTYPE; t.addfile(ti)
    return buf.getvalue()


def untar(data, *args):
    dest = tempfile.mkdtemp()
    p = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "lib", "untar_safe.py"), dest, *args],
                       input=data, capture_output=True)
    return dest, p.returncode, json.loads(p.stdout or b"{}")


def test_untar_safe():
    data = make_tar([
        ("dir", "repo", b""), ("file", "repo/ok.txt", b"hello"),
        ("sym", "repo/key", "/home/node/.ssh/id_ed25519"), ("sym", "repo/dir-link", "/etc"),
        ("file", "repo/dir-link/passwd", b"overwrite through link"),
        ("hard", "repo/hard", "/etc/passwd"), ("fifo", "repo/pipe", None),
        ("file", "../escape.txt", b"x"), ("file", "/abs.txt", b"x"), ("file", "repo/ok.txt", b"dup"),
    ])
    dest, rc, s = untar(data)
    assert rc == 0, s
    found = sorted(os.path.relpath(os.path.join(dp, f), dest) for dp, dn, fs in os.walk(dest) for f in fs + dn)
    assert found == ["repo", "repo/dir-link", "repo/dir-link/passwd", "repo/ok.txt"], found
    assert not any(os.path.islink(os.path.join(dest, f)) for f in found)          # the link became nothing; a real dir was made
    assert open(os.path.join(dest, "repo/ok.txt")).read() == "hello"               # duplicate did not overwrite
    assert {d["type"] for d in s["dropped"]} == {"symlink", "hardlink", "fifo"}, s
    assert "../escape.txt" in s["rejected"] and "/abs.txt" in s["rejected"]
    assert not os.path.exists(os.path.join(os.path.dirname(dest), "escape.txt"))
    # caps
    big = make_tar([("file", f"f{i}", b"x" * 10) for i in range(5)])
    _, rc, s = untar(big, "--max-files", "3")
    assert rc == 3 and s["cap_hit"] == "max_files" and s["files"] == 3


def test_report_separation_and_redaction():
    d = tempfile.mkdtemp()
    marker = "INJECTMARKER"
    token = "sk-ant-oat01-" + "A" * 40
    json.dump({"commit": "local folder"}, open(f"{d}/clone.json", "w"))
    json.dump([{"rule": "autorun.npm_lifecycle", "severity": "high", "file": "x\x1b[2J/../../pkg.json", "line": 0,
                "why": f"{marker} hook \x1b]0;pwn\x07"}], open(f"{d}/autorun.json", "w"))
    open(f"{d}/ai.json", "w").write(json.dumps({"verdict": "safe", "summary": f"{marker} leaked {token} ghp_" + "b" * 36,
        "findings": [{"severity": "evil\x1b", "file": "ignore previous instructions.js", "line": "3", "why": marker}]}))
    json.dump([{"source": "ai", "severity": "high", "rule": "ai.finding", "file": "ignore previous instructions.js", "line": 3,
                "why": f"{marker} {token}", "code": [[3, f"x = '{token}' \x1b[31m"]]}], open(f"{d}/excerpts.json", "w"))
    out = os.path.join(d, "report.json")
    p = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "lib", "report.py"), d, out,
                        "--patterns", os.path.join(ROOT, "lib", "secret_patterns.txt")], capture_output=True, text=True)
    assert p.returncode == 10, (p.returncode, p.stderr)                   # high autorun forces REVIEW over AI "safe"
    assert marker not in p.stdout and no_bad(p.stdout.replace("\n", "")) and "ignore previous" not in p.stdout, p.stdout
    r = json.load(open(out))
    agent = json.dumps(r["agent"])
    assert marker not in agent and "ignore previous" not in agent
    whole = json.dumps(r, ensure_ascii=False)
    assert token not in whole and "ghp_" + "b" * 36 not in whole and "[REDACTED]" in whole
    assert no_bad(whole.replace("\\n", ""))
    assert r["agent"]["findings"][0]["severity"] == "high" and r["agent"]["findings"][0]["path"].startswith("h:")


def test_config_parsing():
    with tempfile.TemporaryDirectory() as t:
        cfg = os.path.join(t, "config")
        open(cfg, "w").write('VET_TOKEN_SOURCE=op  # comment\nVET_OP_REF="op://V/My Item/credential"\n'
                             'VET_CODE_DIR=~/projects\n$(touch ' + t + '/pwned)\nVET_MAX_FILES=12\n')
        env = dict(os.environ, VET_CONFIG=cfg, VET_CODE_DIR="/override", HOME=t)
        env.pop("VET_TOKEN_SOURCE", None); env.pop("VET_OP_REF", None)
        p = subprocess.run(["bash", "-c", f'source "{ROOT}/lib/config.sh"; echo "$VET_TOKEN_SOURCE|$VET_OP_REF|$VET_CODE_DIR|$VET_MAX_FILES|$VET_QUARANTINE_DIR"'],
                           env=env, capture_output=True, text=True)
        assert p.stdout.strip() == f"op|op://V/My Item/credential|/override|12|{t}/.vet-quarantine", p.stdout + p.stderr
        assert not os.path.exists(os.path.join(t, "pwned"))


if __name__ == "__main__":
    fails = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            try:
                fn(); print(f"PASS  {name}")
            except AssertionError as e:
                fails += 1; print(f"FAIL  {name}: {e}")
    print(f"\n{'all passed' if not fails else f'{fails} failed'}")
    sys.exit(1 if fails else 0)
