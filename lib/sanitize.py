"""Deterministic cleaning for text that came from a scanned repo or from the AI reviewer.
Used on the host and inside the container. No model involved: allow-list by Unicode category."""
import hashlib
import re
import unicodedata

# Unicode categories that are safe to print: letters, marks, numbers, punctuation, symbols, plain space.
_ALLOWED_CATEGORIES = {"Lu", "Ll", "Lt", "Lm", "Lo", "Mn", "Mc", "Me", "Nd", "Nl", "No",
                       "Pc", "Pd", "Ps", "Pe", "Pi", "Pf", "Po", "Sm", "Sc", "Sk", "So", "Zs"}
_SAFE_PATH = re.compile(r"^[A-Za-z0-9._/-]{1,160}$")
_ID = re.compile(r"[^a-z0-9_.-]")


def clean(value, max_len=300):
    """Keep only printable characters (plus tab), replace the rest with '?', cap the length.
    Removes ANSI/terminal escapes, newlines, bidi overrides, zero-width and other format characters."""
    s = value if isinstance(value, str) else str(value)
    out = []
    for ch in s[: max_len + 1]:
        if ch == "\t" or unicodedata.category(ch) in _ALLOWED_CATEGORIES:
            out.append(ch)
        else:
            out.append("?")
    s = "".join(out)
    return s if len(s) <= max_len else s[:max_len] + "...[cut]"


def safe_path(value):
    """A path that is safe to show an AI agent: only [A-Za-z0-9._/-], no '..', else a short hash."""
    s = value if isinstance(value, str) else str(value)
    if _SAFE_PATH.match(s) and ".." not in s.split("/"):
        return s
    return "h:" + hashlib.sha256(s.encode("utf-8", "surrogatepass")).hexdigest()[:12]


def safe_id(value, max_len=80):
    """A rule id from fixed vocabulary: lowercase [a-z0-9_.-] only."""
    return _ID.sub("_", str(value).lower())[:max_len] or "unknown"


def safe_int(value, default=0):
    try:
        n = int(value)
        return n if 0 <= n < 10**9 else default
    except (TypeError, ValueError):
        return default


def enum(value, allowed, default):
    v = str(value).upper() if isinstance(value, str) else value
    for a in allowed:
        if isinstance(v, str) and v == a.upper():
            return a
    return default
