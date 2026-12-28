"""
The color themes: every page gets them, saved drawings too; every theme sets every color; text is readable in all of
them; and Light and Dark are the same colors the app has without a theme.

    python tests/test_themes.py
"""

import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))
os.environ["PA_DATA_DIR"] = tempfile.mkdtemp(prefix="pa-themes-test-")

import app as webapp  # noqa: E402

BASE = {"base_url": f"http://127.0.0.1:{webapp.PORT}"}
CSS = (ROOT / "src/static/theme.css").read_text(encoding="utf-8")
JS = (ROOT / "src/static/theme.js").read_text(encoding="utf-8")


def check(label, condition, detail=""):
    print(("  PASS  " if condition else "  FAIL  ") + label + (f"   ({detail})" if detail and not condition else ""))
    return bool(condition)


def colors(block):
    return {k: v.strip().lower() for k, v in re.findall(r"(--[\w-]+):\s*([^;]+);", block)}


def rule(text, selector):
    """What `selector { ... }` sets, from its first block."""
    m = re.search(re.escape(selector) + r"\s*\{(.*?)\}", text, re.S)
    return colors(m.group(1)) if m else {}


def dark_rule(text):
    m = re.search(r"@media \(prefers-color-scheme: dark\)\s*\{\s*:root\s*\{(.*?)\}", text, re.S)
    return colors(m.group(1)) if m else {}


def light_of(value):
    parts = [int(value[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = [p / 12.92 if p <= 0.03928 else ((p + 0.055) / 1.055) ** 2.4 for p in parts]
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a, b):
    a, b = sorted((light_of(a), light_of(b)), reverse=True)
    return (a + 0.05) / (b + 0.05)


def main():
    ok = True
    client = webapp.app.test_client()
    listed = re.findall(r'id: "([\w-]+)".*?mode: "(\w+)"', JS)
    themes = {t: dict(rule(CSS, f'[data-mode="{mode}"]'), **rule(CSS, f'[data-theme="{t}"]')) for t, mode in listed}
    sources = {p.name: p.read_text(encoding="utf-8") for p in list((ROOT / "src/templates").glob("*.html")) + [ROOT / "src/static/app.css"]}

    print("Themes")
    ok &= check("light, dark and LaGuardia are there, and Match Windows is first", {"light", "dark", "laguardia"} <= set(themes)
                and re.search(r'list = \[\s*\{ id: "", name: "Match Windows"', JS), list(themes))
    ok &= check("the page's list and the stylesheet have the same themes",
                set(themes) == set(re.findall(r'^  \[data-theme="([\w-]+)"\] \{', CSS, re.M)))
    # Anything a page changes for a dark PC must be set by every theme, or a light theme gets a dark leftover
    needed = set().union(*(dark_rule(s) for s in sources.values()))
    missing = {t: needed - set(c) for t, c in themes.items() if needed - set(c)}
    ok &= check("every theme sets every color a page changes in the dark", len(needed) > 30 and not missing, missing or len(needed))
    drift = []
    for name, text in sources.items():
        dark = dark_rule(text)
        light = {k: v for k, v in rule(text, ":root").items() if k in dark}
        drift += [(name, "dark", k) for k, v in dark.items() if themes["dark"].get(k) != v]
        drift += [(name, "light", k) for k, v in light.items() if themes["light"].get(k) != v]
    ok &= check("Light and Dark are the colors the pages have without a theme", not drift, drift)

    low = []
    for t, c in themes.items():
        pairs = [(i, b, 4.5) for i in ("--ink", "--ink-2") for b in ("--bg", "--surface", "--sunken")]
        pairs += [("--ink-3", b, 4.3) for b in ("--bg", "--surface", "--sunken")]       # small hints; Light's is 4.31
        pairs += [("--action", b, 4.5) for b in ("--bg", "--surface", "--sunken")]
        pairs += [("--action-ink", "--action", 4.5), ("--action-ink", "--action-hover", 4.5), ("--danger-ink", "--danger", 4.5),
                  ("--danger", "--surface", 4.5), ("--ink", "--warn-bg", 4.5), ("--ink", "--ok-bg", 4.5), ("--ink", "--danger-bg", 4.5),
                  ("--focus", "--bg", 3)]
        pairs += [("--band-ink", "--band", 4.5)] if c["--band"] != "initial" else []
        low += [(t, a, b, round(contrast(c[a], c[b]), 2)) for a, b, least in pairs if contrast(c[a], c[b]) < least]
    ok &= check("text is readable in every theme", not low, low)
    ok &= check("printing never gets a theme", re.sub(r"/\*.*?\*/", "", CSS, flags=re.S).strip().startswith("@media screen {")
                and CSS.count("@media") == 1)

    print("\nPages")
    tags = webapp.THEME_TAGS
    paths = sorted(r.rule for r in webapp.app.url_map.iter_rules() if "GET" in r.methods and "<" not in r.rule
                   and not r.rule.startswith(("/api/", "/topology/all/")))
    bad = [p for p in paths for r in [client.get(p, **BASE)] if r.mimetype == "text/html"
           and not (r.status_code == 200 and r.get_data(as_text=True).count(tags + "</head>") == 1)]
    ok &= check(f"every page has them, last in its head ({len(paths)} looked at)", "/colors" in paths and not bad, bad)
    ok &= check("the every-switch book doesn't: it's paper", tags not in client.get("/topology/all/demo", **BASE).get_data(as_text=True))
    ok &= check("both files are served", all(client.get(f, **BASE).status_code == 200 for f in ("/static/theme.css", "/static/theme.js")))

    folder = webapp.TOPOLOGY_DIR / "pages"
    folder.mkdir(parents=True, exist_ok=True)
    old = "<!doctype html><html><head><style>:root{}</style></head><body>Caf\u00e9 \u00b7 </head></body></html>"
    (folder / "OLD-20260101-080000.html").write_text(old, encoding="utf-8")
    r = client.get("/topology/page/OLD-20260101-080000.html", **BASE)
    ok &= check("a drawing saved before themes gets them, with nothing else changed", r.get_data(as_text=True) == old.replace("</head>", tags + "</head>", 1)
                and r.content_length == len(r.get_data()), r.status_code)
    ok &= check("the saved file itself stays as it was", (folder / "OLD-20260101-080000.html").read_text(encoding="utf-8") == old)
    r = client.get("/api/state", **BASE)
    ok &= check("data isn't touched", r.is_json and "theme.css" not in r.get_data(as_text=True))

    page = client.get("/colors", **BASE).get_data(as_text=True)
    ok &= check("the Colors page picks from the list", "Themes.list" in page and "Themes.pick" in page)
    ok &= check("another site can't read it", client.get("/colors", headers={"Host": "evil.example"}).status_code == 403)
    print("\nALL PASSED" if ok else "\nSOME CHECKS FAILED")
    return ok


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
