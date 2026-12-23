"""
The home page: every tool and searchable feature leads somewhere real, no tool is left off, and the new name is
everywhere it should be, while the names Windows knows the app by stay the same.

    python tests/test_home.py
"""

import ast
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ["PA_DATA_DIR"] = tempfile.mkdtemp(prefix="pa-home-test-")

import app as webapp  # noqa: E402
import features  # noqa: E402
import tracker  # noqa: E402
from server import logins, tasks  # noqa: E402

BASE = {"base_url": f"http://127.0.0.1:{webapp.PORT}"}
OPENS = {"/config": {"run", "find", "compare", "ports"}, "/port-analyzer": {"switches"}}   # handled by the page's script


def check(label, condition, detail=""):
    print(("  PASS  " if condition else "  FAIL  ") + label + (f"   ({detail})" if detail and not condition else ""))
    return bool(condition)


def main():
    ok = True
    client = webapp.app.test_client()

    def page(path):
        r = client.get(path, **BASE)
        return r.get_data(as_text=True) if r.status_code == 200 else ""
    home = page("/")
    tools = [t for g in features.GROUPS for t in g["tools"]]
    found = [f for t in tools for f in t["features"]]
    print("Home page")
    ok &= check("it loads, with its name and the search box", "<h1>Switch Multitool</h1>" in home and 'id="q"' in home)
    ok &= check("every tool has a card", all(f'class="card" href="{t["href"]}"><strong>{t["title"]}<' in home for t in tools))
    bad = []
    for link in {x["href"] for x in tools + found}:
        path, _, part = link.partition("#")
        html = page(path)
        if not html or (part and f'id="{part}"' not in html and part not in OPENS.get(path, ())):
            bad.append(link)
    ok &= check("every link leads to a page, and to a part that's on it", not bad, bad)
    ok &= check("Config change's links are tools it opens", all(f'"{t}"' in page("/config").split("function fromLink")[1][:300]
                                                               for t in OPENS["/config"]))
    ok &= check("the switch list's link opens it", 'location.hash === "#switches"' in (ROOT / "static/app.js").read_text(encoding="utf-8"))
    ok &= check("every feature has a title, a line about it and words to find it by",
                all(f["title"] and f["about"] and f["words"] for f in found))
    ok &= check("no feature is listed twice", len({f["title"] for f in found}) == len(found))

    pages = {r.rule for r in webapp.app.url_map.iter_rules() if "GET" in r.methods and "<" not in r.rule
             and not r.rule.startswith("/api/") and not r.rule.endswith("/demo") and r.rule != "/"}
    here = {t["href"].split("#")[0] for t in tools}
    ok &= check("no page of the app is left off the home page", pages <= here, pages - here)
    ok &= check("every tool's page has the name, and a way home",
                all("Switch Multitool</title>" in page(p) and '<a class="link" href="/">&larr; Home</a>' in page(p) for p in pages),
                [p for p in pages if "Switch Multitool</title>" not in page(p) or "&larr; Home" not in page(p)])
    ok &= check("another site can't read it", client.get("/", headers={"Host": "evil.example"}).status_code == 403)

    print("\nNames that must not change: saved logins and scheduled tasks are kept under them")
    ok &= check("the Device tracker's", tracker.KEYRING_SERVICE == tracker.TASK_NAME == "Port Analyzer device tracker")
    ok &= check("the server's", logins.SERVICE == "Port Analyzer server" and tasks.TASK_PREFIX == "Port Analyzer server - ")

    ast.parse((ROOT / "features.py").read_text(encoding="utf-8"), feature_version=(3, 9))
    old = [p.name for p in (ROOT / "templates").glob("*.html") if re.search(r"Port Analyzer app|- Port Analyzer</title>", p.read_text(encoding="utf-8"))]
    ok &= check("no page still has the old app name", not old, old)
    print("\nALL PASSED" if ok else "\nSOME CHECKS FAILED")
    return ok


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
