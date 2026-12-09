"""
What changed since last night: compares a switch's nightly snapshot with its previous good one.

A snapshot is the folder <log_root>/<day>/nightly/<switch_dir_name(address)>/ (see the nightly collector); it is
"good" when meta.json is there. write_changes() puts changes.md (for a person) and changes.json next to them.
"""

import difflib
import json
import re
from pathlib import Path

from .store import _atomic_write, mask_secrets, switch_dir_name

_DAY = re.compile(r"\d{4}-\d{2}-\d{2}$")
# Lines that change every night without anyone touching the switch.
_NOISE = ("Current configuration", "Last configuration change", "NVRAM config last updated", "ntp clock-period")


def _read_json(folder, name, default):
    try:
        return json.loads((Path(folder) / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _days(root):
    root = Path(root)
    if not root.is_dir():
        return []
    return sorted((p.name for p in root.iterdir() if p.is_dir() and _DAY.match(p.name)), reverse=True)


def previous_snapshot(root, address, before_day):
    """The latest good snapshot of this switch from a day earlier than before_day, or None."""
    for day in _days(root):
        if day < before_day:
            folder = Path(root) / day / "nightly" / switch_dir_name(address)
            if (folder / "meta.json").is_file():
                return folder
    return None


def _config_lines(folder):
    """The config's lines worth comparing, or None when the snapshot has no config.txt (the SNMP nightly saves
    none): no config to compare, which is not an empty config."""
    try:
        text = (Path(folder) / "config.txt").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    lines = [l.rstrip() for l in mask_secrets(text).splitlines()]
    return [l for l in lines if l.strip() and not l.lstrip().startswith("!") and not l.startswith(_NOISE)]


def _config_diff(old, new):
    a, b = _config_lines(old), _config_lines(new)
    added, removed = [], []
    if a is None or b is None:                # one side has no config: never show the other as all added/removed
        return {"added": added, "removed": removed}
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag in ("replace", "delete"):
            removed += a[i1:i2]
        if tag in ("replace", "insert"):
            added += b[j1:j2]
    return {"added": added, "removed": removed}


def _port_changes(old, new):
    before = {r["interface"]: r for r in _read_json(old, "portdocs.json", [])}
    out = []
    for r in _read_json(new, "portdocs.json", []):
        o = before.get(r["interface"])
        if not o:
            continue
        port = r["interface"]
        o_vlan, n_vlan = str(o.get("vlan", "")), str(r.get("vlan", ""))
        mode_changed = (o_vlan.lower() == "trunk") != (n_vlan.lower() == "trunk")
        if mode_changed:
            out.append({"port": port, "what": "mode", "old": o_vlan, "new": n_vlan})
        elif o_vlan != n_vlan:
            out.append({"port": port, "what": "vlan", "old": o_vlan, "new": n_vlan})
        if o.get("description", "") != r.get("description", ""):
            out.append({"port": port, "what": "description", "old": o.get("description", ""), "new": r.get("description", "")})
        o_st, n_st = o.get("status", ""), r.get("status", "")
        if o_st != n_st and "disabled" in (o_st, n_st):
            out.append({"port": port, "what": "admin", "old": o_st, "new": n_st})
    return out


def _member_changes(old_meta, new_meta):
    a, b = old_meta.get("members") or {}, new_meta.get("members") or {}
    out = []
    for num in sorted(set(a) | set(b), key=lambda n: (len(n), n)):
        if num in a and num not in b:
            out.append(f"member {num} gone (was {a[num].get('model') or 'unknown model'})")
        elif num in b and num not in a:
            out.append(f"member {num} added ({b[num].get('model') or 'unknown model'})")
        elif a[num].get("model") != b[num].get("model"):
            out.append(f"member {num} model changed from {a[num].get('model')} to {b[num].get('model')}")
    return out


def _rebooted(old_meta, new_meta):
    pairs = [(old_meta.get("uptime_seconds"), new_meta.get("uptime_seconds"))]
    a, b = old_meta.get("members") or {}, new_meta.get("members") or {}
    pairs += [(a[n].get("uptime_seconds"), b[n].get("uptime_seconds")) for n in a if n in b]
    return any(o is not None and n is not None and n < o for o, n in pairs)


def _neighbor_set(folder):
    return {f"{n.get('local', '')} {n.get('name', '')} ({n.get('port', '')})"
            for n in _read_json(folder, "neighbors.json", [])}


def diff_switch(old, new, failed_since=""):
    """Compare two snapshot folders (either may be None). failed_since: the first night the switch was unreachable."""
    old_meta = _read_json(old, "meta.json", {}) if old else {}
    new_meta = _read_json(new, "meta.json", {}) if new else {}
    d = {"address": new_meta.get("address") or old_meta.get("address", ""),
         "name": new_meta.get("name") or old_meta.get("name", ""),
         "config": {"added": [], "removed": []}, "ports": [], "members": [],
         "neighbors": {"appeared": [], "gone": []}, "rebooted": False,
         "unreachable_since": failed_since if not new else "", "first_snapshot": bool(new and not old)}
    if not (old and new):
        return d
    d["config"] = _config_diff(old, new)
    d["ports"] = _port_changes(old, new)
    d["members"] = _member_changes(old_meta, new_meta)
    d["rebooted"] = _rebooted(old_meta, new_meta)
    a, b = _neighbor_set(old), _neighbor_set(new)
    d["neighbors"] = {"appeared": sorted(b - a), "gone": sorted(a - b)}
    return d


def _has_change(d):
    return bool(d["config"]["added"] or d["config"]["removed"] or d["ports"] or d["members"] or d["rebooted"]
                or d["neighbors"]["appeared"] or d["neighbors"]["gone"] or d["unreachable_since"] or d["first_snapshot"])


def failed_since(root, address, day):
    """The first night of the run of failed nightly collections that ends on `day` ("" if it did not fail on `day`)."""
    since = ""
    for d in [x for x in _days(root) if x <= day]:
        status = None
        try:
            lines = (Path(root) / d / "runs.jsonl").read_text(encoding="utf-8").splitlines()
        except OSError:
            lines = []
        for line in lines:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if rec.get("collection") != "nightly":
                continue
            for s in rec.get("switches", []):
                if s.get("address") == address:
                    status = s.get("status")
        if status != "failed":
            break
        since = d
    return since


def _port_line(p):
    port, old, new = p["port"], p["old"], p["new"]
    if p["what"] == "vlan":
        return f"{port}: VLAN {old} -> {new}"
    if p["what"] == "mode":
        return f"{port}: {'now a trunk' if new.lower() == 'trunk' else 'no longer a trunk, now VLAN ' + new}"
    if p["what"] == "admin":
        return f"{port}: {'shut down' if new == 'disabled' else 'enabled again'}"
    return f"{port}: description '{old}' -> '{new}'"


def _section(d):
    out = [f"## {d['name'] or d['address']} ({d['address']})", ""]
    if d["unreachable_since"]:
        out += [f"Could not be reached: unreachable since {d['unreachable_since']}.", ""]
        return out
    if d["first_snapshot"]:
        out += ["First snapshot of this switch, nothing to compare with yet.", ""]
        return out
    if d["rebooted"]:
        out += ["Rebooted since the last snapshot.", ""]
    if d["members"]:
        out += ["Stack members:"] + [f"- {m}" for m in d["members"]] + [""]
    if d["ports"]:
        out += ["Ports:"] + [f"- {_port_line(p)}" for p in d["ports"]] + [""]
    if d["neighbors"]["appeared"] or d["neighbors"]["gone"]:
        out += ["Neighbors:"] + [f"- appeared: {n}" for n in d["neighbors"]["appeared"]] \
            + [f"- gone: {n}" for n in d["neighbors"]["gone"]] + [""]
    if d["config"]["added"] or d["config"]["removed"]:
        out += ["Configuration:"] + [f"- removed: {l.strip()}" for l in d["config"]["removed"]] \
            + [f"- added: {l.strip()}" for l in d["config"]["added"]] + [""]
    return out


def write_changes(root, day, switches, failed):
    """Write <day>/nightly/changes.json and changes.md. failed: {address: first failed night} for unreachable switches."""
    results = []
    for sw in switches:
        address = sw["address"]
        folder = Path(root) / day / "nightly" / switch_dir_name(address)
        new = folder if (folder / "meta.json").is_file() else None
        old = previous_snapshot(root, address, day)
        if new is None and address not in failed:
            continue                      # no snapshot and not reported failed: nothing to say
        d = diff_switch(old, new, failed.get(address, ""))
        d["address"] = d["address"] or address
        d["name"] = d["name"] or sw.get("name", "")
        if _has_change(d):
            results.append(d)
    results.sort(key=lambda d: (not d["unreachable_since"], d["name"] or d["address"]))
    nightly = Path(root) / day / "nightly"
    nightly.mkdir(parents=True, exist_ok=True)
    lines = [f"# What changed since last night ({day})", ""]
    if results:
        for d in results:
            lines += _section(d)
    else:
        lines += ["No changes.", ""]
    _atomic_write(nightly / "changes.md", "\n".join(lines))
    _atomic_write(nightly / "changes.json", json.dumps(results, indent=2, ensure_ascii=False))
