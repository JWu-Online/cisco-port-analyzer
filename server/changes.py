"""
What changed since last night: compares a switch's nightly snapshot with its previous good one.

A snapshot is the folder <log_root>/<day>/nightly/<switch_dir_name(address)>/ (see the nightly collector); it is
"good" when meta.json is there. write_changes() puts changes.md (for a person) and changes.json next to them.

The config text comes from the config backup collection (<day>/config/<switch>/config.txt) or, on days before that
existed, from the nightly snapshot (<day>/nightly/<switch>/config.txt). A day with neither has no config to compare:
the diff then goes against the newest earlier day that has one.
"""

import difflib
import json
import re
from datetime import datetime, timedelta
from pathlib import Path

from .store import _atomic_write, mask_secrets, switch_dir_name

_DAY = re.compile(r"\d{4}-\d{2}-\d{2}$")
# Lines that change every night without anyone touching the switch.
_NOISE = ("Current configuration", "Last configuration change", "NVRAM config last updated", "ntp clock-period")
CONFIG_CHANGED = "The configuration changed (turn on config backup to see what)."
CONFIG_NOT_BACKED_UP = "The configuration changed (the config backup didn't run or failed today)."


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


def _config_in(root, day, dirname):
    """<day>/config/<dir>/config.txt, else the old <day>/nightly/<dir>/config.txt, else None."""
    for sub in ("config", "nightly"):
        path = Path(root) / day / sub / dirname / "config.txt"
        if path.is_file():
            return path
    return None


def _config_file(root, day, address):
    """The saved config of this switch on this day (see _config_in), or None."""
    return _config_in(root, day, switch_dir_name(address))


def _config_before(root, dirname, before_day):
    """The newest config of this switch from a day earlier than before_day, or None."""
    for day in _days(root):
        if day < before_day:
            path = _config_in(root, day, dirname)
            if path:
                return path
    return None


def _snapshot_place(folder):
    """(log root, day, switch folder name) of a snapshot folder <root>/<day>/nightly/<dir>."""
    folder = Path(folder)
    return folder.parent.parent.parent, folder.parent.parent.name, folder.name


def _config_lines(path):
    """The config's lines worth comparing, or None when there is no config file: no config to compare, which is
    not an empty config."""
    if path is None:
        return None
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    lines = [l.rstrip() for l in mask_secrets(text).splitlines()]
    return [l for l in lines if l.strip() and not l.lstrip().startswith("!") and not l.startswith(_NOISE)]


def _config_diff(old, new):
    """old, new: config file paths (or None)."""
    a, b = _config_lines(old), _config_lines(new)
    added, removed = [], []
    if a is None or b is None:                # one side has no config: never show the other as all added/removed
        return {"added": added, "removed": removed}, False
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag in ("replace", "delete"):
            removed += a[i1:i2]
        if tag in ("replace", "insert"):
            added += b[j1:j2]
    return {"added": added, "removed": removed}, True


def _config_note(old_meta, new_meta, config_on=False):
    """When the switch says (config_changed_s, Cisco only) its config changed after the previous snapshot was
    taken: CONFIG_CHANGED, or CONFIG_NOT_BACKED_UP when config backup is on (it didn't run or failed that day).
    Else ""."""
    secs = new_meta.get("config_changed_s")
    if isinstance(secs, bool) or not isinstance(secs, (int, float)):
        return ""
    try:
        now = datetime.fromisoformat(new_meta["when"])
        before = datetime.fromisoformat(old_meta["when"])
    except (KeyError, TypeError, ValueError):
        return ""
    if now - timedelta(seconds=secs) <= before:
        return ""
    return CONFIG_NOT_BACKED_UP if config_on else CONFIG_CHANGED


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


def diff_switch(old, new, failed_since="", old_config=None, config_on=False):
    """Compare two snapshot folders (either may be None). failed_since: the first night the switch was unreachable.
    old_config: the older config file to compare with; by default the old snapshot's day's, else the newest before.
    config_on: config backup is turned on (only changes the wording of the "configuration changed" note)."""
    old_meta = _read_json(old, "meta.json", {}) if old else {}
    new_meta = _read_json(new, "meta.json", {}) if new else {}
    d = {"address": new_meta.get("address") or old_meta.get("address", ""),
         "name": new_meta.get("name") or old_meta.get("name", ""),
         "config": {"added": [], "removed": []}, "config_note": "", "ports": [], "members": [],
         "neighbors": {"appeared": [], "gone": []}, "rebooted": False,
         "unreachable_since": failed_since if not new else "", "first_snapshot": bool(new and not old)}
    if not (old and new):
        return d
    root, new_day, dirname = _snapshot_place(new)
    old_root, old_day, _ = _snapshot_place(old)
    if old_config is None:
        old_config = _config_in(old_root, old_day, dirname) or _config_before(old_root, dirname, old_day)
    new_config = _config_in(root, new_day, dirname)
    d["config"], compared = _config_diff(old_config, new_config)
    if not compared and new_config is None:          # that day's config is there: never say to turn backup on
        d["config_note"] = _config_note(old_meta, new_meta, config_on)
    d["ports"] = _port_changes(old, new)
    d["members"] = _member_changes(old_meta, new_meta)
    d["rebooted"] = _rebooted(old_meta, new_meta)
    a, b = _neighbor_set(old), _neighbor_set(new)
    d["neighbors"] = {"appeared": sorted(b - a), "gone": sorted(a - b)}
    return d


def _has_change(d):
    return bool(d["config"]["added"] or d["config"]["removed"] or d["config_note"] or d["ports"] or d["members"] or d["rebooted"]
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
    if d["config_note"]:
        out += ["Configuration:", f"- {d['config_note']}", ""]
    if d["config"]["added"] or d["config"]["removed"]:
        out += ["Configuration:"] + [f"- removed: {l.strip()}" for l in d["config"]["removed"]] \
            + [f"- added: {l.strip()}" for l in d["config"]["added"]] + [""]
    return out


def write_changes(root, day, switches, failed, config_on=False):
    """Write <day>/nightly/changes.json and changes.md. failed: {address: first failed night} for unreachable switches.
    The nightly run writes them, and the config backup run writes them again (it runs later, so its config diff
    gets in). A switch with no snapshot that day still gets its config diff when that day's config is there.
    config_on: config backup is turned on (see _config_note)."""
    results = []
    for sw in switches:
        address = sw["address"]
        dirname = switch_dir_name(address)
        folder = Path(root) / day / "nightly" / dirname
        new = folder if (folder / "meta.json").is_file() else None
        old = previous_snapshot(root, address, day)
        if new is None and address not in failed:
            today_config = _config_in(root, day, dirname)
            if today_config is None:
                continue                  # no snapshot, no config and not reported failed: nothing to say
            d = diff_switch(old, None)    # config only (no nightly snapshot that day)
            d["config"], _ = _config_diff(_config_before(root, dirname, day), today_config)
            d["address"] = d["address"] or address
            d["name"] = d["name"] or sw.get("name", "")
            if _has_change(d):
                results.append(d)
            continue
        before = _config_before(root, dirname, day) if new else None
        d = diff_switch(old, new, failed.get(address, ""), old_config=before, config_on=config_on)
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
