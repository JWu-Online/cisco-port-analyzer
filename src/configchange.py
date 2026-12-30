"""Config change: run commands on the switches you tick, and find a config line and remove it.

This is the only part of the app that changes a switch. It always logs in (telnet or SSH) with the login typed for
the run. How a change goes, on each switch:

    read the running-config -> send one line at a time, reading each answer -> read the running-config again and
    compare -> save it on the switch (startup-config), only when every line was taken and nothing else changed

Switches go one at a time until the change has worked on one, then in small groups. By default a problem stops the run, and the rest aren't touched.

What a run saves (data/config/<YYYYMMDD-HHMMSS>/): run.json, results.json and before/<switch>.txt, the config as it
was. Every line goes through mask_secrets first, so passwords and communities never reach a file, a page or the log.
"""

import json
import re
import subprocess
import sys
import threading
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from fnmatch import fnmatchcase
from pathlib import Path

import analyzer
import portdocs
import switches as sw
sys.path.append(str(Path(__file__).resolve().parent.parent))       # server/ is beside src/, in the main folder
from server.store import mask_secrets  # noqa: E402

MAX_LINES = 100
GROUP = 5                                    # switches changed at once, after it worked on one
CONFIG_TIMEOUT = 300                         # seconds for a whole running-config over telnet

# What each kind of switch types to keep its config after a reboot
SAVE_COMMANDS = {"cisco_ios": "write memory", "cisco_nxos": "copy running-config startup-config",
                 "dell_powerconnect": "copy running-config startup-config", "aruba_mas": "write memory"}


# ---------------------------------------------------------------------------
# Checking what was typed
# ---------------------------------------------------------------------------
_LOOK = re.compile(r"(?i)^(?:sh|sho|show|ping|traceroute)\s+\S")
_PIPE_OUT = re.compile(r"(?i)\|\s*(?:redirect|tee|append)\b|>")         # would write a file, or send the config away
_CONFIG_T = re.compile(r"(?i)^conf\w*(?:\s+t\w*)?$")
_ONE_ACL_LINE = re.compile(r"(?i)^no\s+access-list\s+\d+\s+\S")
# Commands that aren't configuration. A Nexus takes these in config mode too. word: the shortest way to type it.
_NOT_CONFIG = {"reload": 3, "delete": 3, "erase": 3, "format": 4, "copy": 3, "write": 2, "end": 3, "do": 2,
               "clear": 3, "debug": 3, "undebug": 3, "rollback": 5, "rename": 4, "configure": 4, "banner": 3,
               "hostname": 4, "tclsh": 3, "install": 4, "reset": 5}


def _not_config(line):
    words = line.lower().split()
    if words[0] == "no" and len(words) > 1:
        words = words[1:]
    return next((full for full, least in _NOT_CONFIG.items()
                 if len(words[0]) >= least and full.startswith(words[0])), None)


def clean_lines(text, mode):
    """The typed box -> (lines to send, problems). mode: "show" (only look) or "config" (change)."""
    lines, problems = [], []
    for raw in str(text or "").replace("\t", " ").splitlines():
        line = raw.strip()
        if not line or line.startswith("!"):
            continue
        shown = mask_secrets(line)[:80]
        if not line.isprintable():
            problems.append(f"\"{ascii(shown)}\" has a character that can't be typed on a switch.")
        elif mode == "show":
            if not _LOOK.match(line):
                problems.append(f"\"{shown}\" isn't a show command. Only show, ping and traceroute run here. To change "
                                "the config, pick Change the config.")
            elif _PIPE_OUT.search(line):
                problems.append(f"\"{shown}\" would write to a file. Leave out the redirect.")
            else:
                lines.append(line)
        elif _CONFIG_T.match(line) or line.lower() == "end" or re.match(r"(?i)^wr\w*(\s+mem\w*)?$", line):
            continue                                        # the app does these itself
        elif "?" in line:
            problems.append(f"\"{shown}\" has a ?, which a switch takes as asking for help.")
        elif _ONE_ACL_LINE.match(line):
            problems.append(f"\"{shown}\" would delete the WHOLE access list on a Catalyst, not one line. Use Find and "
                            "remove, or type \"ip access-list standard <number>\" and then \"no permit ...\".")
        elif _not_config(line):
            word = _not_config(line)
            why = {"banner": "takes more than one line of typing", "hostname": "changes the prompt the app looks for",
                   "do": "runs a command that isn't configuration"}.get(word, "isn't a configuration line")
            problems.append(f"\"{shown}\" can't be sent from here: \"{word}\" {why}.")
        else:
            lines.append(line)
    if not lines and not problems:
        problems.append("Type at least one command.")
    if len(lines) > MAX_LINES:
        problems.append(f"That's {len(lines)} lines. Send {MAX_LINES} or fewer at a time.")
    return lines, problems


_LOCKOUT = re.compile(r"(?i)\b(?:line\s+vty|transport\s+input|access-class|aaa|tacacs|tacacs-server|radius|"
                      r"radius-server|username|enable\s+(?:secret|password)|ip\s+default-gateway|ip\s+route\s+0\.0\.0\.0|"
                      r"interface\s+vlan|mgmt-user|login\s+(?:local|authentication)|crypto|ip\s+ssh|ip\s+telnet)\b"
                      r"|^(?:no\s+)?ip\s+address\b")
_WHOLE = re.compile(r"(?i)^no\s+(?:ip\s+|ipv6\s+|mac\s+)?access-list\s+(?:(?:standard|extended)\s+)?\S+$")


def careful(lines):
    """Plain warnings about lines that do more than they look like."""
    notes = []
    for line in lines:
        shown = mask_secrets(line)
        if _WHOLE.match(line):
            notes.append(f"\"{shown}\" deletes the whole access list. Whatever uses it (SNMP, logins, a port) may "
                         "then let everyone in, or no one.")
        if re.match(r"(?i)^(?:no\s+switchport\s+trunk\s+allowed\s+vlan\b|switchport\s+trunk\s+allowed\s+vlan\s+\d)", line):
            notes.append(f"\"{shown}\" replaces the trunk's whole VLAN list" + (
                " (it goes back to every VLAN)." if line.lower().startswith("no") else
                ". To add one VLAN, use \"switchport trunk allowed vlan add ...\"."))
        if re.match(r"(?i)^shut(?:down)?$", line):
            notes.append("\"shutdown\" turns the port off. If it's the port that leads to the switch, you lose the switch.")
        if _LOCKOUT.search(line):
            notes.append(f"\"{shown}\" is about how people reach the switch. A mistake can lock you out of it.")
    return list(dict.fromkeys(notes))


# ---------------------------------------------------------------------------
# Reading a running-config
# ---------------------------------------------------------------------------
_NOISE = re.compile(r"(?i)^(?:building configuration|current configuration|ntp clock-period|exit$|end$)")
_BANNER = re.compile(r"(?i)^banner\s+\S+\s+(\^C|\S)(.*)$")
# Sections a Dell prints without indenting what's inside; they end at "exit" or "!"
_DELL_SECTION = re.compile(r"(?i)^(?:interface|line|vlan database|(?:ip|ipv6|mac|management) access-list)\b")


def entries(config, vendor="cisco_ios"):
    """The config as [(path, line)]: path is the section headers it's inside, outermost first."""
    out, stack, banner_end = [], [], ""
    dell = vendor == "dell_powerconnect"
    for raw in (config or "").splitlines():
        text = raw.strip()
        if banner_end:
            if banner_end in raw:
                banner_end = ""
            continue
        if text in ("!", "exit"):
            if dell:
                stack = []
            continue
        if not text or text.startswith("!") or _NOISE.match(text):
            continue
        banner = _BANNER.match(text)
        if banner:                                   # its text isn't configuration, whatever it looks like
            if banner.group(1) not in banner.group(2):
                banner_end = banner.group(1)
            continue
        indent = len(raw) - len(raw.lstrip())
        if dell and indent == 0 and stack and _DELL_SECTION.match(stack[0][1]) and not _DELL_SECTION.match(text):
            indent = 1
        while stack and stack[-1][0] >= indent:
            stack.pop()
        out.append((tuple(h for _i, h in stack), text))
        stack.append((indent, text))
    return out


def _norm(text):
    return " ".join(text.split()).lower()


def _numberless(line):
    """An access list line without its sequence number: '10 permit any' -> 'permit any'."""
    return re.sub(r"^\d+\s+(?=(?:permit|deny|remark)\b)", "", line)


def _same_section(wanted, header):
    """wanted may use * (interface *), and an interface may be typed short (interface Gi1/0/1)."""
    wanted, header = _norm(wanted), _norm(header)
    if wanted.startswith("interface ") and header.startswith("interface ") and "*" not in wanted:
        return analyzer.match_key(_port(wanted)) == analyzer.match_key(_port(header))
    return fnmatchcase(header, wanted.replace("[", "[[]").replace("?", "[?]"))


def _port(header):
    name = header[len("interface "):].strip()
    for long, short in analyzer.SHORT_NAMES:
        if name.startswith(long.lower()):
            return short + name[len(long):]
    return name


def find(ents, line, section=""):
    """Every place the config has exactly this line: [(path, line as the switch prints it)]."""
    wanted = _norm(line)
    hits = []
    for path, text in ents:
        if wanted not in (_norm(text), _numberless(_norm(text))):
            continue
        if section and not any(_same_section(section, h) for h in path):
            continue
        hits.append((path, text))
    return hits


def close_to(ents, line, section=""):
    """Up to 3 lines that contain what was typed, for when nothing matches exactly."""
    wanted = _norm(line)
    return [(p, t) for p, t in ents if wanted in _norm(t)
            and (not section or any(_same_section(section, h) for h in p))][:3]


def inside(ents, hit):
    """What goes with a hit that is itself a section header."""
    path, text = hit
    return [(p, t) for p, t in ents if p[:len(path) + 1] == path + (text,)]


_ACL_HEADER = re.compile(r"(?i)^(?:ip|ipv6|mac|management)\s+access-list\b")


def emptied(ents, hits):
    """Warnings for access lists that would have no permit left."""
    notes, gone = [], Counter(hits)
    for path in dict.fromkeys(p for p, _t in hits):
        if path and _ACL_HEADER.match(path[-1]):
            mine, what = [e for e in ents if e[0] == path], path[-1]
        else:
            m = next((re.match(r"(?i)^(access-list\s+\d+)\s", t) for p, t in hits if p == path), None)
            if path or not m:
                continue
            what = m.group(1)
            mine = [e for e in ents if not e[0] and _norm(e[1]).startswith(_norm(what) + " ")]
        rest = [t for _p, t in (Counter(mine) - gone).elements()]
        if not any(re.search(r"(?i)\bpermit\b", t) for t in rest):
            notes.append(f"\"{what}\" would have no permit line left. An empty list usually lets everyone in, and one "
                         "with only deny lines lets no one in. Check what uses it (SNMP, logins, a port).")
    return notes


def _negate(line):
    return line[3:].strip() if line.lower().startswith("no ") else f"no {line}"


def removal_lines(hits, vendor):
    """What to type to remove the hits, one section at a time."""
    out, by_path = [], {}
    for path, text in hits:
        m = re.match(r"(?i)^access-list\s+(\d+)\s+(.+)$", text) if vendor == "cisco_ios" and not path else None
        if m:
            # "no access-list 10 permit ..." deletes ALL of list 10 on a Catalyst. Go into the list instead.
            n = int(m.group(1))
            kind = "standard" if 1 <= n <= 99 or 1300 <= n <= 1999 else "extended"
            path, text = (f"ip access-list {kind} {n}",), m.group(2)
        by_path.setdefault(path, []).append(_negate(text))
    for path, lines in by_path.items():
        out += list(path) + lines + ["exit"] * len(path)
    return out


def compare(before, after):
    """(removed, added) between two configs, each [(path, line)] in the config's order."""
    b, a = Counter(before), Counter(after)
    gone, new = b - a, a - b

    def pick(ents, left):
        out = []
        for e in ents:
            if left[e] > 0:
                left[e] -= 1
                out.append(e)
        return out
    return pick(before, gone), pick(after, new)


def already_there(ents, lines):
    """True when every typed line is in the config already, in the section it was typed under."""
    headers = {_norm(h) for path, _t in ents for h in path}
    inside_of = None
    for line in lines:
        if line.lower() == "exit":
            inside_of = None
            continue
        if any(_same_section(line, h) for h in headers) and "*" not in line:
            inside_of = line
            continue
        if not any((path and _same_section(inside_of, path[-1]) if inside_of else not path)
                   for path, _t in find(ents, line)):
            return False
    return True


def behind_deny(ents, lines):
    """A permit typed with no number goes to the bottom of its list, after a 'deny any' that's there. Returns the
    problem, or ''."""
    acl = None
    for line in lines:
        if _ACL_HEADER.match(line):
            acl = line
        elif line.lower() == "exit":
            acl = None
        elif acl and re.match(r"(?i)^permit\b", line):
            body = [t for p, t in ents if p and _same_section(acl, p[-1])]
            if any(_norm(line) == _numberless(_norm(t)) for t in body):
                continue
            if any(re.match(r"(?i)^(?:\d+\s+)?deny\s+(?:any|ip\s+any\s+any)\b", t) for t in body):
                return (f"This list ends in \"deny any\", and \"{line}\" would go after it and do nothing. Put a number in "
                        f"front that's lower than the deny's, like \"15 {line}\" (\"show ip access-lists\" shows the "
                        "numbers).")
    return ""


# ---------------------------------------------------------------------------
# Talking to one switch
# ---------------------------------------------------------------------------
_PROMPT = r"[\r\n]\S[^\r\n]*#\s*$"
_QUESTION = re.compile(r"(?i)(?:\[confirm\]|\(y(?:es)?/n(?:o)?\)|\[y(?:es)?/n(?:o)?\]|\[yes/press any key for no\]|"
                       r"password:|\?)[\s.:\]\[]*$")
# '% Invalid input', 'ERROR: ...', 'Command rejected: ...'. Not a warning, not a log message like %LINK-3-UPDOWN, and
# not a Catalyst saying it creates the VLAN a port was put in.
_REFUSED = re.compile(r"(?im)^\s*(?:%(?!\s*warning|\s*portfast|\s*(?:access|voice) vlan does not exist|\w+-\d-)"
                      r"|error\b|command rejected\b)")


class Lost(Exception):
    """The switch stopped answering."""


def refused(output):
    return bool(sw.ERROR_TEXT.search(output) or _REFUSED.search(output))


def send_line(conn, line, answer=None, timeout=30, prompt=_PROMPT):
    """Type one line and wait for the prompt. Returns (what it said, asked a question). A question gets `answer`, or
    'n' when there's none."""
    conn.read_channel()                                        # leftovers from before
    conn.write_channel(line + conn.RETURN)
    pattern = f"(?:{prompt}|{_QUESTION.pattern[4:]})"
    asked, got = False, ""
    for _ in range(4):
        try:
            got += conn.read_until_pattern(pattern=pattern, read_timeout=timeout, re_flags=re.I)
        except Exception as exc:                               # noqa: BLE001 - timed out, or the line dropped
            raise Lost(sw.friendly_error(exc)) from exc
        if re.search(prompt, got):
            break
        asked = True
        conn.write_channel((answer or "n") + conn.RETURN)
    else:
        raise Lost("it kept asking questions")
    said = got.replace("\r", "").split("\n")
    said = said[1:-1] if len(said) > 1 else []                 # without the echo and the new prompt
    return "\n".join(s.rstrip() for s in said if s.strip()), asked


def read_config(conn, vendor):
    """The running-config as entries. ValueError when this login can't see it."""
    if not conn.find_prompt().strip().endswith("#"):
        raise ValueError("This login doesn't get to the # prompt, so it can't see the config. Fill in the enable password.")
    text = conn.send_command("show running-config", read_timeout=CONFIG_TIMEOUT)
    ents = entries(text, vendor)
    if refused(text[:400]) or len(ents) < 3:
        raise ValueError("The switch didn't show its running-config. Is this login allowed to?")
    return text, ents


def _save(conn, vendor):
    """Copy the running-config to the startup-config. '' or what went wrong."""
    name = re.escape(sw.prompt_name(conn))
    said, _ = send_line(conn, SAVE_COMMANDS[vendor], answer="y", timeout=120, prompt=rf"[\r\n]\(?{name}\)?\s*#\s*$")
    return f"The change is in, but saving it was refused: {mask_secrets(said)[:200]}" if refused(said) else ""


def _result(switch, state, detail="", **more):
    return dict({"address": switch["address"], "name": switch.get("name") or "", "type": switch["type"],
                 "building": switch.get("building") or "", "state": state, "detail": detail}, **more)


def _shown(ents):
    """Entries for a page or a file: secrets masked."""
    return [{"section": mask_secrets(" > ".join(p)), "line": mask_secrets(t)} for p, t in ents]


def _connect(switch, login, timeout):
    return sw.connect(switch["address"], switch["type"], switch["protocol"], login, timeout)


def _close(conn):
    try:
        conn.disconnect()
    except Exception:                                          # noqa: BLE001
        pass


def show_one(switch, login, timeout, lines):
    """Run show commands. Never raises, never changes anything."""
    try:
        conn = _connect(switch, login, timeout)
    except Exception as exc:                                   # noqa: BLE001
        return _result(switch, "unreachable", sw.friendly_error(exc))
    outputs = []
    try:
        for line in lines:
            out = conn.send_command(line, read_timeout=CONFIG_TIMEOUT)
            outputs.append({"line": mask_secrets(line), "out": mask_secrets(out), "ok": not refused(out[:400])})
    except Exception as exc:                                   # noqa: BLE001
        return _result(switch, "problem", sw.friendly_error(exc), sent=outputs)
    finally:
        _close(conn)
    bad = [o for o in outputs if not o["ok"]]
    return _result(switch, "problem" if bad else "ran",
                   f"The switch didn't take \"{bad[0]['line']}\"." if bad else "", sent=outputs)


def find_one(switch, login, timeout, line, section):
    """Look for a line in one switch's config. Never raises, never changes anything."""
    try:
        conn = _connect(switch, login, timeout)
    except Exception as exc:                                   # noqa: BLE001
        return _result(switch, "unreachable", sw.friendly_error(exc))
    try:
        _text, ents = read_config(conn, switch["type"])
    except Exception as exc:                                   # noqa: BLE001
        return _result(switch, "problem", str(exc) if isinstance(exc, ValueError) else sw.friendly_error(exc))
    finally:
        _close(conn)
    hits = find(ents, line, section)
    if not hits:
        return _result(switch, "notfound", "", close=_shown(close_to(ents, line, section)))
    lines = removal_lines(hits, switch["type"])
    notes = careful([ln for ln in lines if ln != "exit"]) + emptied(ents, hits)
    for hit in hits:
        kids = inside(ents, hit)
        if kids:
            notes.insert(0, f"\"{mask_secrets(hit[1])}\" is a whole section. Removing it also removes the {len(kids)} "
                            f"line{'' if len(kids) == 1 else 's'} inside it.")
    r = _result(switch, "found", "", hits=_shown(hits), send=[mask_secrets(ln) for ln in lines], notes=notes)
    r["_hits"] = hits                                          # kept in memory only: removing checks they're the same
    return r


def change_one(switch, login, timeout, save, plan):
    """Change one switch. plan(entries) -> {"lines": to send} or {"state", "detail"} to leave it alone; it may add
    "expected" (the only entries that may go; anything else going is a problem) or "check"(entries after, entries gone)
    -> a problem or ''. Never raises."""
    vendor = switch["type"]
    try:
        conn = _connect(switch, login, timeout)
    except Exception as exc:                                   # noqa: BLE001
        return _result(switch, "unreachable", sw.friendly_error(exc))
    sent, text = [], ""

    def out(state, detail, **more):
        return _result(switch, state, detail, sent=sent, _before=text, **more)
    try:
        text, before = read_config(conn, vendor)
        todo = plan(before)
        if "lines" not in todo:
            return out(todo["state"], todo["detail"])
        problem = ""
        try:
            conn.config_mode()
            for line in todo["lines"]:
                sent.append({"line": mask_secrets(line), "out": "", "ok": False})     # stays so if the switch is lost
                said, asked = send_line(conn, line)
                sent[-1].update(out=mask_secrets(said), ok=not (asked or refused(said)))
                if not sent[-1]["ok"]:
                    problem = (f"The switch asked a question after \"{sent[-1]['line']}\", so the app answered no." if asked
                               else f"The switch refused \"{sent[-1]['line']}\".")
                    problem += " The lines after it weren't sent."
                    break
            send_line(conn, "end")
            _text, after = read_config(conn, vendor)
        except Exception as exc:                               # noqa: BLE001
            why = str(exc) if isinstance(exc, (Lost, ValueError)) else sw.friendly_error(exc)
            return out("problem", f"Lost the switch partway: {why}. Nothing was saved, so check it by hand. A reload "
                                  "brings back its saved config.")
        gone, new = compare(before, after)
        more = {"removed": _shown(gone), "added": _shown(new), "saved": False}
        if "expected" in todo and not problem:
            left = [h for h in todo["hits"] if h in after]
            extra = [e for e in gone if e not in todo["expected"]]
            if left:
                problem = "The line is still in the config after removing it."
            elif extra:
                problem = f"{len(extra)} more line{'' if len(extra) == 1 else 's'} went with it."
        if "check" in todo and not problem:
            problem = todo["check"](after, gone)
        if not gone and not new:
            return out("problem" if problem else "nochange",
                       problem or "The switch took it, but its config didn't change.", **more)
        if problem:
            return out("problem", problem + " Not saved: check what changed below. To keep it, log in and save it on the "
                                            "switch. To undo it, put the lines back.", **more)
        if save:
            try:
                problem = _save(conn, vendor)
            except Lost as exc:
                problem = f"The change is in, but the switch didn't answer while saving it: {exc}."
            if problem:
                return out("problem", problem, **more)
            more["saved"] = True
        return out("changed", "", **more)
    except Exception as exc:                                   # noqa: BLE001
        return out("problem", str(exc) if isinstance(exc, ValueError) else sw.friendly_error(exc))
    finally:
        _close(conn)


# ---------------------------------------------------------------------------
# Restarting phones: a port's PoE power off and on again (Voice VLAN check, Cisco Catalyst). The config ends up as it was,
# and "power inline never" is never saved.
# ---------------------------------------------------------------------------
POWER_OFF_S = 8                                                # how long the power stays off
POWER_BACK_S = 40                                              # how long to wait for the ports to give power again
POWER_GROUP = 8                                                # ports off at the same time
RECONNECT_S = 5
POWER_LINE_S = 10                                              # a switch that's quiet this long is lost: ports may be off, so not longer


def my_macs():
    """This computer's own MAC addresses, to never cut the port it's plugged into (behind a phone, say)."""
    text = f"{uuid.getnode():012x} "
    if sys.platform == "win32":
        try:
            text += subprocess.run(["getmac", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=20, creationflags=0x08000000).stdout
        except (OSError, subprocess.SubprocessError):
            pass
    return {portdocs.mac_dotted(m) for m in re.findall(r"(?i)\b(?:[0-9a-f]{2}-){5}[0-9a-f]{2}\b|\b[0-9a-f]{12}\b", text)}


def _power_states(conn):
    """{port: "on", "off", ...} from 'show power inline'."""
    import topology
    ports, _budget = topology.parse_power_inline(conn.send_command("show power inline", read_timeout=60))
    return {analyzer.match_key(p): v["state"] for p, v in ports.items()}


def _give_power(conn, off):
    """Turn the ports in `off` ([(header, port, line)]) back on, taking each off the list when the switch took it."""
    for item in list(off):
        for line in (item[0], item[2]):
            said, asked = send_line(conn, line, timeout=POWER_LINE_S)
            if asked or refused(said):
                raise Lost(f"the switch refused \"{line}\"")
        off.remove(item)
        send_line(conn, "exit", timeout=POWER_LINE_S)


def restart_power(switch, login, timeout, ports):
    """Restart what's plugged into these ports by turning their power off and on. Returns {"restarted": [port], "left": [why], "problem"}.
    Never raises. When the line drops while ports are off, it logs in again to turn them back on."""
    import portcopy
    done = {"restarted": [], "left": [], "problem": ""}
    try:
        conn = _connect(switch, login, timeout)
    except Exception as exc:                                   # noqa: BLE001
        done["problem"] = f"The phones weren't restarted: {sw.friendly_error(exc)}"
        return done
    off, cut = [], []
    try:
        _text, before = read_config(conn, switch["type"])
        heads, power = portcopy.headers(before), _power_states(conn)
        table = sw.run_first_working(conn, list(portdocs.MAC_COMMANDS[switch["type"]]), read_timeout=300)[1]
        seen, mine = portdocs.mac_sightings(table), my_macs()
        here = {analyzer.match_key(p) for mac, _vlan, p in seen if mac in mine}
        todo = []
        for port in ports:
            key, hits = analyzer.match_key(port), portcopy.find_port(heads, port)
            lines = [" ".join(t.lower().split()) for t in portcopy.lines_of(before, hits[0])] if len(hits) == 1 else []
            if len(hits) != 1:
                done["left"].append(f"{port} couldn't be found in its config")
            elif not seen:
                done["left"].append(f"{port}: the MAC address table couldn't be read, so the app can't tell if this computer is behind it")
            elif key in here:
                done["left"].append(f"{port}: this computer is plugged in there, so the app would cut itself off. Unplug that phone by hand")
            elif any(t in ("switchport mode trunk", "no switchport") or t.startswith("channel-group ") for t in lines):
                done["left"].append(f"{port} isn't an ordinary desk port")
            elif power.get(key) != "on":
                done["left"].append(f"{port}: the switch isn't powering it. Unplug the phone by hand")
            else:
                todo.append((hits[0], port, next((t for t in lines if re.match(r"power inline (?:auto|static)\b", t)), "power inline auto")))
        if not todo:
            return done
        conn.config_mode()
        while todo and not done["problem"]:
            group, todo = todo[:POWER_GROUP], todo[POWER_GROUP:]
            for item in group:
                send_line(conn, item[0], timeout=POWER_LINE_S)
                off.append(item)                               # before it's sent: if the line drops now, it may be off
                said, asked = send_line(conn, "power inline never", timeout=POWER_LINE_S)
                send_line(conn, "exit", timeout=POWER_LINE_S)
                if asked or refused(said):
                    off.remove(item)
                    done["problem"] = f"The switch refused to turn off the power on {item[1]}."
                    break
                cut.append(item)
            time.sleep(POWER_OFF_S if off else 0)
            _give_power(conn, off)
        send_line(conn, "end")
        waiting, until = {analyzer.match_key(i[1]) for i in cut}, time.time() + POWER_BACK_S
        while waiting:
            now = _power_states(conn)
            waiting = {k for k in waiting if now.get(k) != "on"}
            if not waiting or time.time() > until:
                break
            time.sleep(2)
        dark = [i[1] for i in cut if analyzer.match_key(i[1]) in waiting]
        done["restarted"] = [i[1] for i in cut if i[1] not in dark]
        if dark:
            done["problem"] = (f"The power is turned on again on {', '.join(dark)}, but the switch isn't giving any yet. Check those phones.")
        elif compare(before, read_config(conn, switch["type"])[1]) != ([], []):
            done["problem"] = done["problem"] or "The phones were restarted, but the config isn't exactly as it was. Check it before saving."
    except Exception as exc:                                   # noqa: BLE001
        why = str(exc) if isinstance(exc, (Lost, ValueError)) else sw.friendly_error(exc)
        if not off:
            done["problem"] = f"Lost the switch while restarting phones: {why}. No port was left without power."
        elif _power_back_on(switch, login, timeout, off):
            done["problem"] = f"Lost the switch while restarting phones: {why}. The app logged in again and turned the power back on."
        else:
            done["problem"] = (f"THE POWER MAY STILL BE OFF on {', '.join(i[1] for i in off)}: {why}. Log in and type "
                               + "; ".join(f"{i[0]}, {i[2]}" for i in off) + ". Don't save the config before that.")
    finally:
        _close(conn)
    return done


def _power_back_on(switch, login, timeout, off):
    """Log in again and turn the ports in `off` back on. True when they all are."""
    for _ in range(3):
        time.sleep(RECONNECT_S)
        try:
            conn = _connect(switch, login, timeout)
        except Exception:                                      # noqa: BLE001 - not back yet
            continue
        try:
            conn.config_mode()
            _give_power(conn, off)
            send_line(conn, "end")
        except Exception:                                      # noqa: BLE001
            pass
        finally:
            _close(conn)
        if not off:
            return True
    return False


def add_and_restart(switch, login, timeout, save, plan, ports):
    """Voice VLAN check: change_one with `plan` (None: nothing to add), then restart what's on `ports`. The change is checked
    and saved before any power goes off."""
    r = change_one(switch, login, timeout, save, plan) if plan else _result(switch, "nochange")
    if not ports or r["state"] not in ("changed", "nochange"):
        return r
    done = restart_power(switch, login, timeout, ports)
    said = [r["detail"]] if r["detail"] and plan else []
    if done["restarted"]:
        said.append("Restarted: " + ", ".join(done["restarted"]) + ".")
    if done["left"]:
        said.append("Not restarted: " + "; ".join(done["left"]) + ".")
    if done["problem"]:
        said.append(("The voice VLAN is in" + (" and saved. " if r.get("saved") else ". ") if r["state"] == "changed" else "") + done["problem"])
    state = "problem" if done["problem"] else r["state"] if r["state"] == "changed" else "restarted" if done["restarted"] else "skipped"
    r.update(state=state, detail=" ".join(said), restarted=done["restarted"])
    return r


# ---------------------------------------------------------------------------
# Move a switch: the startup config of a Catalyst (moveswitch.py works out what goes in it). The running config isn't
# touched, so the login stays up. The file is written with tclsh, which works the same over telnet and SSH and needs
# no file server.
# ---------------------------------------------------------------------------
MOVE_FILE = "flash:pa-move.cfg"
_TCL_PROMPT = r"[\r\n][^\r\n]*\(tcl\)#\s*$"
_TCL_CHUNK = 180                                               # characters typed for one piece of a config line
_TCL_ESCAPE = {"\\": "\\\\", '"': '\\"', "$": "\\$", "[": "\\[", "]": "\\]", "{": "\\{", "}": "\\}", "?": "\\077", "|": "\\174",
               "\x03": "\\003", "\t": "\\011"}                 # ? would ask for help, | would filter


def _tcl(conn, line, timeout=30):
    """Type one line in tclsh. Returns what it said. Lost when its prompt doesn't come back."""
    conn.read_channel()
    conn.write_channel(line + conn.RETURN)
    try:
        got = conn.read_until_pattern(pattern=_TCL_PROMPT, read_timeout=timeout)
    except Exception as exc:                                   # noqa: BLE001
        raise Lost(sw.friendly_error(exc)) from exc
    said = got.replace("\r", "").split("\n")[1:-1]
    return "\n".join(s for s in said if s.strip())


def _tcl_end(conn):
    send_line(conn, "tclquit")


def has_tcl(conn):
    """Can the app write a file on this switch? Opens tclsh and leaves it again."""
    said, _ = send_line(conn, "tclsh")
    if refused(said):
        return False
    _tcl_end(conn)
    return True


def tcl_lines(lines):
    """What's typed in tclsh to write these lines into MOVE_FILE, after it's opened as $f."""
    out = []
    for text, _section, banner in lines:
        text = text.replace("^C", "\x03") if banner else text   # a banner's ends are a real Ctrl-C, shown as ^C
        parts = [""]
        for c in text:
            c = _TCL_ESCAPE.get(c, c)
            if len(parts[-1]) + len(c) > _TCL_CHUNK:            # a switch takes about 250 characters a line
                parts.append("")
            parts[-1] += c
        for i, part in enumerate(parts):
            more = "-nonewline " if i < len(parts) - 1 else ""
            out.append(f'puts {more}$f "{part}"')
    return out


def _press_enter(conn, line, timeout=180):
    """Type a line, and press Enter at each question it asks (the answer in [brackets])."""
    conn.read_channel()
    conn.write_channel(line + conn.RETURN)
    got = ""
    for _ in range(5):
        try:
            got += conn.read_until_pattern(pattern=rf"(?:{_PROMPT}|\]\s*\?\s*$|\[confirm\]\s*$)", read_timeout=timeout)
        except Exception as exc:                               # noqa: BLE001
            raise Lost(sw.friendly_error(exc)) from exc
        if re.search(_PROMPT, got):
            return got
        conn.write_channel(conn.RETURN)
    raise Lost("it kept asking questions")


def prepare_one(switch, login, timeout, facts, plan, say=lambda text: None):
    """Put plan["lines"] in the startup config. Reads everything back, and puts the startup config back the way the
    switch is running when it isn't exactly right. Never raises."""
    import moveswitch as mv
    try:
        conn = _connect(switch, login, timeout)
    except Exception as exc:                                   # noqa: BLE001
        return _result(switch, "unreachable", sw.friendly_error(exc))
    touched, text = False, ""
    want = mv.plain(plan["lines"])

    def out(state, detail, notes=()):
        return _result(switch, state, detail, removed=plan["removed"], added=plan["added"], notes=list(notes), _before=text)

    def put_back(why, notes):
        try:
            problem = _save(conn, switch["type"])
            now = mv.loose(mv.config_lines(conn.send_command("show startup-config", read_timeout=CONFIG_TIMEOUT)))
            good = not problem and now == mv.loose(mv.config_lines(conn.send_command("show running-config", read_timeout=CONFIG_TIMEOUT)))
        except Exception:                                      # noqa: BLE001
            good = False
        return out("problem", why + (" The app saved the running config again, so the switch is back to how it was." if good else
                                     " DON'T RESTART OR UNPLUG IT: its startup config may be wrong. Log in and run \"write memory\"."), notes)
    try:
        text, _ents = read_config(conn, switch["type"])
        if mv.plain(mv.config_lines(text)) != mv.plain(mv.config_lines(facts["_text"])):
            return out("problem", "Its config changed since you read it. Read it again. Nothing was sent.")
        say("Writing the new config in a file on the switch. This takes a minute or two...")
        said, _ = send_line(conn, "tclsh")
        if refused(said):
            return out("problem", "It has no tclsh, so the app can't write the file. Nothing was changed.")
        _tcl(conn, f'set f [open "{MOVE_FILE}" w+]')           # says the file's handle, or why it couldn't
        bad = bool(_tcl(conn, 'puts -nonewline $f ""'))        # says nothing when the file is open
        for line in [] if bad else tcl_lines(mv.sections(plan["lines"])):
            said = _tcl(conn, line)
            if said:
                bad = True
                break
        _tcl(conn, "close $f")
        _tcl_end(conn)
        wrote = conn.send_command(f"more {MOVE_FILE}", read_timeout=CONFIG_TIMEOUT)
        try:
            right = not bad and mv.plain(mv.config_lines(wrote)) == want
        except ValueError:
            right = False
        if not right:
            _press_enter(conn, f"delete /force {MOVE_FILE}")
            return out("problem", "The file on the switch didn't come out right, so it wasn't used. The switch is as it was.",
                       ([f"The switch said: {mask_secrets(said)[:200]}"] if bad and said else []) + mv.came_out_wrong(want, wrote))
        say("The file is right. Copying it over the startup config...")
        touched = True
        said = _press_enter(conn, f"copy {MOVE_FILE} startup-config")
        now = conn.send_command("show startup-config", read_timeout=CONFIG_TIMEOUT)
        _press_enter(conn, f"delete /force {MOVE_FILE}")       # it has the config's passwords in it
        try:
            right = not refused(said) and mv.plain(mv.config_lines(now)) == want
        except ValueError:
            right = False
        if not right:
            return put_back("The startup config didn't come out right.", mv.came_out_wrong(want, now))
        return out("prepared", plan.get("ready") or "It's ready to move. Don't save its config (write memory) before you unplug it.")
    except Exception as exc:                                   # noqa: BLE001
        why = str(exc) if isinstance(exc, (Lost, ValueError)) else sw.friendly_error(exc)
        if touched:
            r = out("problem", f"Lost the switch partway: {why}. DON'T RESTART OR UNPLUG IT until you press Still ready? or Undo.")
            r["_unsure"] = True                                # the page keeps the move, so those two buttons are there
            return r
        return out("problem", f"Lost the switch partway: {why}. Its startup config wasn't touched. {MOVE_FILE} may be left on it: delete it.")
    finally:
        _close(conn)


def _own_address(text, ip):
    return any(re.match(rf"(?i)^ip address {re.escape(ip)}\s", t) for _p, t in entries(text))


def ready_one(switch, login, timeout, move):
    """Is the prepared startup config still there? Looks only. Never raises."""
    import moveswitch as mv
    try:
        conn = _connect(switch, login, timeout)
    except Exception as exc:                                   # noqa: BLE001
        return _result(switch, "unreachable", sw.friendly_error(exc))
    try:
        text, _ents = read_config(conn, switch["type"])
        if not _own_address(text, move["old_ip"]):
            return _result(switch, "problem", "This switch isn't running its old config any more. Was it restarted?")
        startup = conn.send_command("show startup-config", read_timeout=CONFIG_TIMEOUT)
        if mv.fingerprint(mv.config_lines(startup)) != move["prepared"]:
            return _result(switch, "problem", "NOT READY: the startup config isn't the prepared one any more. Somebody probably saved the "
                                              "config. Prepare it again before you unplug it.")
        notes = [] if mv.fingerprint(mv.config_lines(text)) == move["running"] else [
            "Its running config changed since it was prepared. Those changes aren't in the new config. To keep them, undo, read it again and "
            "prepare it again."]
        return _result(switch, "ran", "Still ready. You can unplug it.", notes=notes)
    except Exception as exc:                                   # noqa: BLE001
        return _result(switch, "problem", str(exc) if isinstance(exc, ValueError) else sw.friendly_error(exc))
    finally:
        _close(conn)


def undo_one(switch, login, timeout, move):
    """Save the running config over the prepared one. Never raises."""
    import moveswitch as mv
    try:
        conn = _connect(switch, login, timeout)
    except Exception as exc:                                   # noqa: BLE001
        return _result(switch, "unreachable", sw.friendly_error(exc))
    try:
        text, _ents = read_config(conn, switch["type"])
        if not _own_address(text, move["old_ip"]):
            return _result(switch, "problem", "This switch already runs another config, so there's nothing to undo here. Nothing was sent.")
        problem = _save(conn, switch["type"])
        startup = conn.send_command("show startup-config", read_timeout=CONFIG_TIMEOUT)
        if problem or mv.loose(mv.config_lines(startup)) != mv.loose(mv.config_lines(text)):
            return _result(switch, "problem", "Saving the running config didn't work. Log in and run \"write memory\" before it restarts.")
        return _result(switch, "undone", "Its startup config is its running config again. It restarts as the switch it is now.")
    except Exception as exc:                                   # noqa: BLE001
        return _result(switch, "problem", str(exc) if isinstance(exc, (Lost, ValueError)) else sw.friendly_error(exc))
    finally:
        _close(conn)


# ---------------------------------------------------------------------------
# What each tool plans for one switch
# ---------------------------------------------------------------------------
def plan_send(lines):
    def plan(ents):
        if already_there(ents, lines):
            return {"state": "nochange", "detail": "It already has this. Nothing was sent."}
        problem = behind_deny(ents, lines)
        if problem:
            return {"state": "problem", "detail": problem + " Nothing was sent."}
        return {"lines": lines}
    return plan


def plan_remove(line, section, seen, vendor):
    """seen: the places Find showed on this switch. If they've changed since, it's left alone."""
    def plan(ents):
        hits = find(ents, line, section)
        if not hits:
            return {"state": "nochange", "detail": "It's already gone. Nothing was sent."}
        if Counter(hits) != Counter(seen):
            return {"state": "problem", "detail": "The config changed since you looked. Find it again. Nothing was sent."}
        expected = set(hits)
        for hit in hits:
            expected.update(inside(ents, hit))
        return {"lines": removal_lines(hits, vendor), "hits": hits, "expected": expected}
    return plan


# ---------------------------------------------------------------------------
# A run over many switches, reported through a Job
# ---------------------------------------------------------------------------
class Job(analyzer.Job):
    def __init__(self, kind="", title=""):
        super().__init__()
        self.kind, self.title, self.results, self.search = kind, title, [], None

    def public_results(self):
        with self._lock:
            return [{k: v for k, v in r.items() if not k.startswith("_")} for r in self.results]


STATES = {"ran": "done", "ready": "ready to change", "skipped": "left alone",
          "same": "the same", "differs": "different",
          "othertype": "another type of switch", "found": "found it", "notfound": "doesn't have it", "changed": "changed",
          "restarted": "phones restarted", "prepared": "prepared", "undone": "undone", "nochange": "no change needed", "problem": "PROBLEM", "unreachable": "couldn't log in", "untouched": "not touched"}


def _log_result(job, r):
    where = f"{r['name']} ({r['address']})" if r["name"] and r["name"] != r["address"] else r["address"]
    text = STATES[r["state"]]
    if r["state"] == "changed":
        text += " and saved" if r.get("saved") else ", not saved on the switch"
    if r["state"] == "found" and len(r["hits"]) > 1:
        text += f" in {len(r['hits'])} places"
    level = {"problem": "error", "unreachable": "error", "changed": "done", "restarted": "done", "prepared": "done", "undone": "done"}.get(r["state"], "info")
    job.log(f"{where}: {text}{'. ' + r['detail'] if r['detail'] else '.'}", level)


def run_job(job, chosen, logins, settings, work, changes, stop_on_problem, out_dir, who="", info=None,
            first=None):
    """work(switch, login, timeout) -> result, on every chosen switch. When it `changes` them: one at a time until it
    worked on one, then GROUP at a time; with stop_on_problem, a problem leaves the rest untouched. The record is
    saved even when the run is stopped, since the switches already done stay changed.

    first(timeout): done before any switch; when it returns a problem, the run ends there."""
    job.state = "running"
    started = datetime.now()
    try:
        job.progress = {"done": 0, "total": len(chosen)}
        job.log(job.title)
        timeout = int(settings.get("timeout", 20))
        problem = first(timeout) if first else ""
        if problem:
            job.log(problem, "error")
            job.state = "failed"
            return
        halted = threading.Event()

        def one(switch):
            if job.stop_requested.is_set() or halted.is_set():
                return _result(switch, "untouched", "The run stopped before this one.")
            return work(switch, logins[switch["protocol"]], timeout)

        size = GROUP if changes else max(1, int(settings.get("parallel", 10)))
        left, worked = list(chosen), not changes
        with ThreadPoolExecutor(max_workers=size) as pool:
            while left:
                n = len(left) if not changes else size if worked else 1
                batch, left = left[:n], left[n:]
                for fut in as_completed([pool.submit(one, s) for s in batch]):
                    r = fut.result()
                    with job._lock:
                        job.results.append(r)
                    job.progress["done"] += 1
                    worked = worked or r["state"] in ("changed", "restarted")
                    if r["state"] != "untouched":
                        _log_result(job, r)
                    # A switch that's just down changes nothing. A refused login could lock the account, so it stops.
                    bad = r["state"] == "problem" or (r["state"] == "unreachable" and "login failed" in r["detail"])
                    if changes and stop_on_problem and bad and not halted.is_set():
                        halted.set()
                        if job.progress["done"] < len(chosen):
                            job.log("Stopping because of that problem. The switches after it aren't touched.", "warn")
        order = {s["address"]: i for i, s in enumerate(chosen)}
        with job._lock:
            job.results.sort(key=lambda r: order[r["address"]])
        if out_dir:                                            # None: a look that isn't worth keeping
            job.report_file = save_run(out_dir, job, started, who, info or {})
        count = Counter(r["state"] for r in job.results)
        said = ", ".join(f"{count[s]} {STATES[s].lower()}" for s in STATES if count[s])
        stopped = job.stop_requested.is_set()
        job.log(f"{'Stopped' if stopped else 'Done'}: {said}.", "warn" if stopped or count["problem"] else "done")
        job.state = "stopped" if stopped else "done"
    except Exception as exc:                                   # noqa: BLE001
        job.state = "failed"
        job.log(f"The run stopped with an error: {sw.friendly_error(exc)}", "error")


def save_run(out_dir, job, started, who, info):
    folder = Path(out_dir) / started.strftime("%Y%m%d-%H%M%S")
    folder.mkdir(parents=True, exist_ok=True)
    for r in job.results:
        if r.get("_before"):
            (folder / "before").mkdir(exist_ok=True)
            name = re.sub(r"[^\w.-]", "_", r["address"]) + ".txt"
            (folder / "before" / name).write_text(mask_secrets(r["_before"]), encoding="utf-8")
    (folder / "results.json").write_text(json.dumps(job.public_results(), indent=1), encoding="utf-8")
    run = {"created": started.strftime("%Y-%m-%d %H:%M"), "kind": job.kind, "title": job.title, "who": who,
           "counts": dict(Counter(r["state"] for r in job.results)), **info}
    (folder / "run.json").write_text(json.dumps(run, indent=2), encoding="utf-8")
    return folder


def list_runs(out_dir, limit=20):
    return portdocs.list_runs(out_dir, limit)


def run_folder(out_dir, run):
    return portdocs.run_folder(out_dir, run)


def load_run(folder):
    return {"run": json.loads((folder / "run.json").read_text(encoding="utf-8")),
            "results": json.loads((folder / "results.json").read_text(encoding="utf-8"))}
