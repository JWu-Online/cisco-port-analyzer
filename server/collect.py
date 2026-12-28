"""
The five collections: status, macs, nightly (the daily snapshot) and inactive (weekly) read over SNMP only; config
(the running-config backup) is the only one that logs in (telnet/SSH). Each runs at most once a day, on business
days, inside business hours (settings "hours"). Each reads every switch on the server's list with the PC app's own
readers and saves the dated record.

    run("nightly", Store(data_dir))

A run never overlaps itself (run_lock), a turned-off collection reads nothing, a slow switch is given up on after
its time limit while the others carry on, and every run goes in <day>/runs.jsonl. Files are written here, in the
run's own thread, never by a switch's thread, so a switch given up on can't write anything later.
"""

import json
import os
import queue
import re
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path

import analyzer
import snmpread
import snmpwalk
import switches as sw
import topology
import tracker

from . import changes, logins
from .store import (_atomic_write, append_jsonl, day_dir, mask_secrets, prune_once_a_day, ran_today, record_run,
                    run_lock, switch_dir_name, why_not_now)

CONNECT_TIMEOUT = 20          # seconds to log in (each collection's per-switch time limit covers the whole read)
SNMP = {"timeout": 3, "retries": 1}
_DAY = re.compile(r"\d{4}-\d{2}-\d{2}$")      # a day folder under the log root

# ---------------------------------------------------------------------------
# Running something on every switch
# ---------------------------------------------------------------------------
def _why(exc):
    if isinstance(exc, snmpwalk.SnmpError):
        return (str(exc).strip().splitlines() or [type(exc).__name__])[0][:200]
    return sw.friendly_error(exc)


def for_each_switch(switches, fn, parallel, time_limit):
    """fn(switch) on each switch, `parallel` at a time. Returns one result per switch, in order:
    {"address", "name", "status": "ok"/"failed", "why", "data"}. A switch still going after time_limit seconds is
    "failed" with "timed out after N s"; its thread is left behind (a daemon) and the run carries on."""
    parallel = max(1, int(parallel))
    done = queue.Queue()
    results = [None] * len(switches)

    def work(i, switch):
        try:
            data = fn(switch)
            data = data if isinstance(data, dict) else {}
            res = {"status": "ok", "why": str(data.get("problem") or ""), "data": data}
        except Exception as exc:                  # noqa: BLE001 - one switch never stops the run
            res = {"status": "failed", "why": _why(exc), "data": None}
        done.put((i, res))

    pending = list(range(len(switches)))
    running = {}                                  # index -> when it started
    while pending or running:
        while pending and len(running) < parallel:
            i = pending.pop(0)
            running[i] = time.monotonic()
            threading.Thread(target=work, args=(i, switches[i]), daemon=True).start()
        wait = min(running.values()) + time_limit - time.monotonic()
        try:
            i, res = done.get(timeout=max(0.01, wait))
            if i in running:                      # else: one we gave up on, finishing late
                del running[i]
                results[i] = res
        except queue.Empty:
            pass
        now = time.monotonic()
        for i, began in list(running.items()):
            if now - began >= time_limit:
                del running[i]
                results[i] = {"status": "failed", "why": f"timed out after {time_limit:g} s", "data": None}
    out = []
    for switch, res in zip(switches, results):
        out.append({"address": switch["address"], "name": switch.get("name", ""), **res})
    return out


# ---------------------------------------------------------------------------
# status: SNMP port states and counters, uptime, CPU
# ---------------------------------------------------------------------------
SYS_UPTIME = snmpread.SYS_UPTIME
IF_NAME = snmpread.IF_NAME
IF_ADMIN = snmpread.IF_ADMIN
IF_OPER = snmpread.IF_OPER
IF_SPEED = snmpread.IF_SPEED
IF_IN_DISC = snmpread.IF_IN_DISC
IF_IN_ERR = snmpread.IF_IN_ERR
IF_OUT_DISC = snmpread.IF_OUT_DISC
IF_OUT_ERR = snmpread.IF_OUT_ERR
CISCO_CPU_5MIN = snmpread.CISCO_CPU_5MIN
_IF_STATE = snmpread.IF_STATE
_COUNTERS = (("speed", IF_SPEED), ("in_err", IF_IN_ERR), ("out_err", IF_OUT_ERR), ("in_disc", IF_IN_DISC),
             ("out_disc", IF_OUT_DISC))


def _by_index(rows):
    return {idx[0]: v for idx, v in rows if len(idx) == 1}


def read_status(walk):
    """`walk(oid)` -> rows (so tests can hand it made-up tables). Returns {"uptime" (s), "cpu" (%), "ports"}."""
    up = walk(SYS_UPTIME)
    uptime = up[0][1] // 100 if up and isinstance(up[0][1], int) else None          # hundredths of a second
    names = {i: tracker._text(v) for i, v in _by_index(walk(IF_NAME)).items() if tracker._text(v)}
    ports = {name: {} for name in names.values()}
    for key, oid in (("admin", IF_ADMIN), ("oper", IF_OPER)):
        for i, v in _by_index(walk(oid)).items():
            if i in names:
                ports[names[i]][key] = _IF_STATE.get(v, str(v))
    for key, oid in _COUNTERS:
        for i, v in _by_index(walk(oid)).items():
            if i in names and isinstance(v, int):
                ports[names[i]][key] = v
    cpu = [v for _, v in walk(CISCO_CPU_5MIN) if isinstance(v, int)]
    return {"uptime": uptime, "cpu": max(cpu) if cpu else None, "ports": ports}


def _session(switch, creds):
    return snmpwalk.Session(switch["address"], creds, timeout=SNMP["timeout"], retries=SNMP["retries"],
                            port=int(os.environ.get("PA_SNMP_PORT", "161")))         # tests use another port


def status(switch, creds, settings):
    with _session(switch, creds) as session:
        return read_status(tracker.snmp_walker(session))


# ---------------------------------------------------------------------------
# macs: the Device tracker's SNMP read (MAC table, ARP, LLDP/CDP neighbors)
# ---------------------------------------------------------------------------
def macs(switch, creds, settings):
    data = tracker.scan_switch(switch, creds, SNMP)
    if data["problem"]:
        raise RuntimeError(data["problem"])
    data["hostname"] = data["name"] if data["name"] != (switch.get("name") or switch["address"]) else ""
    return data


# ---------------------------------------------------------------------------
# nightly: the daily snapshot over SNMP (version, stack, VLANs, port docs, neighbors)
# ---------------------------------------------------------------------------
def _months(settings):
    return settings["collections"]["inactive"]["months"]


def _version_text(facts):
    """sysDescr, then one line per chassis: model serial version."""
    lines = [facts.get("descr") or ""]
    for hw in facts.get("hardware") or []:
        line = " ".join(x for x in (hw.get("model"), hw.get("serial"), hw.get("version")) if x)
        if line:
            lines.append(line)
    return "\n".join(lines).strip() + "\n"


def _members(facts):
    """{"<number>": {"model", "uptime_seconds"}}. SNMP gives no uptime per member, so that is None."""
    return {str(m["number"]): {"model": m.get("model", ""), "uptime_seconds": None}
            for m in facts.get("members") or [] if isinstance(m.get("number"), int)}


def _neighbors(lldp_data):
    """lldp_switch's ports, flattened to one entry per neighbor in the old snapshot's shape (local, name, port...)."""
    out = []
    for p in lldp_data.get("ports") or []:
        for nb in p.get("neighbors") or []:
            out.append({"local": p["port"], "name": nb.get("name", ""), "port": nb.get("their_port", ""),
                        "ip": nb.get("ip", ""), "model": nb.get("model", ""), "caps": nb.get("caps", ""),
                        "chassis": nb.get("mac", ""), "kind": nb.get("kind", ""), "source": nb.get("found_by", "")})
    return out


def nightly(switch, creds, settings):
    """One SNMP read, and everything built from it: never a login. A switch that doesn't answer raises."""
    facts = snmpread.read(switch, creds, SNMP)
    if facts.get("problem"):
        raise RuntimeError(facts["problem"])
    now = datetime.now()
    months = _months(settings)
    snap = {"config": "", "version": _version_text(facts), "vlans": dict(facts.get("vlan_names") or {}),
            "neighbors": _neighbors(snmpread.lldp_switch(switch, creds, SNMP, facts=facts)),
            "hostname": facts.get("name", ""), "uptime_seconds": facts.get("uptime_s"),
            "members": _members(facts), "config_changed_s": facts.get("config_changed_s"),
            "topology": None, "portdocs": None, "problem": ""}
    if switch["type"] in topology.VENDORS:
        where = ", ".join(x for x in (switch.get("building"), switch.get("location")) if x)
        try:
            snap["topology"], _ = topology.build_stack_snmp(facts, switch["address"], months=months, now=now,
                                                            where=where)
        except ValueError as exc:                        # no ports read: keep the rest, say why
            snap["problem"] = f"no stack data: {exc}"
    docs = snmpread.document_switch(switch, creds, months, SNMP, now=now, facts=facts)
    if docs["rows"]:
        snap["portdocs"] = [{k: v for k, v in r.items() if not k.startswith("_")} for r in docs["rows"]]
    snap["problem"] = snap["problem"] or docs.get("problem", "")
    return snap


def _save_nightly(root, now, result):
    data = result["data"]
    folder = day_dir(root, now) / "nightly" / switch_dir_name(result["address"])
    folder.mkdir(parents=True, exist_ok=True)
    meta_file = folder / "meta.json"
    if meta_file.exists():
        meta_file.unlink()                  # a re-run today: not a good snapshot until this one is complete
    for name in ("topology.json", "portdocs.json"):
        if (folder / name).exists():
            (folder / name).unlink()
    as_json = lambda x: json.dumps(x, indent=1, ensure_ascii=False)
    _atomic_write(folder / "version.txt", data.get("version") or "")
    if data.get("topology") is not None:
        _atomic_write(folder / "topology.json", as_json(data["topology"]))
    if data.get("portdocs") is not None:
        _atomic_write(folder / "portdocs.json", as_json(data["portdocs"]))
    _atomic_write(folder / "vlans.json", as_json(data.get("vlans") or {}))
    _atomic_write(folder / "neighbors.json", as_json(data.get("neighbors") or []))
    meta = {"address": result["address"], "name": result["name"], "type": data.get("type", ""),
            "when": now.isoformat(timespec="seconds"), "uptime_seconds": data.get("uptime_seconds"),
            "members": data.get("members") or {}, "config_changed_s": data.get("config_changed_s")}
    _atomic_write(meta_file, as_json(meta))           # last: the snapshot only counts once this is there


# ---------------------------------------------------------------------------
# inactive: the Port Analyzer's own check, over SNMP, helped by the status collection's history
# ---------------------------------------------------------------------------
def seen_up_all(root, since):
    """{address: {port short name: the latest time the status collection saw it up}}, from
    <root>/<day>/status/status.jsonl for each day folder from `since` on. Read once per inactive run (run() does it),
    not once per switch. A line that can't be read is skipped."""
    found = {}
    try:
        days = sorted(p.name for p in Path(root).iterdir() if p.is_dir() and _DAY.match(p.name))
    except OSError:
        return found
    first = since.strftime("%Y-%m-%d")
    for day in days:
        if day < first:
            continue
        try:
            with open(Path(root) / day / "status" / "status.jsonl", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except OSError:
            continue
        for line in lines:
            if '"address"' not in line:
                continue
            try:
                rec = json.loads(line)
                if not isinstance(rec, dict):
                    continue
                address, when, ports = str(rec["address"]), datetime.fromisoformat(rec["time"]), rec["ports"]
                if not isinstance(ports, dict):
                    continue
            except (ValueError, KeyError, TypeError):
                continue
            if when.tzinfo is not None:
                when = when.astimezone().replace(tzinfo=None)
            if when < since:
                continue
            mine = found.setdefault(address, {})
            for name, state in ports.items():
                if isinstance(state, dict) and state.get("oper") == "up":
                    port = analyzer.short_port(str(name))
                    if port not in mine or when > mine[port]:
                        mine[port] = when
    return {a: ports for a, ports in found.items() if ports}


def seen_up(root, address, since):
    """seen_up_all for one switch: {port short name: the latest time it was seen up}."""
    return seen_up_all(root, since).get(address, {})


def _history_since(settings, now):
    return now - timedelta(days=_months(settings) * analyzer.DAYS_PER_MONTH)


def inactive(switch, creds, settings):
    months = _months(settings)
    now = settings.get("_now") or datetime.now()
    if settings.get("_seen") is not None:
        history = settings["_seen"].get(switch["address"], {})
    elif settings.get("_root"):
        history = seen_up(settings["_root"], switch["address"], _history_since(settings, now))
    else:
        history = {}
    info = snmpread.check_switch(switch, creds, months, SNMP, seen_up=history)
    if info["problem"] and not info["ports"]:
        raise RuntimeError(info["problem"])
    return info


# ---------------------------------------------------------------------------
# config: the running config, copied over one login (the only collection that logs in)
# ---------------------------------------------------------------------------
def config(switch, login, settings):
    with sw.connect(switch["address"], switch["type"], switch["protocol"], login, CONNECT_TIMEOUT) as conn:
        hostname = sw.prompt_name(conn)
        _, text = sw.run_first_working(conn, ["show running-config"], read_timeout=300)
    if not (text or "").strip():
        raise RuntimeError("the running config came back empty")
    return {"config": text, "hostname": hostname}


# ---------------------------------------------------------------------------
# One run of a collection
# ---------------------------------------------------------------------------
READERS = {"status": status, "macs": macs, "nightly": nightly, "inactive": inactive, "config": config}
SNMP_COLLECTIONS = ("status", "macs", "nightly", "inactive")


def _save(collection, root, now, results):
    """Save each switch that answered. One that can't be saved (a full disk, say) becomes failed."""
    for r in results:
        if r["status"] != "ok":
            continue
        try:
            _save_one(collection, root, now, r)
        except OSError as exc:
            r["status"], r["why"] = "failed", f"couldn't save: {exc}"[:200]


def _save_one(collection, root, now, r):
    data = r["data"]
    if collection == "status":
        append_jsonl(day_dir(root, now) / "status" / "status.jsonl", {
            "time": now.isoformat(timespec="seconds"), "address": r["address"], "name": r["name"],
            "uptime": data.get("uptime"), "cpu": data.get("cpu"), "ports": data.get("ports") or {}})
    elif collection == "macs":
        _atomic_write(day_dir(root, now) / "macs" / now.strftime("%H%M") / (switch_dir_name(r["address"]) + ".json"),
                      json.dumps(data, ensure_ascii=False))
    elif collection == "inactive":
        _atomic_write(day_dir(root, now) / "inactive" / (switch_dir_name(r["address"]) + ".json"),
                      json.dumps(data, ensure_ascii=False))
    elif collection == "nightly":
        _save_nightly(root, now, r)
    elif collection == "config":
        _atomic_write(day_dir(root, now) / "config" / switch_dir_name(r["address"]) / "config.txt",
                      mask_secrets(data.get("config") or ""))


def learn_names(store, results):
    """Names the switches gave (hostname / prompt) fill EMPTY names on the server's switch list. Returns how many."""
    found = {r["address"]: r["data"]["hostname"] for r in results
             if r["status"] == "ok" and (r["data"] or {}).get("hostname")}
    if not found:
        return 0
    rows = store.switches()
    filled = 0
    for row in rows:
        if not row["name"] and found.get(row["address"]):
            row["name"] = found[row["address"]]
            filled += 1
    if filled:
        store.save_switches(rows)
    return filled


NO_CLI_LOGIN = "skipped: no switch login saved (run set-logins --cli on the VM)"


def _failed_from(root, day, results):
    """{address: the first night of its run of failures} for each switch that failed nightly (changes.write_changes)."""
    return {r["address"]: changes.failed_since(root, r["address"], day) or day
            for r in results if r.get("status") == "failed"}


def _nightly_results(root, now):
    """The switches of today's last real nightly run (from runs.jsonl), or [] when nightly hasn't run today."""
    path = day_dir(root, now) / "runs.jsonl"
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    found = []
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict) and rec.get("collection") == "nightly" and not rec.get("note") \
                and isinstance(rec.get("switches"), list):
            found = rec["switches"]
    return [r for r in found if isinstance(r, dict) and r.get("address")]


def run(collection, store, now=None, readers=None):
    """Run one collection over every switch and record it. Returns the run record (see store.record_run)."""
    now = now or datetime.now()
    began = time.monotonic()
    settings = store.settings()
    root = store.log_root()
    if not settings["collections"][collection]["on"]:
        return record_run(root, collection, now, now, [], note="turned off")
    # The once-a-day rule holds whatever started the run (its task, an old task, or schtasks /Run by hand).
    why = why_not_now(settings["hours"], now)
    if why:
        return record_run(root, collection, now, now, [], note="skipped: " + why)
    if ran_today(root, collection, now):
        return record_run(root, collection, now, now, [], note="skipped: already ran today (once a day only)")
    if collection == "config" and not logins.has_cli_login():
        return record_run(root, collection, now, now, [], note=NO_CLI_LOGIN)    # never a blank login on every switch
    with run_lock(store.dir.parent, collection) as got:
        if not got:
            rec = record_run(root, collection, now, now, [], note="skipped: previous run still going")
            return {**rec, "skipped_overlap": True}
        switches = store.switches()
        reader = (readers or {}).get(collection) or READERS[collection]
        login = logins.snmp_creds(settings["snmp"]) if collection in SNMP_COLLECTIONS else logins.cli_login()
        limit = settings["collections"][collection]["limit"]        # per switch, seconds (settings.json)
        # The readers' copy only, never saved: the log root, the run's time and (inactive) the status history,
        # read once for the whole run rather than once per switch.
        given = {**settings, "_root": root, "_now": now}
        if collection == "inactive":
            given["_seen"] = seen_up_all(root, _history_since(settings, now))

        def one(switch):
            data = reader(switch, login, given)
            if isinstance(data, dict):
                data.setdefault("type", switch.get("type", ""))
            return data

        results = for_each_switch(switches, one, settings["parallel"], float(limit))
        for r in results:
            learned = (r["data"] or {}).get("hostname") if r["status"] == "ok" else ""
            r["name"] = r["name"] or learned or ""
        _save(collection, root, now, results)
        ended = now + timedelta(seconds=time.monotonic() - began)
        rec = record_run(root, collection, now, ended, results)
        config_on = bool(settings["collections"]["config"]["on"])
        if collection == "nightly":
            day = now.strftime("%Y-%m-%d")
            changes.write_changes(root, day, switches, _failed_from(root, day, results), config_on=config_on)
        elif collection == "config" and any(r["status"] == "ok" for r in results):
            # config runs after nightly: write the day's changes again so they hold today's config diff
            day = now.strftime("%Y-%m-%d")
            changes.write_changes(root, day, switches, _failed_from(root, day, _nightly_results(root, now)),
                                  config_on=config_on)
        learn_names(store, results)
        prune_once_a_day(store.dir, root, now)
        return rec
