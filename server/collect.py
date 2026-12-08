"""
The four collections: status (SNMP), macs (SNMP), nightly (CLI; the daily snapshot) and inactive (CLI, weekly).
Each runs at most once a day, on business days, inside business hours (settings "hours"). Each reads every switch
on the server's list with the PC app's own readers and saves the dated record.

    run("nightly", Store(data_dir))

A run never overlaps itself (run_lock), a turned-off collection reads nothing, a slow switch is given up on after
its time limit while the others carry on, and every run goes in <day>/runs.jsonl. Files are written here, in the
run's own thread, never by a switch's thread, so a switch given up on can't write anything later.
"""

import json
import os
import queue
import threading
import time
from datetime import datetime, timedelta

import analyzer
import lldp
import portdocs
import snmpwalk
import switches as sw
import topology
import tracker

from . import changes, logins
from .store import (_atomic_write, append_jsonl, day_dir, mask_secrets, prune_once_a_day, ran_today, record_run,
                    run_lock, switch_dir_name, why_not_now)

CONNECT_TIMEOUT = 20          # seconds to log in (each collection's per-switch time limit covers the whole read)
SNMP = {"timeout": 3, "retries": 1}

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
SYS_UPTIME = "1.3.6.1.2.1.1.3"
IF_NAME = tracker.IF_NAME
IF_ADMIN = "1.3.6.1.2.1.2.2.1.7"
IF_OPER = "1.3.6.1.2.1.2.2.1.8"
IF_SPEED = "1.3.6.1.2.1.31.1.1.1.15"           # ifHighSpeed, Mb/s
IF_IN_DISC = "1.3.6.1.2.1.2.2.1.13"
IF_IN_ERR = "1.3.6.1.2.1.2.2.1.14"
IF_OUT_DISC = "1.3.6.1.2.1.2.2.1.19"
IF_OUT_ERR = "1.3.6.1.2.1.2.2.1.20"
CISCO_CPU_5MIN = "1.3.6.1.4.1.9.9.109.1.1.1.1.8"  # cpmCPUTotal5minRev, percent
_IF_STATE = {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "notPresent", 7: "lowerLayerDown"}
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
# nightly: running config, version, stack, VLANs, port docs, neighbors
# ---------------------------------------------------------------------------
def _seconds(td):
    return int(td.total_seconds()) if td is not None else None


def _members(data, per_member=None):
    """{"<number>": {"model", "uptime_seconds"}} from the stack data; per_member: {number: uptime timedelta}."""
    per_member = per_member or {}
    return {str(m["number"]): {"model": m.get("model", ""), "uptime_seconds": _seconds(per_member.get(m["number"]))}
            for m in (data or {}).get("members", [])}


def _stack_snapshot(switch, login, now):
    """Cisco Catalyst and Dell: one login through Stack topology's reader, plus the full config and neighbors."""
    vendor = switch["type"]
    extra = {"macs": portdocs.MAC_COMMANDS[vendor]}
    extra.update({k: v for k, v in lldp.COMMANDS[vendor].items() if k in ("lldp", "cdp")})
    if vendor == "cisco_ios":
        extra["config"] = "show running-config"          # Stack topology asks for only the interface sections
        extra["policies"] = portdocs.POLICY_COMMANDS
    if "version" not in topology.COMMANDS_FOR[vendor]:
        extra["version"] = "show version"
    outputs = topology.collect_outputs(switch["address"], switch["protocol"], login, CONNECT_TIMEOUT,
                                       lambda msg: None, vendor, extra=extra)
    snap = {"config": outputs.get("config", ""), "version": outputs.get("version") or outputs.get("system", ""),
            "neighbors": lldp.neighbors_from(outputs, vendor), "hostname": outputs.get("prompt", ""),
            "problem": ""}
    if vendor == "cisco_ios":
        info = topology.parse_version(outputs.get("version"))
        snap["vlans"] = topology.parse_vlan_names(outputs.get("vlans"))
        uptime = info["uptime"]
        per_member = {n: v.get("uptime") for n, v in info["members"].items()}
        snap["hostname"] = info["hostname"] or snap["hostname"]
    else:
        info = topology.parse_dell_system(outputs.get("system"))
        snap["vlans"] = topology.parse_dell_vlans(outputs.get("vlans"))[0]
        uptime, per_member = info["uptime"], {}
        snap["hostname"] = info["hostname"] or snap["hostname"]
    snap["uptime_seconds"] = _seconds(uptime)
    try:
        where = ", ".join(x for x in (switch.get("building"), switch.get("location")) if x)
        data, _ = topology.build_stack(outputs, switch["address"], now=now, where=where, vendor=vendor)
    except ValueError as exc:                            # no ports read: keep the config, say why
        snap.update(topology=None, portdocs=None, members={}, problem=f"no stack data: {exc}")
        return snap
    rows = portdocs.rows_from_stack(data, switch, portdocs.parse_network_policies(outputs.get("policies")))
    mac_table = portdocs.parse_mac_table(outputs.get("macs", ""))
    for r in rows:
        r["macs"], r["mac_count"] = portdocs.mac_columns(r["_vlan"], mac_table.get(r["_key"], []))
    snap["topology"] = data
    snap["portdocs"] = [{k: v for k, v in r.items() if not k.startswith("_")} for r in rows]
    snap["members"] = _members(data, per_member)
    snap["hostname"] = data["hostname"] or snap["hostname"]
    return snap


def _cli_snapshot(switch, login):
    """Cisco Nexus and Aruba: the config, version and VLANs over one login, neighbors through lldp.collect."""
    vendor = switch["type"]
    with sw.connect(switch["address"], vendor, switch["protocol"], login, CONNECT_TIMEOUT) as conn:
        hostname = sw.prompt_name(conn)
        _, config = sw.run_first_working(conn, ["show running-config"], read_timeout=300)
        _, version = sw.run_first_working(conn, ["show version"])
        _, vlan_out = sw.run_first_working(conn, ["show vlan brief" if vendor == "cisco_nxos" else "show vlan"])
    vlans = topology.parse_vlan_names(vlan_out) if vendor == "cisco_nxos" else portdocs._aruba_vlan_names(vlan_out)
    days = analyzer.uptime_from(version)
    return {"config": config, "version": version, "vlans": vlans, "hostname": hostname,
            "neighbors": lldp.neighbors_from(lldp.collect(switch, login, CONNECT_TIMEOUT), vendor),
            "uptime_seconds": int(round(days * 86400)) if days is not None else None, "members": {},
            "topology": None, "portdocs": None, "problem": ""}


def nightly(switch, login, settings):
    if switch["type"] in topology.VENDORS:
        snap = _stack_snapshot(switch, login, datetime.now())
    else:
        snap = _cli_snapshot(switch, login)
    if not (snap["config"] or "").strip():
        raise RuntimeError("the running config came back empty")
    return snap


def _save_nightly(root, now, result):
    data = result["data"]
    folder = day_dir(root, now) / "nightly" / switch_dir_name(result["address"])
    folder.mkdir(parents=True, exist_ok=True)
    meta_file = folder / "meta.json"
    if meta_file.exists():
        meta_file.unlink()                  # a re-run tonight: not a good snapshot until this one is complete
    for name in ("topology.json", "portdocs.json"):
        if (folder / name).exists():
            (folder / name).unlink()
    as_json = lambda x: json.dumps(x, indent=1, ensure_ascii=False)
    _atomic_write(folder / "config.txt", mask_secrets(data.get("config") or ""))
    _atomic_write(folder / "version.txt", data.get("version") or "")
    if data.get("topology") is not None:
        _atomic_write(folder / "topology.json", as_json(data["topology"]))
    if data.get("portdocs") is not None:
        _atomic_write(folder / "portdocs.json", as_json(data["portdocs"]))
    _atomic_write(folder / "vlans.json", as_json(data.get("vlans") or {}))
    _atomic_write(folder / "neighbors.json", as_json(data.get("neighbors") or []))
    meta = {"address": result["address"], "name": result["name"], "type": data.get("type", ""),
            "when": now.isoformat(timespec="seconds"), "uptime_seconds": data.get("uptime_seconds"),
            "members": data.get("members") or {}}
    _atomic_write(meta_file, as_json(meta))           # last: the snapshot only counts once this is there


# ---------------------------------------------------------------------------
# inactive: the Port Analyzer's own check
# ---------------------------------------------------------------------------
def inactive(switch, login, settings):
    info = analyzer.check_switch(switch, login, settings["collections"]["inactive"]["months"], CONNECT_TIMEOUT)
    if info["problem"] and not info["ports"]:
        raise RuntimeError(info["problem"])
    return info


# ---------------------------------------------------------------------------
# One run of a collection
# ---------------------------------------------------------------------------
READERS = {"status": status, "macs": macs, "nightly": nightly, "inactive": inactive}
SNMP_COLLECTIONS = ("status", "macs")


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


def run(collection, store, now=None, readers=None):
    """Run one collection over every switch and record it. Returns the run record (see store.record_run)."""
    now = now or datetime.now()
    began = time.monotonic()
    settings = store.settings()
    root = store.log_root()
    if not settings["collections"][collection]["on"]:
        return record_run(root, collection, now, now, [], note="turned off")
    # The campus rule holds whatever started the run (its task, an old task, or schtasks /Run by hand).
    why = why_not_now(settings["hours"], now)
    if why:
        return record_run(root, collection, now, now, [], note="skipped: " + why)
    if ran_today(root, collection, now):
        return record_run(root, collection, now, now, [], note="skipped: already ran today (once a day only)")
    with run_lock(store.dir.parent, collection) as got:
        if not got:
            rec = record_run(root, collection, now, now, [], note="skipped: previous run still going")
            return {**rec, "skipped_overlap": True}
        switches = store.switches()
        reader = (readers or {}).get(collection) or READERS[collection]
        login = logins.snmp_creds(settings["snmp"]) if collection in SNMP_COLLECTIONS else logins.cli_login()
        limit = settings["collections"][collection]["limit"]        # per switch, seconds (settings.json)

        def one(switch):
            data = reader(switch, login, settings)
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
        if collection == "nightly":
            day = now.strftime("%Y-%m-%d")
            failed = {r["address"]: changes.failed_since(root, r["address"], day) or day
                      for r in results if r["status"] == "failed"}
            changes.write_changes(root, day, switches, failed)
        learn_names(store, results)
        prune_once_a_day(store.dir, root, now)
        return rec
