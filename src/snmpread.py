"""
The shared SNMP reader: walk one switch once, read-only (GETBULK only), and return plain `facts`.

    facts = snmpread.read(switch, creds, snmp_settings)       # never raises; a failure is facts["problem"]
    facts = snmpread.read_facts(walk, switch)                 # `walk(oid, vlan=None)` -> rows (tests hand it tables)

Every feature (the server's collections, the PC tabs) turns these facts into the data it builds today. A field
SNMP can't give is "" (or None for a number), and `facts["missing"]` says why: [{"table": what it was for,
"text": a plain sentence}]. Each tab names only the tables it uses (see TABLES_USED).

The layout of `facts` is in the plan (docs / .superpowers); the short version: name, descr, location, uptime_s,
uptime_ticks, chassis_mac, hardware, members, ports (front-panel only), vlan_names, poe_budget, config_changed_s,
neighbors / macs / arp (exactly what tracker.read_switch gives), missing, problem.
"""

import json
import os
import re
from datetime import datetime
from pathlib import Path

import analyzer
import lldp
import network
import portdocs
import snmpwalk
import tracker

# ---- the status OIDs (server/collect.py imports these) ----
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
IF_STATE = {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "notPresent", 7: "lowerLayerDown"}

# ---- what the facts add ----
SYS_DESCR = "1.3.6.1.2.1.1.1"
SYS_LOCATION = "1.3.6.1.2.1.1.6"
SNMP_ENGINE_TIME = "1.3.6.1.6.3.10.2.1.3"         # seconds
LLDP_LOC_CHASSIS_ID = "1.0.8802.1.1.2.1.3.2"
LLDP_LOC_CHASSIS_SUBTYPE = "1.0.8802.1.1.2.1.3.1"  # 4 = a MAC address
IF_LAST_CHANGE = "1.3.6.1.2.1.2.2.1.9"             # ticks (sysUpTime when the port last changed state)
IF_HC_IN = "1.3.6.1.2.1.31.1.1.1.6"
IF_HC_OUT = "1.3.6.1.2.1.31.1.1.1.10"
DOT3_DUPLEX = "1.3.6.1.2.1.10.7.2.1.19"            # 2 half, 3 full
ENT_PHYSICAL = "1.3.6.1.2.1.47.1.1.1.1"            # .2 descr  .5 class  .10 software  .11 serial  .13 model
CSW_SWITCH = "1.3.6.1.4.1.9.9.500.1.2.1.1"         # .1 number  .3 role  .6 state; index = entPhysicalIndex
CSW_STACK_PORT = "1.3.6.1.4.1.9.9.500.1.2.2.1"     # .1 oper status  .2 neighbor ifIndex; index = ifIndex
VTP_VLAN_NAME = "1.3.6.1.4.1.9.9.46.1.3.1.1.4"
VLAN_TRUNK_STATUS = "1.3.6.1.4.1.9.9.46.1.6.1.1.14"  # 1 = trunking
VM_VOICE_VLAN = "1.3.6.1.4.1.9.9.68.1.5.1.1.1"      # 4096 = none
QBRIDGE_VLAN_NAME = "1.3.6.1.2.1.17.7.1.4.3.1.1"
QBRIDGE_EGRESS = "1.3.6.1.2.1.17.7.1.4.2.1.4"        # (time, vlan) -> bitmap of bridge ports
QBRIDGE_UNTAGGED = "1.3.6.1.2.1.17.7.1.4.2.1.5"
PETH_STATUS = "1.3.6.1.2.1.105.1.1.1.6"             # (group, port) -> 1 disabled .. 6 otherFault
PETH_CLASS = "1.3.6.1.2.1.105.1.1.1.10"             # (group, port) -> 1 class0 .. 5 class4 (what the device asked for)
PETH_MAIN_POWER = "1.3.6.1.2.1.105.1.3.1.1.2"       # group -> watts
PETH_MAIN_USED = "1.3.6.1.2.1.105.1.3.1.1.4"
CCM_RUNNING_CHANGED = "1.3.6.1.4.1.9.9.43.1.1.1"     # ticks (sysUpTime when the running config last changed)

_POE = {1: "disabled", 2: "searching", 3: "delivering", 4: "fault", 5: "test", 6: "otherFault"}
_ROLE = {1: "master", 2: "member", 3: "notMember", 4: "standby"}
_MEMBER_STATE = {1: "waiting", 2: "progressing", 3: "added", 4: "ready", 5: "sdmMismatch", 6: "verMismatch",
                 7: "featureMismatch", 8: "newMasterInit", 9: "provisioned", 10: "invalid", 11: "removed"}
_STACK_PORT_STATE = {1: "up", 2: "down", 3: "forcedDown"}
_ENT_CHASSIS = 3


def _empty(switch, problem=""):
    return {"address": switch.get("address", ""), "type": switch.get("type", ""),
            "name": switch.get("name") or switch.get("address", ""), "descr": "", "location": "",
            "uptime_s": None, "uptime_ticks": None, "chassis_mac": "", "hardware": [], "members": [],
            "ports": {}, "vlan_names": {}, "poe_budget": {}, "config_changed_s": None,
            "neighbors": [], "macs": [], "arp": {}, "macs_ok": True, "mac_problem": "", "lldp_ok": True,
            "missing": [], "voice_ok": False, "problem": problem}      # voice_ok: the voice (or tagged) VLANs were read


_LABELS = {SNMP_ENGINE_TIME: "Engine time", LLDP_LOC_CHASSIS_ID: "Chassis ID", LLDP_LOC_CHASSIS_SUBTYPE: "Chassis ID",
           DOT3_DUPLEX: "Duplex (EtherLike MIB)", ENT_PHYSICAL: "Hardware (entity MIB)",
           CSW_SWITCH: "Stack members (StackWise MIB)", CSW_STACK_PORT: "Stack ports (StackWise MIB)",
           VTP_VLAN_NAME: "VLAN names (VTP MIB)", QBRIDGE_VLAN_NAME: "VLAN names (Q-BRIDGE MIB)",
           tracker.CISCO_PORT_VLAN: "Port VLANs (Cisco)", VLAN_TRUNK_STATUS: "Trunk status (Cisco)",
           VM_VOICE_VLAN: "Voice VLANs (Cisco)", tracker.QBRIDGE_PVID: "Port VLANs (Q-BRIDGE)",
           QBRIDGE_EGRESS: "Tagged VLANs (Q-BRIDGE)", QBRIDGE_UNTAGGED: "Tagged VLANs (Q-BRIDGE)",
           tracker.BRIDGE_PORTS: "Bridge ports", PETH_STATUS: "PoE (power MIB)", PETH_CLASS: "PoE class (power MIB)", PETH_MAIN_POWER: "PoE budget",
           PETH_MAIN_USED: "PoE budget", CCM_RUNNING_CHANGED: "Config change time (CONFIG-MAN MIB)",
           IF_ADMIN: "Port state", IF_OPER: "Port state", IF_SPEED: "Port speed", IF_LAST_CHANGE: "Last change",
           IF_HC_IN: "Port counters", IF_HC_OUT: "Port counters", IF_IN_ERR: "Port errors", IF_OUT_ERR: "Port errors",
           tracker.IF_ALIAS: "Port descriptions"}

# What each table is for: a `missing` note carries this tag, and each tab only names the tags it uses
_TABLES = {SNMP_ENGINE_TIME: "uptime", LLDP_LOC_CHASSIS_ID: "chassis", LLDP_LOC_CHASSIS_SUBTYPE: "chassis",
           DOT3_DUPLEX: "duplex", ENT_PHYSICAL: "hardware", CSW_SWITCH: "stack", CSW_STACK_PORT: "stack",
           VTP_VLAN_NAME: "vlans", QBRIDGE_VLAN_NAME: "vlans", tracker.CISCO_PORT_VLAN: "vlans",
           VLAN_TRUNK_STATUS: "vlans", VM_VOICE_VLAN: "vlans", tracker.QBRIDGE_PVID: "vlans", QBRIDGE_EGRESS: "vlans",
           QBRIDGE_UNTAGGED: "vlans", tracker.BRIDGE_PORTS: "vlans", PETH_STATUS: "poe", PETH_CLASS: "poe", PETH_MAIN_POWER: "poe",
           PETH_MAIN_USED: "poe", CCM_RUNNING_CHANGED: "config", IF_ADMIN: "ports", IF_OPER: "ports",
           IF_SPEED: "speed", IF_LAST_CHANGE: "last_change", IF_HC_IN: "counters", IF_HC_OUT: "counters",
           IF_IN_ERR: "errors", IF_OUT_ERR: "errors", tracker.IF_ALIAS: "descriptions"}
TABLES_USED = {     # "ports" (no interface table at all) matters everywhere a port list is shown
    "analyzer": ("ports", "uptime", "last_change", "counters"),
    "docs": ("ports", "vlans", "poe", "duplex"),
    "lldp": ("ports", "vlans"),
    "aps": ("ports", "speed", "poe"),
    "map": (),
    "topology": ("ports", "hardware", "vlans", "poe", "stack"),
}
# Cisco's own MIBs: walked only on Cisco switches (other switches don't have them; walking them costs time and,
# on a timeout, a note about a table that switch never had)
CISCO_TYPES = ("cisco_ios", "cisco_nxos")
CISCO_ONLY = (CSW_SWITCH, CSW_STACK_PORT, VTP_VLAN_NAME, VLAN_TRUNK_STATUS, tracker.CISCO_PORT_VLAN, VM_VOICE_VLAN,
              CCM_RUNNING_CHANGED)


def _note(missing, table, text):
    if not any(m["text"] == text for m in missing):
        missing.append({"table": table, "text": text})


def _without(walk, oids):
    """A walk that answers "no rows" for `oids` without asking the switch."""
    def skip(oid, vlan=None):
        if oid in oids:
            return []
        return walk(oid, vlan=vlan) if vlan is not None else walk(oid)
    return skip


def _soft(walk, missing):
    """A walk that turns an SnmpError into a note in `missing` (once per table) and no rows."""
    def soft(oid, vlan=None):
        try:
            return walk(oid, vlan=vlan) if vlan is not None else walk(oid)
        except snmpwalk.SnmpError as exc:
            _note(missing, _TABLES.get(oid, "other"), f"{_LABELS.get(oid, oid)} (no answer: {exc})")
            return []
    return soft


def _first_int(rows):
    for _idx, v in rows:
        if isinstance(v, int):
            return v
    return None


def _first_text(rows):
    return tracker._text(rows[0][1]) if rows else ""


def _by_index(rows):
    return {idx[0]: v for idx, v in rows if len(idx) == 1}


def _bitmap(value):
    """A port bitmap (bridge port 1 is the first byte's top bit) -> {1, 2, ...}."""
    found = set()
    if isinstance(value, bytes):
        for i, byte in enumerate(value):
            for bit in range(8):
                if byte & (0x80 >> bit):
                    found.add(i * 8 + bit + 1)
    return found


def _vlan_key(text):
    return int(text) if text.isdigit() else 0


def _poe_key(name):
    """A copper access port's (PoE group, port number), or None. 'Gi1/0/5' -> (1, 5) (member 1); 'Fa0/5' and
    'Gi0/5' (a standalone switch) -> (1, 5); 'GE0/0/5' -> (1, 5). Uplinks (slot 1 and up) and 10G+ names
    (Te, Tw, Fo, Hu) get None, so they never take a copper port's state."""
    if not re.match(r"(?i)(gi|fa|eth|ge)\d", name):
        return None
    nums = [int(n) for n in re.findall(r"\d+", name)]
    if len(nums) == 3 and nums[1] == 0:
        return nums[0] or 1, nums[2]
    if len(nums) == 2:
        return nums[0] or 1, nums[1]
    return None


def read_facts(walk, switch):
    """Everything the features need from one switch. `walk(oid, vlan=None)` -> [(index tuple, value)]."""
    facts = _empty(switch)
    missing = facts["missing"]

    core = walk if switch.get("type") in CISCO_TYPES else _without(walk, CISCO_ONLY)
    walk = _soft(core, missing)             # add-on tables: a failure is a `missing` note, never the whole switch

    facts["descr"] = _first_text(core(SYS_DESCR))
    facts["location"] = _first_text(core(SYS_LOCATION))
    ticks = _first_int(core(SYS_UPTIME))
    engine = _first_int(walk(SNMP_ENGINE_TIME))
    facts["uptime_ticks"] = ticks
    facts["uptime_s"] = engine if engine else (ticks // 100 if ticks is not None else None)
    chassis = walk(LLDP_LOC_CHASSIS_ID)
    subtype = _first_int(walk(LLDP_LOC_CHASSIS_SUBTYPE))
    if chassis and isinstance(chassis[0][1], bytes) and len(chassis[0][1]) == 6 and subtype in (None, 4):
        facts["chassis_mac"] = portdocs.mac_dotted(chassis[0][1].hex())

    # ---- neighbors, MAC table and ARP: the Device tracker's own read ----
    read = tracker.read_switch(core, switch)
    for key in ("neighbors", "macs", "arp"):
        facts[key] = read[key]
    facts["name"] = read["name"]
    for key in ("macs_ok", "mac_problem", "lldp_ok"):
        facts[key] = read[key]

    # ---- interfaces ----
    names = {i: analyzer.short_port(tracker._text(v)) for i, v in _by_index(core(IF_NAME)).items() if tracker._text(v)}
    if not names:
        names = {i: analyzer.short_port(tracker._text(v)) for i, v in _by_index(core(tracker.IF_DESCR)).items()
                 if tracker._text(v)}
    if not names:
        _note(missing, "ports", "Interfaces (no interface table answered)")
    front = {i: n for i, n in names.items()
             if not (analyzer.SKIP_PORTS.match(n) or lldp._PHYSICAL_SKIP.match(n) or not re.search(r"\d", n))}
    ports = {}
    for i, n in front.items():
        ports[n] = {"ifindex": i, "description": "", "admin": "", "oper": "", "speed": None, "duplex": "",
                    "last_change": None, "in_octets": None, "out_octets": None, "in_err": None, "out_err": None,
                    "vlan": "", "voice_vlan": "", "tagged": [], "poe": "", "poe_class": ""}
    by_if = {i: ports[n] for i, n in front.items()}

    def fill(oid, key, convert=None):
        for i, v in _by_index(walk(oid)).items():
            if i in by_if and (convert is not None or isinstance(v, int)):
                by_if[i][key] = convert(v) if convert else v

    for i, v in _by_index(walk(tracker.IF_ALIAS)).items():
        if i in by_if:
            by_if[i]["description"] = tracker._text(v)
    fill(IF_ADMIN, "admin", lambda v: IF_STATE.get(v, str(v)))
    fill(IF_OPER, "oper", lambda v: IF_STATE.get(v, str(v)))
    fill(IF_SPEED, "speed")
    fill(IF_LAST_CHANGE, "last_change")
    fill(IF_HC_IN, "in_octets")
    fill(IF_HC_OUT, "out_octets")
    fill(IF_IN_ERR, "in_err")
    fill(IF_OUT_ERR, "out_err")
    fill(DOT3_DUPLEX, "duplex", lambda v: {2: "Half", 3: "Full"}.get(v, ""))
    facts["ports"] = ports

    _read_vlans(walk, facts, by_if, missing)
    _read_poe(walk, facts, ports)
    _read_hardware(walk, facts, names)

    changed = _first_int(walk(CCM_RUNNING_CHANGED))
    if changed is not None and ticks is not None and 0 <= changed <= ticks:
        facts["config_changed_s"] = (ticks - changed) // 100
    return facts


def _read_vlans(walk, facts, by_if, missing):
    vlan_names = {}
    for idx, v in walk(VTP_VLAN_NAME):
        if len(idx) == 2 and tracker._text(v):
            vlan_names[str(idx[1])] = tracker._text(v)
    for idx, v in walk(QBRIDGE_VLAN_NAME):
        if len(idx) == 1 and tracker._text(v):
            vlan_names.setdefault(str(idx[0]), tracker._text(v))
    facts["vlan_names"] = vlan_names

    access = {i: v for i, v in _by_index(walk(tracker.CISCO_PORT_VLAN)).items() if isinstance(v, int)}
    trunk = {i for i, v in _by_index(walk(VLAN_TRUNK_STATUS)).items() if v == 1}
    if access or trunk:                                                    # Cisco's own VLAN MIBs
        voice = _by_index(walk(VM_VOICE_VLAN))
        facts["voice_ok"] = bool(voice)
        unknown = []
        for i, port in by_if.items():
            if i in trunk:
                port["vlan"] = "trunk"
            elif i in access:
                port["vlan"] = str(access[i])
            else:
                unknown.append(port)                                        # neither: don't guess (routed? down?)
            v = voice.get(i)
            if isinstance(v, int) and v not in (0, 4096):
                port["voice_vlan"] = str(v)
        if unknown:
            _note(missing, "vlans", f"VLANs of {len(unknown)} ports (they gave neither a VLAN nor a trunk status)")
        return

    pvid = _by_index(walk(tracker.QBRIDGE_PVID))
    egress = {idx: v for idx, v in walk(QBRIDGE_EGRESS) if len(idx) == 2}
    untagged = {idx: v for idx, v in walk(QBRIDGE_UNTAGGED) if len(idx) == 2}
    if not pvid and not egress:
        _note(missing, "vlans", "VLANs (no VLAN MIB answered)")
        return
    bridge = {i: v for i, v in _by_index(walk(tracker.BRIDGE_PORTS)).items() if isinstance(v, int)}

    def to_ifindex(bport):
        return bridge.get(bport, bport if not bridge else None)

    facts["voice_ok"] = bool(egress and untagged)
    tagged = {}
    if egress and not untagged:
        _note(missing, "vlans", "Tagged VLANs (no untagged-port table answered, so trunks can't be told apart)")
        egress = {}
    for idx, bits in egress.items():
        for bport in _bitmap(bits) - _bitmap(untagged.get(idx)):
            tagged.setdefault(to_ifindex(bport), set()).add(str(idx[1]))
    for bport, v in pvid.items():
        i = to_ifindex(bport)
        if i in by_if and isinstance(v, int):
            by_if[i]["vlan"] = str(v)
    for i, vlans in tagged.items():
        if i in by_if:
            by_if[i]["vlan"] = "trunk"
            by_if[i]["tagged"] = sorted(vlans, key=_vlan_key)


def _read_poe(walk, facts, ports):
    status, classes = {}, {}
    for idx, v in walk(PETH_STATUS):
        if len(idx) == 2 and isinstance(v, int):
            status[(idx[0], idx[1])] = _POE.get(v, str(v))
    if status:
        for idx, v in walk(PETH_CLASS):
            if len(idx) == 2 and isinstance(v, int) and 1 <= v <= 5:
                classes[(idx[0], idx[1])] = f"class{v - 1}"
    owners = {}
    for name in ports:
        owners.setdefault(_poe_key(name), []).append(name)
    for key, names in owners.items():
        if key not in status:
            continue
        if len(names) > 1:                           # 'Fa0/1' and 'Gi0/1' both say (1, 1): the Fast Ethernet one is
            names = [n for n in names if n.lower().startswith("fa")]    # the PoE port, a Gi uplink is not
            if len(names) != 1:
                continue
        ports[names[0]]["poe"] = status[key]
        ports[names[0]]["poe_class"] = classes.get(key, "")
    total, used = _by_index(walk(PETH_MAIN_POWER)), _by_index(walk(PETH_MAIN_USED))
    for group, watts in total.items():
        if isinstance(watts, int):
            facts["poe_budget"][group] = {"total_w": watts, "used_w": used.get(group) if isinstance(used.get(group), int) else 0}


def _read_hardware(walk, facts, names):
    ent = tracker._table(walk(ENT_PHYSICAL))
    models = {}
    for (index,), cols in sorted(ent.items()):
        models[index] = tracker._text(cols.get(13))
        if cols.get(5) == _ENT_CHASSIS:
            facts["hardware"].append({"model": tracker._text(cols.get(13)), "serial": tracker._text(cols.get(11)),
                                      "version": tracker._text(cols.get(10)), "descr": tracker._text(cols.get(2))})
    if not facts["hardware"]:
        _note(facts["missing"], "hardware", "Hardware (no entity MIB answered)")

    stack_ports = {}
    for (ifindex,), cols in tracker._table(walk(CSW_STACK_PORT)).items():
        nb = cols.get(2)
        stack_ports[ifindex] = {"status": _STACK_PORT_STATE.get(cols.get(1), str(cols.get(1, ""))),
                                "neighbor": names.get(nb, str(nb) if nb else "")}
    switches = sorted(((cols.get(1), index, cols) for (index,), cols in tracker._table(walk(CSW_SWITCH)).items()
                       if isinstance(cols.get(1), int)), key=lambda t: t[:2])
    if switches:
        for number, index, cols in switches:
            facts["members"].append({"number": number, "role": _ROLE.get(cols.get(3), str(cols.get(3, ""))),
                                     "state": _MEMBER_STATE.get(cols.get(6), str(cols.get(6, ""))),
                                     "model": models.get(index, ""), "stack_ports": []})
        _give_stack_ports(facts["members"], stack_ports, names)
    else:
        facts["members"] = [{"number": n, "role": "", "state": "", "model": h["model"], "stack_ports": []}
                            for n, h in enumerate(facts["hardware"], 1)]


def _give_stack_ports(members, stack_ports, names):
    """A stack port belongs to the member in its name ('StackSub-St2-1' is member 2); a name without one is
    given out in order, an equal share to each member."""
    leftover = []
    by_number = {m["number"]: m for m in members}
    for ifindex in sorted(stack_ports):
        found = re.search(r"(?i)St(?:ack\w*?)?-?(\d+)-\d+$", names.get(ifindex, ""))
        member = by_number.get(int(found.group(1))) if found else None
        if member:
            member["stack_ports"].append(stack_ports[ifindex])
        else:
            leftover.append(stack_ports[ifindex])
    if leftover:
        share = max(1, len(leftover) // len(members))
        for n, sp in enumerate(leftover):
            members[min(n // share, len(members) - 1)]["stack_ports"].append(sp)


def read(switch, creds, snmp_settings):
    """Read one real switch. Never raises: a failure is facts["problem"], with no ports."""
    try:
        with snmpwalk.Session(switch["address"], creds, timeout=float(snmp_settings.get("timeout", 3)),
                              retries=int(snmp_settings.get("retries", 1)),
                              port=int(os.environ.get("PA_SNMP_PORT", "161"))) as session:   # tests use another port
            return read_facts(tracker.snmp_walker(session), switch)
    except snmpwalk.SnmpError as exc:
        problem = str(exc)
    except Exception as exc:                                      # noqa: BLE001 - one switch never stops a run
        problem = f"{type(exc).__name__}: {exc}"
    return _empty(switch, problem or "No answer.")


def save_debug(debug_dir, facts):
    """Write the facts as JSON (no login is in them) and return the file's path."""
    folder = Path(debug_dir)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / (re.sub(r"[^0-9A-Za-z._-]", "_", facts.get("address") or "switch") + "-snmp.json")
    path.write_text(json.dumps(facts, indent=2, default=str), encoding="utf-8")
    return str(path)


# ---------------------------------------------------------------------------
# The Port Analyzer over SNMP
# ---------------------------------------------------------------------------
def _days_text(days):
    n = round(days)
    return "today" if days < 1 else f"{n} day{'s' if n != 1 else ''} ago"


def _last_use(port, facts, dell):
    """(last_used_days, never, window_days, how) from what SNMP says about one down port."""
    ticks = facts.get("uptime_ticks")
    uptime_s = facts.get("uptime_s")
    window = uptime_s / 86400 if isinstance(uptime_s, int) else None
    if dell:                                   # Dell's ifLastChange isn't trusted: only "no traffic at all" is
        if port.get("in_octets") == 0 and port.get("out_octets") == 0:
            return None, True, window, "No traffic since the switch started (SNMP)"
        return None, False, None, "Down, couldn't tell when it went down (SNMP)"
    last = port.get("last_change")
    if not isinstance(last, int):
        return None, False, None, "Down, couldn't tell when it went down (SNMP)"
    if last == 0:
        return None, True, window, "Down since the switch started (SNMP)"
    wrapped = (isinstance(ticks, int) and isinstance(uptime_s, int)
               and abs(ticks / 100 - uptime_s) > 86400)    # engine time and sysUpTime disagree: sysUpTime wrapped
    if not isinstance(ticks, int) or last > ticks or wrapped:
        return None, False, None, "Down, couldn't tell when it went down (SNMP)"
    days = (ticks - last) / 100 / 86400
    return days, False, None, f"Went down {_days_text(days)} (SNMP)"


def analyzer_ports(facts, seen_up=None, now=None, threshold_days=None):
    """The facts' ports as analyzer.new_port records, before analyzer.classify.

    seen_up: {port short name: datetime it was last seen up}. A later date than SNMP's answer wins.
    A seen_up date only ever makes a port *more* active: when SNMP couldn't date a down port, the date is used
    only if it's newer than threshold_days (the port is then Active). An older one (or no threshold) leaves the
    port undated (Unsure), since it may have been in use every day since; the how text still names the date."""
    now = now or datetime.now()
    seen_up = seen_up or {}
    dell = facts.get("type") == "dell_powerconnect"
    ports = []
    for name, info in facts["ports"].items():
        p = analyzer.new_port(name)
        p["description"] = info.get("description", "")
        p["vlan"] = info.get("vlan", "")
        if info.get("oper") == "up":
            p["status"] = "up"
            ports.append(p)
            continue
        p["status"] = "disabled" if info.get("admin") == "down" else "down"
        days, never, window, how = _last_use(info, facts, dell)
        seen = seen_up.get(p["port"])
        if seen is not None:
            if seen.tzinfo is not None:
                seen = seen.astimezone().replace(tzinfo=None)
            seen_days = max(0.0, (now - seen).total_seconds() / 86400)
            undated = days is None and not never
            if undated and (threshold_days is None or seen_days >= threshold_days):
                how = f"{how}; last seen up on {seen:%Y-%m-%d} (earlier runs)"
            elif days is None or seen_days < days:
                days, never, window = seen_days, False, None
                how = f"Seen up on {seen:%Y-%m-%d} (earlier runs)"
        p.update(last_used_days=days, never=never, window_days=window, how=how)
        ports.append(p)
    return ports


def missing_note(facts, tab):
    """"Not shared over SNMP: ...." naming only the missing tables this tab uses, or ""."""
    used = TABLES_USED[tab]
    texts = [m["text"] for m in facts.get("missing") or [] if m.get("table") in used]
    return "Not shared over SNMP: " + "; ".join(texts) + "." if texts else ""


def _with_missing(problem, facts, tab):
    """The problem text with one more sentence naming what SNMP didn't share that this tab uses, if anything."""
    note = missing_note(facts, tab)
    if not note:
        return problem
    return f"{problem} {note}" if problem else note


def check_switch(switch, creds, months, snmp_settings, debug_dir=None, seen_up=None, facts=None):
    """analyzer.check_switch over SNMP: same dict. Never raises, never opens a telnet/SSH session."""
    if facts is None:
        facts = read(switch, creds, snmp_settings)
    info = {"name": facts.get("name") or switch.get("name") or switch["address"], "address": switch["address"],
            "type": switch["type"], "protocol": "snmp", "building": switch.get("building", ""),
            "location": switch.get("location", ""), "uptime_days": None, "ports": [], "problem": "",
            "debug_file": "", "hostname": facts.get("name", ""), "snmp_location": facts.get("location", "")}
    if facts.get("problem"):
        info["problem"] = facts["problem"]
        return info
    info["location"] = info["location"] or info["snmp_location"]
    uptime = facts.get("uptime_s")
    info["uptime_days"] = round(uptime / 86400, 1) if isinstance(uptime, int) else None
    threshold = months * analyzer.DAYS_PER_MONTH
    for p in sorted(analyzer_ports(facts, seen_up, threshold_days=threshold),
                    key=lambda p: analyzer.port_key(p["port"])):
        info["ports"].append(analyzer.classify(p, threshold, months))
    if not info["ports"]:
        info["problem"] = ("Read the switch over SNMP, but no ports came back. "
                           "Is SNMP allowed to see the interface tables?")
        if debug_dir:
            info["debug_file"] = save_debug(debug_dir, facts)
    elif uptime is None:
        info["problem"] = "Read the switch over SNMP, but its uptime couldn't be read."
    info["problem"] = _with_missing(info["problem"], facts, "analyzer")
    return info


# ---------------------------------------------------------------------------
# Port documentation over SNMP
# ---------------------------------------------------------------------------
def _vlan_with_name(vlan, names):
    return f"{vlan} {names[vlan]}" if vlan in names else vlan


def document_switch(switch, creds, months, snmp_settings, now=None, facts=None, seen_up=None):
    """portdocs.document_switch over SNMP: {"name", "rows", "problem", "macs", "hostname", "snmp_location"}.
    Never raises, never opens a telnet/SSH session."""
    if facts is None:
        facts = read(switch, creds, snmp_settings)
    now = now or datetime.now()
    out = {"name": facts.get("name") or switch.get("name") or switch["address"], "rows": [], "problem": "",
           "macs": 0, "hostname": facts.get("name", ""), "snmp_location": facts.get("location", "")}
    if facts.get("problem"):
        out["problem"] = facts["problem"]
        return out
    info = check_switch(switch, creds, months, snmp_settings, facts=facts, seen_up=seen_up)
    out["name"] = info["name"]
    rows = portdocs.rows_from_check(info, {}, portdocs._with_location(switch, out["snmp_location"]), now)
    names = facts.get("vlan_names", {})
    by_port = {}
    for p in facts["ports"]:
        by_port[analyzer.match_key(p)] = facts["ports"][p]
    macs = {}
    for entry in facts.get("macs", []):
        bucket = macs.setdefault(analyzer.match_key(entry["port"]), [])
        if (entry["mac"], entry["vlan"]) not in bucket:
            bucket.append((entry["mac"], entry["vlan"]))
    for r in rows:
        port = by_port.get(r["_key"], {})
        r["vlan_name"] = names.get(r["_vlan"], "")
        r["speed"] = str(port["speed"]) if port.get("speed") else ""
        r["duplex"] = port.get("duplex", "")
        if r["_vlan"] == "trunk":
            r["tagged"] = ", ".join(_vlan_with_name(v, names) for v in port.get("tagged", []))
        elif port.get("voice_vlan"):
            r["tagged"] = _vlan_with_name(port["voice_vlan"], names)
        r["power"] = "Yes" if port.get("poe") == "delivering" else ""
        r["macs"], r["mac_count"] = portdocs.mac_columns(r["_vlan"], macs.get(r["_key"], []))
        out["macs"] += r["mac_count"] or 0
    out["rows"] = rows
    if not rows:
        out["problem"] = "Read over SNMP, but no ports came back. Is SNMP allowed to see the interface tables?"
    elif facts.get("mac_problem") or not facts.get("macs_ok", True):
        if facts.get("macs"):
            out["problem"] = facts["mac_problem"] or "The MAC address table was only partly read over SNMP."
        else:
            out["problem"] = ("The MAC address table couldn't be read over SNMP, so that column is empty. "
                              + facts.get("mac_problem", "")).strip()
    out["problem"] = _with_missing(out["problem"], facts, "docs")
    return out


# ---------------------------------------------------------------------------
# LLDP neighbors over SNMP
# ---------------------------------------------------------------------------
def lldp_switch(switch, creds, snmp_settings, facts=None):
    """What lldp.document() returns, from the facts: each port with what's plugged into it."""
    if facts is None:
        facts = read(switch, creds, snmp_settings)
    ports = []
    for name, info in facts.get("ports", {}).items():
        state = "up" if info.get("oper") == "up" else "disabled" if info.get("admin") == "down" else "down"
        ports.append({"port": name, "description": info.get("description", ""), "status": lldp.status_word(state),
                      "vlan": info.get("vlan", "")})
    by_key = {analyzer.match_key(p["port"]): p for p in ports}
    heard = {}
    for nb in facts.get("neighbors", []):
        key = analyzer.match_key(nb["local"])
        if key not in by_key:                    # a port the port list didn't show (a management port, say)
            by_key[key] = {"port": analyzer.short_port(nb["local"]), "description": "", "status": "", "vlan": ""}
            ports.append(by_key[key])
        heard.setdefault(key, []).append(nb)
    for p in ports:
        p["neighbors"] = [lldp._device(nb) for nb in lldp.merge(heard.get(analyzer.match_key(p["port"]), []))]
    ports.sort(key=lambda p: analyzer.port_key(p["port"]))
    hostname = facts.get("name", "") if not facts.get("problem") else ""
    snmp = facts.get("location", "")
    problem = facts.get("problem", "")
    if not problem:
        if not ports:
            problem = "Read over SNMP, but no ports came back."
        elif not facts.get("neighbors") and not facts.get("lldp_ok", True):
            problem = "LLDP (and CDP) gave nothing over SNMP. Is LLDP turned on (lldp run)?"
    if not facts.get("problem"):
        problem = _with_missing(problem, facts, "lldp")
    return {
        "name": hostname or switch.get("name") or switch["address"], "address": switch["address"],
        "type": switch["type"], "building": switch.get("building", ""), "location": switch.get("location") or snmp,
        "snmp_location": snmp, "hostname": hostname, "problem": problem, "ports": ports,
        "counts": lldp.counts(ports),
    }


# ---------------------------------------------------------------------------
# The network map over SNMP
# ---------------------------------------------------------------------------
def map_read(switch, creds, snmp_settings, facts=None):
    """(network.read_from_outputs's dict from the facts, "") or (None, why the switch couldn't be read)."""
    if facts is None:
        facts = read(switch, creds, snmp_settings)
    if facts.get("problem"):
        return None, facts["problem"]
    hardware = facts.get("hardware") or [{}]
    return {"hostname": facts.get("name", ""), "model": hardware[0].get("model", ""),
            "macs": {facts["chassis_mac"]} if facts.get("chassis_mac") else set(),
            "location": facts.get("location", ""),
            "neighbors": [nb for nb in facts.get("neighbors", []) if network.is_network_gear(nb)],
            "arp": {ip: mac for mac, ip in facts.get("arp", {}).items()},
            "sightings": [(m["mac"], str(m["vlan"]), m["port"]) for m in facts.get("macs", [])]}, ""
