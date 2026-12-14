"""
Access points: where every access point is plugged in (switch and port), to plan replacing them.

Each switch is read once over read-only SNMP (snmpread.read, the Device tracker's saved SNMP login; nothing is
logged into). An access point is found two ways, and each row says which:

  * "Announced itself": the switch heard it over LLDP (or CDP) and it said it's an access point. Its name, model
    and IP come with it. Aruba APs send LLDP, but a Cisco Catalyst only listens when LLDP is on (`lldp run`).
  * "MAC maker": the switch's MAC table has an address that starts with an access point maker's prefix (Aruba's,
    by default) on a port that doesn't lead to another switch. That finds the APs a switch didn't hear. The
    prefixes of the APs that announced themselves are added for the run, so a prefix missing from the list is
    still found when one AP of that kind announced itself.

A MAC address is seen on every switch between the AP and the core. The port that leads to another switch (it
announced itself, or it's on the switch list) is skipped, a port with more MAC addresses than the Device
tracker's busy limit is taken as an uplink, and of the ports left the one with the fewest MAC addresses wins.

A run is saved in data/aps/<date-time>/:
    data.json            what the page shows
    access-points.csv    one row per access point
    run.json             a summary for the list of runs

The web pages are templates/aps.html (run it) and templates/aps_view.html (look through a run).
"""

import csv
import io
import json
import re
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

import analyzer
import lldp
import network
import portdocs
import switches as sw

# Aruba Networks' and Aruba (a Hewlett Packard Enterprise company)'s MAC prefixes (IEEE OUIs). Not complete:
# check them against a few real AP MAC addresses (the label on an AP, or the controller's AP list), and add
# any that are missing on the Access points tab. The prefix of an AP that announces itself is added for the run.
DEFAULT_PREFIXES = [
    "000b86", "001a1e", "00246c", "04bd88", "186472", "204c03", "24dec6", "40e3d6", "6cf37f", "703a0e",
    "84d47e", "94b40f", "9c1c12", "aca31e", "b45d50", "d8c7c8", "f05c19", "20a6cd", "34fcb9", "3817c3",
    "484ae9", "883a30", "104f58", "54d7e3", "b83a5a",
]

ANNOUNCED = "announced"
BY_MAC = "mac"

COLUMNS = [
    ("Building", "building"), ("Switch", "switch"), ("Switch address", "address"), ("Location", "location"),
    ("Port", "port"), ("Port description", "description"), ("Port status", "status"), ("VLAN", "vlan"),
    ("Port speed", "speed"), ("PoE", "poe"), ("PoE class", "poe_class"), ("AP name", "name"), ("Model", "model"),
    ("AP MAC", "mac"), ("AP IP", "ip"), ("Found by", "found_by"), ("MACs on the port", "macs_on_port"),
    ("Check before replacing", "check"),
]

_POE_WORDS = {"delivering": "On", "searching": "Off", "disabled": "Turned off",
              "fault": "Fault", "otherFault": "Fault", "test": "Testing"}
_NO_POWER = {"searching": "nothing is drawing power", "disabled": "PoE is turned off on the port",
             "fault": "PoE fault", "otherFault": "PoE fault", "test": "PoE in test mode"}
_CLASS_WORDS = {"class0": "0 (up to 15.4 W)", "class1": "1 (up to 4 W)", "class2": "2 (up to 7 W)",
                "class3": "3 (up to 15.4 W)", "class4": "4 (PoE+, up to 30 W)"}


# ---------------------------------------------------------------------------
# MAC prefixes
# ---------------------------------------------------------------------------
def prefix_of(text):
    """'00:0B:86', '00-0b-86', '000b.86' or '000b86' (or a whole MAC address) -> '000b86'; anything else -> ''."""
    hexes = re.sub(r"[\s:.\-]", "", str(text or "")).lower()
    return hexes[:6] if re.fullmatch(r"[0-9a-f]{6}(?:[0-9a-f]{6})?", hexes) else ""


def parse_prefixes(text):
    """The prefixes typed on the page (one per line, or split by commas) -> (sorted unique prefixes, bad lines)."""
    good, bad = [], []
    for item in re.split(r"[,;\n]+", str(text or "")):
        item = item.split("#")[0].strip()
        if not item:
            continue
        p = prefix_of(item)
        if p and len(re.sub(r"[\s:.\-]", "", item)) == 6:
            if p not in good:
                good.append(p)
        else:
            bad.append(item)
    return sorted(good), bad


def shown_prefix(p):
    """'000b86' -> '00:0B:86'."""
    return ":".join(p[i:i + 2] for i in range(0, 6, 2)).upper()


def prefixes_from(settings):
    """The prefixes to use: the ones saved on the page, else the default list."""
    saved = settings.get("ap_prefixes") if isinstance(settings, dict) else None
    if isinstance(saved, list):
        return sorted({prefix_of(p) for p in saved} - {""})
    return list(DEFAULT_PREFIXES)


# ---------------------------------------------------------------------------
# Words for the page
# ---------------------------------------------------------------------------
def model_of(dev_model, platform=""):
    """Aruba APs say 'ArubaOS (MODEL: 515), Version 8.10': that's an AP-515."""
    for text in (dev_model, platform):
        m = re.search(r"\(MODEL:\s*([^)]+?)\s*\)", text or "")
        if m:
            value = m.group(1)
            return f"AP-{value}" if re.fullmatch(r"\d{3}[A-Za-z]*", value) else value
    return (dev_model or "").strip()


def speed_text(mbps):
    if not mbps:
        return ""
    if mbps >= 1000:
        gb = mbps / 1000
        return f"{gb:g} Gb"
    return f"{mbps} Mb"


def checks_for(port):
    """What to look at before an AP on this port is replaced: a slow port, no PoE from the switch."""
    out = []
    speed = port.get("speed")
    if speed and speed < 1000:
        out.append(f"Port runs at {speed_text(speed)} (new APs want 1 Gb or faster)")
    poe = port.get("poe") or ""
    if poe and poe != "delivering":
        why = _NO_POWER.get(poe, "PoE says " + poe)
        out.append(f"The switch isn't powering it ({why}): a power injector?")
    return out


# ---------------------------------------------------------------------------
# Finding the APs
# ---------------------------------------------------------------------------
def switch_read(switch, facts):
    """What find() needs from one switch's SNMP facts."""
    return {"address": switch["address"], "name": facts.get("name") or switch.get("name") or switch["address"],
            "type": switch.get("type", ""), "building": switch.get("building", ""),
            "location": switch.get("location") or facts.get("location", ""), "snmp_location": facts.get("location", ""),
            "hostname": facts.get("name", "") if not facts.get("problem") else "",
            "problem": facts.get("problem", ""), "ports": facts.get("ports", {}),
            "neighbors": facts.get("neighbors", []), "macs": facts.get("macs", []), "arp": facts.get("arp", {}),
            "lldp_ok": facts.get("lldp_ok", True), "macs_ok": facts.get("macs_ok", True),
            "mac_problem": facts.get("mac_problem", "")}


def _port_info(read, port):
    key = analyzer.match_key(port)
    for name, info in read["ports"].items():
        if analyzer.match_key(name) == key:
            return name, info
    return analyzer.short_port(port), {}


def _row(read, port, how, found_by, macs_here, name="", model="", mac="", ip=""):
    port_name, info = _port_info(read, port)
    state = "up" if info.get("oper") == "up" else "disabled" if info.get("admin") == "down" else \
        "down" if info.get("oper") else ""
    checks = checks_for(info)
    return {"building": read["building"], "switch": read["name"], "address": read["address"],
            "location": read["location"], "port": port_name, "description": info.get("description", ""),
            "status": lldp.status_word(state) if state else "", "vlan": info.get("vlan", ""),
            "speed": speed_text(info.get("speed")), "speed_mb": info.get("speed") or 0,
            "poe": _POE_WORDS.get(info.get("poe") or "", info.get("poe") or ""),
            "poe_class": _CLASS_WORDS.get(info.get("poe_class") or "", info.get("poe_class") or ""),
            "name": name, "model": model, "mac": mac, "ip": ip, "how": how, "found_by": found_by,
            "macs_on_port": macs_here, "check": "; ".join(checks), "checks": checks}


def find(reads, listed, prefixes, busy=40):
    """(access points, learned prefixes, notes). `reads` are switch_read()s, `listed` the switch list (to tell
    a port that leads to one of our switches), `prefixes` the MAC prefixes to look for, `busy` the busy limit."""
    addresses = {s["address"] for s in listed} | {r["address"] for r in reads}
    names = ({(s.get("name") or "").lower() for s in listed} | {r["name"].lower() for r in reads}) - {""}
    arp = {}
    for r in reads:
        arp.update(r["arp"])
    ok_reads = [r for r in reads if not r["problem"]]
    aps, passing, ap_ports, notes = [], set(), set(), []

    # ---- 1. the ones that said they're an access point ----
    for r in ok_reads:
        by_port = defaultdict(list)
        for nb in r["neighbors"]:
            by_port[nb["local"]].append(nb)
        for port, found in by_port.items():
            for nb in lldp.merge(found):
                dev = lldp._device(nb)
                ours = dev["ip"] in addresses or network.short_name(nb.get("name") or "").lower() in names
                where = (r["address"], analyzer.match_key(port))
                if nb["kind"] == "network" or ours:
                    passing.add(where)
                elif nb["kind"] == "ap":
                    ap_ports.add(where)
                    name = "" if dev["name"] in (dev["mac"], dev["ip"], "(no name)") else dev["name"]
                    aps.append(_row(r, port, ANNOUNCED, f"Announced itself ({dev['found_by']})", 0, name=name,
                                    model=model_of(dev["model"], nb.get("platform", "")), mac=dev["mac"],
                                    ip=dev["ip"] or arp.get(dev["mac"], "")))
        if not r["neighbors"] and not r["lldp_ok"]:
            notes.append(f"{r['name']} ({r['address']}): LLDP and CDP gave nothing, so its APs can only be found "
                         "by MAC address." + (" On a Catalyst, LLDP is off until `lldp run`."
                                              if r.get("type") == "cisco_ios" else ""))

    announced_macs = {a["mac"] for a in aps if a["mac"]}
    learned = sorted({prefix_of(m) for m in announced_macs} - set(prefixes) - {""})
    looking = set(prefixes) | set(learned)

    # ---- 2. MAC addresses from an AP maker, where they're plugged in ----
    places = defaultdict(list)
    busy_skipped = set()
    for r in ok_reads:
        per_port = Counter(m["port"] for m in r["macs"])
        for m in r["macs"]:
            mac, port = m.get("mac") or "", m["port"]
            where = (r["address"], analyzer.match_key(port))
            if prefix_of(mac) not in looking or mac in announced_macs or where in passing or where in ap_ports \
                    or analyzer.SKIP_PORTS.match(port):
                continue
            if per_port[port] > busy:
                busy_skipped.add(mac)
                continue
            if not any(p[0] is r and analyzer.match_key(p[1]) == where[1] for p in places[mac]):
                places[mac].append((r, port, per_port[port]))
    for mac, found in places.items():
        r, port, here = sorted(found, key=lambda p: (p[2], p[0]["name"].lower(), analyzer.port_key(p[1])))[0]
        aps.append(_row(r, port, BY_MAC, "MAC maker (" + shown_prefix(prefix_of(mac)) + ")", here, mac=mac,
                        ip=arp.get(mac, "")))
    left = busy_skipped - set(places)
    if left:
        notes.append(f"{len(left)} AP-maker MAC address{'' if len(left) == 1 else 'es'} only seen on busy ports "
                     f"(more than {busy} MAC addresses, so uplinks) weren't counted.")

    aps.sort(key=lambda a: (a["building"].lower(), a["switch"].lower(), analyzer.port_key(a["port"])))
    return aps, learned, notes


def summary(aps):
    by_building, by_model = Counter(), Counter()
    for a in aps:
        by_building[a["building"] or "(no building)"] += 1
        by_model[a["model"] or "Unknown (found by MAC)"] += 1
    return {"total": len(aps), "announced": sum(a["how"] == ANNOUNCED for a in aps),
            "by_mac": sum(a["how"] == BY_MAC for a in aps), "to_check": sum(bool(a["checks"]) for a in aps),
            "by_building": sorted(by_building.items(), key=lambda kv: (-kv[1], kv[0].lower())),
            "by_model": sorted(by_model.items(), key=lambda kv: (-kv[1], kv[0].lower()))}


# ---------------------------------------------------------------------------
# Runs
# ---------------------------------------------------------------------------
def page_data(reads, listed, prefixes, busy, scope, created=None):
    aps, learned, notes = find(reads, listed, prefixes, busy)
    failed = [{"address": r["address"], "name": r["name"], "problem": r["problem"]} for r in reads if r["problem"]]
    for r in reads:
        if not r["problem"] and (r["mac_problem"] or not r["macs_ok"]):
            notes.append(f"{r['name']} ({r['address']}): the MAC address table was only partly read, so APs there "
                         "that didn't announce themselves may be missing. " + r["mac_problem"])
    return {"created": (created or datetime.now()).strftime("%Y-%m-%d %H:%M"), "scope": scope, "aps": aps,
            "summary": summary(aps), "learned": [shown_prefix(p) for p in learned],
            "prefixes": [shown_prefix(p) for p in prefixes], "busy": busy, "notes": notes, "failed": failed,
            "read": len(reads) - len(failed)}


def csv_text(aps):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([c[0] for c in COLUMNS])
    for a in aps:
        writer.writerow([portdocs._cell(a.get(key, "")) for _, key in COLUMNS])
    return buf.getvalue()


def save_run(out_dir, data):
    """Write the page data, the CSV and a summary. Returns the run's folder."""
    folder = Path(out_dir) / datetime.now().strftime("%Y%m%d-%H%M%S")
    folder.mkdir(parents=True, exist_ok=True)
    with open(folder / "access-points.csv", "w", encoding="utf-8-sig", newline="") as f:   # BOM: Excel reads UTF-8
        f.write(csv_text(data["aps"]))
    (folder / "data.json").write_text(json.dumps(data), encoding="utf-8")
    s = data["summary"]
    run = {"created": data["created"], "scope": data["scope"], "switches": data["read"], "aps": s["total"],
           "announced": s["announced"], "by_mac": s["by_mac"], "to_check": s["to_check"], "failed": data["failed"]}
    (folder / "run.json").write_text(json.dumps(run, indent=2), encoding="utf-8")
    return folder


def list_runs(out_dir, limit=20):
    return portdocs.list_runs(out_dir, limit)


def run_folder(out_dir, run):
    return portdocs.run_folder(out_dir, run)


def load_data(folder):
    return json.loads((Path(folder) / "data.json").read_text(encoding="utf-8"))


def run_job(job, chosen, listed, snmp, settings, out_dir, debug_dir, scope_label, prefixes, busy, learn=None):
    """Read the chosen switches over SNMP (snmp = {"creds", "settings"}) and save where the APs are."""
    import snmpread
    job.state = "running"
    try:
        job.progress = {"done": 0, "total": len(chosen)}
        job.log("Reading over SNMP (no logins).")
        job.log(f"Looking for access points on {scope_label}...")
        reads = []

        def one(switch):
            if job.stop_requested.is_set():
                return None
            facts = snmpread.read(switch, snmp["creds"], snmp["settings"])
            read = switch_read(switch, facts)
            if facts.get("problem") or not debug_dir or (facts.get("lldp_ok", True) and facts.get("macs_ok", True)):
                return read
            read["debug_file"] = snmpread.save_debug(debug_dir, facts)
            return read

        with ThreadPoolExecutor(max_workers=int(settings.get("parallel", 10))) as pool:
            futures = [pool.submit(one, s) for s in chosen]
            for fut in as_completed(futures):
                read = fut.result()
                job.progress["done"] += 1
                if read is None:
                    continue
                kept = read.pop("debug_file", "")
                reads.append(read)
                where = read["address"] if read["name"] == read["address"] else f"{read['name']} ({read['address']})"
                if read["problem"]:
                    job.log(f"Couldn't read {where}: {read['problem']}", "error")
                else:
                    heard = sum(nb["kind"] == "ap" for nb in read["neighbors"])
                    job.log(f"{where}: {heard} AP announcement{'' if heard == 1 else 's'}, "
                            f"{len(read['macs'])} MAC addresses" + (f". Saved what it shared in {kept}" if kept else ""))
        if job.stop_requested.is_set():
            job.state = "stopped"
            job.log("Stopped. Nothing was saved.", "warn")
            return
        data = page_data(reads, listed, prefixes, busy, scope_label)
        for note in data["notes"]:
            job.log(note, "warn")
        folder = save_run(out_dir, data)
        job.report_file = folder
        analyzer.share_learned(job, learn, {r["address"]: {"name": r["hostname"], "location": r["snmp_location"]}
                                            for r in reads})
        s = data["summary"]
        job.log(f"Done. {s['total']} access point{'' if s['total'] == 1 else 's'} on {data['read']} switches: "
                f"{s['announced']} announced {'itself' if s['announced'] == 1 else 'themselves'}, "
                f"{s['by_mac']} found by MAC maker"
                + (f", {s['to_check']} to check before replacing" if s["to_check"] else "")
                + (f". {len(data['failed'])} switch(es) couldn't be read." if data["failed"] else "."), "done")
        job.state = "done"
    except Exception as exc:
        job.state = "failed"
        job.log(f"The run stopped with an error: {sw.friendly_error(exc)}", "error")


# ---------------------------------------------------------------------------
# A made-up building (/aps/demo), so the page can be seen without reading anything
# ---------------------------------------------------------------------------
def _demo_port(speed=1000, poe="delivering", poe_class="class4", vlan="120", description=""):
    return {"oper": "up", "admin": "up", "speed": speed, "poe": poe, "poe_class": poe_class, "vlan": vlan,
            "description": description}


def _demo_ap(local, name, model, mac, ip):
    return {"local": local, "source": "LLDP", "name": name, "chassis": mac, "port": "bond0",
            "ip": ip, "caps": "B, W", "platform": f"ArubaOS (MODEL: {model}), Version 8.10.0.9", "model": "",
            "kind": "ap"}


def demo_reads():
    uplink = {"local": "Te1/1/1", "source": "CDP", "name": "M-CORE", "chassis": "", "port": "Eth1/12",
              "ip": "10.0.0.1", "caps": "R, S", "platform": "cisco N9K-C93180YC-EX", "model": "", "kind": "network"}
    m1 = {"address": "10.0.40.11", "name": "M1-IDF", "type": "cisco_ios", "building": "M Building",
          "location": "M Building 1st floor closet", "snmp_location": "", "hostname": "M1-IDF", "problem": "",
          "ports": {"Gi1/0/1": _demo_port(description="AP M101"), "Gi1/0/2": _demo_port(description="AP M110"),
                    "Gi1/0/3": _demo_port(speed=100, poe_class="class3", description="AP M120 old run"),
                    "Gi1/0/4": _demo_port(description="AP hallway"),
                    "Te1/1/1": _demo_port(speed=10000, poe="", poe_class="", vlan="trunk")},
          "neighbors": [_demo_ap("Gi1/0/1", "M101-AP", "515", "20:4c:03:1a:2b:01", "10.0.120.21"),
                        _demo_ap("Gi1/0/2", "M110-AP", "325", "20:4c:03:1a:2b:02", "10.0.120.22"), uplink],
          "macs": [{"mac": "0024.6c11.2233", "vlan": 120, "port": "Gi1/0/3"},
                   {"mac": "94b4.0f44.5566", "vlan": 120, "port": "Gi1/0/4"},
                   {"mac": "94b4.0f44.5566", "vlan": 120, "port": "Te1/1/1"},
                   {"mac": "0050.5612.3456", "vlan": 120, "port": "Te1/1/1"}],
          "arp": {"94b4.0f44.5566": "10.0.120.40"}, "lldp_ok": True, "macs_ok": True, "mac_problem": ""}
    m2 = {"address": "10.0.40.12", "name": "M2-IDF", "type": "cisco_ios", "building": "M Building",
          "location": "M Building 2nd floor closet", "snmp_location": "", "hostname": "M2-IDF", "problem": "",
          "ports": {"Gi1/0/7": _demo_port(poe="searching", poe_class="", description="AP M210 (injector)"),
                    "Gi1/0/8": _demo_port(description="AP M220"),
                    "Te1/1/1": _demo_port(speed=10000, poe="", poe_class="", vlan="trunk")},
          "neighbors": [_demo_ap("Gi1/0/8", "M220-AP", "535", "20:4c:03:1a:2b:08", "10.0.120.28"), uplink],
          "macs": [{"mac": "0024.6c99.0001", "vlan": 120, "port": "Gi1/0/7"}],
          "arp": {}, "lldp_ok": True, "macs_ok": True, "mac_problem": ""}
    e4 = {"address": "10.0.44.10", "name": "10.0.44.10", "type": "dell_powerconnect", "building": "E Building",
          "location": "E Building 4th floor", "snmp_location": "", "hostname": "", "ports": {}, "neighbors": [],
          "macs": [], "arp": {}, "lldp_ok": False, "macs_ok": False, "mac_problem": "",
          "problem": "No answer from 10.0.44.10 over SNMP. Is this PC allowed in its SNMP access list?"}
    return [m1, m2, e4]


def run_demo():
    reads = demo_reads()
    data = page_data(reads, [{"address": r["address"], "name": r["name"]} for r in reads], DEFAULT_PREFIXES, 40,
                     "made-up sample building", created=datetime(2026, 12, 14, 10, 30))
    data["demo"] = True
    return data
