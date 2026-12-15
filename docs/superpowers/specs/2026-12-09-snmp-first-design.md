# SNMP first: read the switches without logging in

Date: 2026-12-09. Branch `snmp-first`, cut from `server-collector` (the server code isn't on `main` yet).

## Why

Central IT watches the campus network. A telnet/SSH login to every switch, one after another, looks like
someone sweeping the network: each login lands in the switch logs and in TACACS/RADIUS, and telnet sends
the password in plain text. Read-only SNMP is what LibreNMS and Observium already do every few minutes, so
it blends in. Jackie's call (2026-12-09): **everything that can be read over SNMP is read over SNMP**, first
on the server, then in the PC app.

## Goals

- The server's daily collections log in to no switch unless someone turns on config backup.
- Every PC tab that logs in today (Port Analyzer, Port documentation, LLDP neighbors, Network map, Stack
  topology) reads over SNMP by default.
- Reports, CSVs, pages and saved runs keep their look and columns. A field SNMP can't give is left empty
  and the page says why; it isn't made up.

## Non-goals

- New features. This changes *how* switches are read, not what the app shows.
- SNMP writes of any kind (the Cisco config-copy MIB needs a write: not allowed).
- Proving it on real gear. That's Jackie's first run at work, as with the Device tracker.

## Anti-goals (a failure even if it works)

- **Falling back to a login by itself.** When SNMP fails, the switch shows the problem. A login happens
  only when a person picks "Log in (CLI)" for that run, or turns on config backup on the server.
- A saved community string or SNMPv3 password anywhere but Windows Credential Manager.
- Slower than today by a lot: one SNMP read per switch per run, tables walked once and shared.

## Approaches (Jackie picked the first two parts; the reader design is Claude's call)

1. **One shared SNMP reader (chosen).** A new `snmpread.py` walks a switch once and returns plain
   "facts"; each feature turns the facts into the data it already builds. Vendor quirks live in one place.
2. A separate SNMP reader in each feature: less code up front, but five copies of the same quirks.
   Rejected.
3. Dress SNMP answers up as CLI text and reuse the parsers: fragile. Rejected.

Order (Jackie): **the server first, then the PC app.** CLI stays as a choice on the PC (Jackie: "Keep it,
SNMP default").

## How a port's last use is worked out over SNMP

Cisco's old `locIfLastIn/Out` counts milliseconds in a 32-bit number, so it tops out at about 24.8 days and
can't show six months idle. Not used. Instead, the same rule the app already uses for Nexus and Aruba:

- **Link up** -> Active now.
- **Down, `ifLastChange` > 0** -> it went down `(sysUpTime - ifLastChange)` ago: that's its last use.
- **Down, `ifLastChange` = 0** (down since the switch started) -> "never used since the switch started",
  with the switch's uptime as the window (Inactive only when the uptime reaches the months asked for).
- **Dell** (`ifLastChange` is unreliable there): down with zero traffic (`ifHCInOctets` and
  `ifHCOutOctets`) since it started -> never used since then; traffic -> Unsure, as today.
- **Uptime:** `sysUpTime` wraps after 497 days. Use `snmpEngineTime` (seconds) when the switch gives it,
  else `sysUpTime`. If `ifLastChange` is larger than `sysUpTime` (a wrap), the time is unknown -> Unsure.
- On the server, the daily status history ("seen up on day X") counts as use, the way Stack topology's
  history already does on the PC.

The `how` text names the source ("Went down 41 days ago (SNMP)").

## What the shared reader reads (`snmpread.read_facts(walk, switch)`)

All read-only GETBULK walks through the existing `snmpwalk.Session` / `tracker.snmp_walker`. Facts:

- **System:** `sysName`, `sysDescr`, `sysLocation` (fills the "SNMP location" column exactly as the CLI
  `read_location` does), uptime (above), `lldpLocChassisId` (the switch's own MAC, for the map).
- **Hardware:** ENTITY-MIB chassis rows: model, serial, software version. Stack members from
  CISCO-STACKWISE-MIB (number, role, state, stack-port status and neighbor) on Cisco; from ENTITY-MIB
  chassis rows elsewhere.
- **Ports** (front-panel only, same skip rules as `analyzer.SKIP_PORTS`), keyed by `ifName`: description
  (`ifAlias`), admin/oper status, speed (`ifHighSpeed`), duplex (EtherLike `dot3StatsDuplexStatus`),
  `ifLastChange`, HC octet counters, error/discard counters.
- **VLANs:** names (Cisco `vtpVlanName`, else Q-BRIDGE `dot1qVlanStaticName`); per port the access VLAN
  (Cisco `vmVlan`, else `dot1qPvid`), trunk or not (Cisco `vlanTrunkPortDynamicStatus`, else a port that
  is tagged in Q-BRIDGE egress lists), voice VLAN (Cisco `vmVoiceVlanId`), and on Q-BRIDGE switches the
  tagged VLANs from the egress / untagged port lists.
- **PoE:** POWER-ETHERNET-MIB port detection status and the budget/used power per member.
- **Neighbors, MAC table, ARP:** reuse `tracker.read_switch`'s code (it already returns the neighbor
  shape that `lldp.py` and `network.py` use). Move the shared parts so both call one function; the
  Device tracker's behaviour doesn't change.
- **Config change time (Cisco):** CISCO-CONFIG-MAN-MIB `ccmHistoryRunningLastChanged`, so the server
  can say "the configuration changed" without reading it.

Every walk that comes back empty is noted in `facts["missing"]`, so pages can say "this switch didn't
share X over SNMP" and the debug file can list it.

## Part 1: the server

- `status` and `macs`: unchanged.
- `inactive`: reads over SNMP (rule above) and uses the status history. Same report.
- `nightly` (the daily snapshot): reads over SNMP. Keeps `version.txt` (now `sysDescr` + ENTITY
  hardware), `vlans.json`, `neighbors.json`, `topology.json`, `portdocs.json`, `meta.json`. No
  `config.txt` any more; `meta.json` gains `config_changed` (Cisco).
- **New collection `config`** (config backup): the only one that logs in. Off by default, same once-a-day
  business-hours rule, default 12:30 on business days, its own limit (900 s). Writes
  `<day>/config/<switch>/config.txt` through `mask_secrets`. The Collections page says plainly that it
  logs in to every switch.
- `changes.py`: the config diff reads from the `config` folder; when config backup is off but
  `config_changed` moved, changes.md says "The configuration changed (turn on config backup to see
  what)".
- `check-access`: tests SNMP on every switch, and a login only when config backup is on.
- `set-logins`: asks for the CLI login only if config backup is on (or asked for).
- Old days on disk keep their `nightly/.../config.txt`; pages still show it for those days.

## Part 2: the PC app

- Each of the five tabs gets **"Read with: SNMP (default) / Log in (CLI)"** above the run button. With SNMP
  the username/password boxes are hidden. Flask decides from the request, never on its own.
- The SNMP login is the Device tracker's (its settings plus Credential Manager). If none is saved, the
  page says "Set up the SNMP login on the Device tracker tab first" and links there. Nothing new is
  stored.
- Per tab:
  - **Port Analyzer:** same Excel report from the facts.
  - **Port documentation:** same CSV columns; `tagged` and `power` filled where the switch gives them.
  - **LLDP neighbors:** same page/CSVs, from the shared neighbor code.
  - **Network map:** neighbors + identity (model from ENTITY-MIB, own MAC from LLDP) + ARP. Same map.
  - **Stack topology:** members, ports, VLANs, use, PoE and (Cisco) stack cables from SNMP. Port config
    blocks and "copy this port's config" need the config: the page says "Log in (CLI) to see port
    configs" and hides those buttons. Dell stack cabling isn't in SNMP: a note says so.
- The choice is remembered per tab in the user's settings (`data/`), defaulting to SNMP.

## Rules that still hold

Python 3.9; ES5 pages; `app.local_only` on every route; CSVs through `portdocs._cell`; names/locations
from switches only fill empty fields (`learn_from_switches`); never color alone; no secrets in files,
logs or URLs.

## Testing

- `tests/snmp_samples.py` gains tables for each vendor (Catalyst stack, Nexus, Dell, Aruba) covering every
  OID above, including a wrapped `sysUpTime`, `ifLastChange` = 0, and a switch that shares no VLAN MIB.
- Unit tests for `read_facts` and each feature's converter; the existing tests keep passing with CLI
  chosen; end-to-end runs of each tab and of the server collections over SNMP against the `snmpsim`
  simulator.
- Page screenshots, light and dark, of each tab's new "Read with" choice and the Stack topology note.

## Calls Claude made (Jackie to check)

- The inactive check's "seen up" history on the server comes from the saved `status` days; with `status`
  off there is no history and the check works from the switch alone (more Unsure, never wrong).
- Config backup's default time is 12:30, an hour after the snapshot, so two collections never overlap.
- In SNMP mode the switch list's Protocol column is ignored; the SNMP timeout and retries are the Device
  tracker's settings on the PC and `collect.SNMP` on the server.
- A switch that gives no ports over SNMP has its facts (no secrets) saved to the debug folder, like the
  CLI debug files today.

## Left to the builder

Exact OID constants and table column numbers; how the facts dict is laid out; splitting the work into
tasks (server first).
