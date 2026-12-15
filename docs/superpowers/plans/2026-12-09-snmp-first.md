# SNMP First Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Read the switches over read-only SNMP instead of telnet/SSH everywhere it's possible: the server's
collections first, then the five PC tabs (with "Log in (CLI)" kept as a per-run choice).

**Architecture:** A new `snmpread.py` walks a switch once into a plain `facts` dict and has one converter per
feature that turns facts into the exact data that feature builds today (analyzer port records, Port
documentation rows, LLDP `document()` data, network-map identity/neighbors, Stack topology page data). The
server's `nightly` and `inactive` collections call those converters; a new `config` collection is the only one
that logs in. On the PC, each feature's `run_job` takes `snmp=` and uses the SNMP reader when it's given.

**Tech Stack:** Python 3.9+, Flask, pysnmp 7 through `snmpwalk.Session` / `tracker.snmp_walker`, ES5 pages.

**Spec:** `docs/superpowers/specs/2026-12-09-snmp-first-design.md`

## Global Constraints

- Python 3.9: no `match`, no `X | Y` types; check every changed `.py` with `ast.parse(src, feature_version=(3, 9))`.
- SNMP is read-only: walks only (GETBULK through `snmpwalk.Session.walk`). Never a SET.
- **Never fall back to a login by itself.** SNMP failure -> the switch's `problem`. A login only when the
  request says `"read": "cli"` (PC) or the `config` collection runs (server).
- No secret in any file, log, page, URL or debug file. The SNMP login comes from `tracker.credentials(settings)`
  (PC) or `logins.snmp_creds(settings["snmp"])` (server).
- Reports, CSV columns, page data keys stay the same. A field SNMP can't give is `""` and a note says why.
- Last-use rule (spec, "How a port's last use is worked out"): up -> Active; down with `ifLastChange` > 0 ->
  last used `(uptime_ticks - ifLastChange)/100` s ago; `ifLastChange` = 0 -> never since start, window = uptime;
  Dell -> zero HC octets in and out = never since start, else Unsure; `ifLastChange` > `sysUpTime` -> unknown
  (Unsure). Uptime = `snmpEngineTime` seconds when given, else `sysUpTime`/100. `how` ends with `(SNMP)`.
- Server campus rule unchanged: each collection once a day, weekdays, inside `hours`. `config` defaults
  `{"on": False, "at": "12:30", "limit": 900}`.
- CSVs through `portdocs._cell`; ES5 in templates; new routes behind `app.local_only`; never color alone.
- Tests are plain scripts printing `ALL PASSED`. Run with `venv/Scripts/python.exe` (the repo's venv is `venv`).
- `.bat` files CRLF. Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. A switch that answers SNMP but shares no VLAN MIB (some Aruba/Dell): ports still listed, VLAN `""`, a
   `missing` note, no crash. (Test in Task 1.)
2. `sysUpTime` wrapped (switch up > 497 days, no `snmpEngineTime`): ports whose `ifLastChange` > uptime are
   Unsure, never "Inactive for a negative time". (Task 2.)
3. Wrong SNMP login / switch doesn't answer: every PC tab and server collection shows the SNMP problem for that
   switch and does **not** open a telnet/SSH session. (Tasks 2, 5, 7: a test whose CLI connect raises.)
4. The PC with no SNMP login saved: the run is refused with "Set up the SNMP login on the Device tracker tab
   first." and nothing starts. (Task 7.)
5. Old server days that have `nightly/<switch>/config.txt` and new days that have only `config/<switch>/config.txt`
   both diff correctly in `changes.py`; a config diff across the boundary uses whichever exists. (Task 6.)

---

## The `facts` dict (decided here; every task uses it)

```python
facts = {
    "address": str, "type": str,              # from the switch row
    "name": str,                               # sysName, shortened with network.short_name
    "descr": str,                              # sysDescr
    "location": str,                           # sysLocation
    "uptime_s": int | None,                    # snmpEngineTime, else sysUpTime // 100
    "uptime_ticks": int | None,                # raw sysUpTime (hundredths), for ifLastChange maths
    "chassis_mac": str,                        # lldpLocChassisId when it's a MAC, dotted (portdocs.mac_dotted)
    "hardware": [{"model": str, "serial": str, "version": str, "descr": str}],  # entPhysicalClass == 3, in index order
    "members": [{"number": int, "role": str, "state": str, "model": str,
                 "stack_ports": [{"status": str, "neighbor": str}]}],          # Cisco StackWise; else one per hardware row
    "ports": {short_name: {"ifindex": int, "description": str, "admin": "up"|"down", "oper": "up"|"down"|...,
                           "speed": int | None, "duplex": "Full"|"Half"|"", "last_change": int | None,  # ifLastChange ticks
                           "in_octets": int | None, "out_octets": int | None, "in_err": int | None,
                           "out_err": int | None, "vlan": str, "voice_vlan": str, "tagged": [str],
                           "poe": str}},       # vlan: "10" | "trunk" | "routed" | ""; poe: "" | "delivering" | "searching" | "fault" | ...
    "vlan_names": {"10": "Data"},
    "poe_budget": {member_number: {"total_w": int, "used_w": int}},
    "config_changed_s": int | None,            # Cisco: seconds since the running config last changed
    "neighbors": list, "macs": list, "arp": dict,   # exactly tracker.read_switch's
    "missing": [str],                          # plain sentences: "VLANs (no VLAN MIB answered)"
    "problem": str,
}
```

Ports: front-panel only. Skip a name matching `analyzer.SKIP_PORTS` or `lldp._PHYSICAL_SKIP`, or with no digit.

---

### Task 1: `snmpread.read_facts` and the sample switches

**Files:**
- Create: `snmpread.py`, `tests/test_snmpread.py`
- Modify: `tests/snmp_samples.py` (add `catalyst_stack()`, `nexus()`, `aruba()`; extend `dell()` and `cisco()` with
  the new tables; keep every existing table so `test_tracker.py` still passes)

**Interfaces:**
- Consumes: `tracker.read_switch(walk, switch)`, `tracker._text/_table/_mac_bytes`, `tracker.IF_NAME/IF_ALIAS/...`,
  `collect.IF_ADMIN/IF_OPER/IF_SPEED/...` (move these OID constants into `snmpread.py`; `server/collect.py`
  imports them from there).
- Produces: `snmpread.read_facts(walk, switch) -> facts`; `snmpread.read(switch, creds, snmp_settings) -> facts`
  (opens `snmpwalk.Session` with `timeout`/`retries` from `snmp_settings`, port from `PA_SNMP_PORT`, never raises:
  errors go to `problem`); `snmpread.save_debug(debug_dir, facts) -> str` (JSON, no creds).

OIDs (use exactly these):
`sysDescr 1.3.6.1.2.1.1.1`, `sysUpTime 1.3.6.1.2.1.1.3`, `sysLocation 1.3.6.1.2.1.1.6`, `snmpEngineTime 1.3.6.1.6.3.10.2.1.3`,
`lldpLocChassisId 1.0.8802.1.1.2.1.3.2`, `ifLastChange 1.3.6.1.2.1.2.2.1.9`, `ifHCInOctets 1.3.6.1.2.1.31.1.1.1.6`,
`ifHCOutOctets 1.3.6.1.2.1.31.1.1.1.10`, `dot3StatsDuplexStatus 1.3.6.1.2.1.10.7.2.1.19` (2 half, 3 full),
`entPhysicalTable 1.3.6.1.2.1.47.1.1.1.1` (.2 descr, .5 class, .10 software, .11 serial, .13 model),
`cswSwitchInfoTable 1.3.6.1.4.1.9.9.500.1.2.1.1` (.1 number, .3 role, .6 state; index = entPhysicalIndex),
`cswStackPortInfoTable 1.3.6.1.4.1.9.9.500.1.2.2.1` (.1 oper status, .2 neighbor ifIndex; index = ifIndex),
`vtpVlanName 1.3.6.1.4.1.9.9.46.1.3.1.1.4`, `vlanTrunkPortDynamicStatus 1.3.6.1.4.1.9.9.46.1.6.1.1.14` (1 = trunking),
`vmVoiceVlanId 1.3.6.1.4.1.9.9.68.1.5.1.1.1` (4096 = none), `dot1qVlanStaticName 1.3.6.1.2.1.17.7.1.4.3.1.1`,
`dot1qVlanCurrentEgressPorts 1.3.6.1.2.1.17.7.1.4.2.1.4`, `dot1qVlanCurrentUntaggedPorts 1.3.6.1.2.1.17.7.1.4.2.1.5`
(port bitmaps over bridge ports, MSB first), `pethPsePortDetectionStatus 1.3.6.1.2.1.105.1.1.1.6`
(1 disabled, 2 searching, 3 delivering, 4 fault, 5 test, 6 otherFault; index (group, port) — map group = member,
port = the member's port number), `pethMainPsePower 1.3.6.1.2.1.105.1.3.1.1.2`, `pethMainPseConsumptionPower .4`,
`ccmHistoryRunningLastChanged 1.3.6.1.4.1.9.9.43.1.1.1` (ticks; seconds ago = (sysUpTime - it)/100).
Q-BRIDGE trunk rule: a port tagged (in egress, not in untagged) on any VLAN is `"trunk"` with those VLANs in `tagged`;
otherwise its PVID. Cisco: `vlanTrunkPortDynamicStatus == 1` -> `"trunk"`, else `vmVlan`; `voice_vlan` from
`vmVoiceVlanId` unless 4096/0.

- [ ] **Step 1: Write the failing tests** in `tests/test_snmpread.py` (same `check(label, cond)` style as
  `tests/test_tracker.py`):
  - `catalyst_stack()` facts: `name == "C449_2960S"`, two `members` numbered 1 and 2 with `role` `"master"`/`"member"`,
    `ports["Gi1/0/1"]["vlan"] == "10"`, `["voice_vlan"] == "40"`, `ports["Gi1/1/1"]["vlan"] == "trunk"`,
    `ports["Gi1/0/1"]["duplex"] == "Full"`, `ports["Gi1/0/1"]["poe"] == "delivering"`, `vlan_names["10"]`,
    `location` = the sample's sysLocation, `uptime_s` from `snmpEngineTime`, `config_changed_s` a number,
    `neighbors` equal to `tracker.read_switch(...)["neighbors"]`, no `Vl10` in `ports`.
  - `dell()` facts: VLAN from Q-BRIDGE PVID, a tagged port is `"trunk"` with `tagged == ["20", "30"]`.
  - A switch with no VLAN tables (`aruba()` built without them): every port's `vlan == ""`, `missing` names VLANs.
  - A walk that raises `snmpwalk.SnmpError` on the first OID: `snmpread.read` returns `problem` set, `ports == {}`.
- [ ] **Step 2: Run** `venv/Scripts/python.exe tests/test_snmpread.py` — Expected: fails, `No module named 'snmpread'`.
- [ ] **Step 3: Implement** `read_facts`, `read`, `save_debug` in `snmpread.py`; move the OID constants out of
  `server/collect.py` (it imports them back).
- [ ] **Step 4: Run** `tests/test_snmpread.py`, `tests/test_tracker.py`, `tests/test_server.py` — Expected: `ALL PASSED` each.
- [ ] **Step 5: Commit** `snmpread: one SNMP read of a switch into plain facts`.

### Task 2: Port Analyzer over SNMP (`snmpread.check_switch`)

**Files:** Modify `snmpread.py`, `tests/test_snmpread.py`

**Interfaces:**
- Consumes: `facts`; `analyzer.new_port`, `analyzer.classify`, `analyzer.port_key`, `analyzer.DAYS_PER_MONTH`.
- Produces: `snmpread.analyzer_ports(facts, seen_up=None, now=None) -> [port records]` (the `analyzer.new_port`
  shape, before `classify`); `snmpread.check_switch(switch, creds, months, snmp_settings, debug_dir=None, seen_up=None,
  facts=None) -> info` — exactly `analyzer.check_switch`'s dict (same keys), `hostname` = `facts["name"]`,
  `snmp_location` = `facts["location"]`, `protocol` = `"snmp"`. `seen_up`: `{port: datetime last seen up}`; a
  later date than the SNMP answer wins.

- [ ] **Step 1: Failing tests:** up port -> ACTIVE; down with `last_change` 1000 ticks and uptime 100 days of
  ticks -> `last_used_days` ≈ 100 - 0.0001 and `how` ends `(SNMP)`; `last_change == 0` -> `never` with
  `window_days` = uptime days; Dell down port with zero octets -> `never`, with traffic -> UNSURE; `last_change`
  greater than `uptime_ticks` -> UNSURE ("couldn't tell"); `seen_up` 3 days ago beats an SNMP answer of 200 days;
  a facts `problem` -> info `problem` and `ports == []`; months=6 and uptime 60 days with `last_change == 0` -> UNSURE.
- [ ] **Step 2: Run** — Expected: fails, `analyzer_ports` missing.
- [ ] **Step 3: Implement** both functions.
- [ ] **Step 4: Run** `tests/test_snmpread.py` — Expected: `ALL PASSED`.
- [ ] **Step 5: Commit** `snmpread: the Port Analyzer's check over SNMP`.

### Task 3: Port documentation, LLDP neighbors and network map converters

**Files:** Modify `snmpread.py`, `network.py`, `tests/test_snmpread.py`, `tests/test_network.py`

**Interfaces:**
- Consumes: `facts`, `check_switch` (Task 2), `portdocs.rows_from_check` row keys, `portdocs.mac_columns`,
  `lldp.merge/_device/counts/kind_of`, `network.is_network_gear`.
- Produces:
  - `snmpread.document_switch(switch, creds, months, snmp_settings, now=None, facts=None) -> {"name","rows","problem","macs","hostname","snmp_location"}`
    (same as `portdocs.document_switch`). Rows have every `rows_from_check` key; `speed` (e.g. `"1000"`),
    `duplex`, `tagged` (`"40 Voice"` for a voice VLAN, trunk VLANs joined `", "`), `power` (`"delivering"` ->
    `"Yes"`, else `""`), MACs from `facts["macs"]`.
  - `snmpread.lldp_switch(switch, creds, snmp_settings, facts=None) -> data` — same keys as `lldp.document()`.
  - `network.read_from_outputs(outputs, vendor) -> {"hostname","model","macs","location","neighbors"}` (wraps
    today's `switch_identity` + `neighbors_from`), and `snmpread.map_read(switch, creds, snmp_settings, facts=None)`
    returning the same dict (model = first `hardware` model; macs = `{chassis_mac}`; neighbors filtered by
    `network.is_network_gear`). `network.build_map` and `network.run_job` use `res["read"]` (this dict) instead of
    `res["outputs"]`; `res["outputs"]` stays for debug files only.
- [ ] **Step 1: Failing tests:** document rows for `catalyst_stack()` have the 21 CSV keys, `tagged == "40 Voice"` on
  Gi1/0/1, `mac_count` matches the sample's MACs on that port; `lldp_switch` puts the CDP phone on Gi1/0/1 with kind
  `phone`; `map_read` on the catalyst gives its uplink neighbor and `model` from ENTITY; `test_network.py`'s
  existing `build_map` tests pass after switching to `read`.
- [ ] **Step 2: Run** — Expected: fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `test_snmpread.py`, `test_network.py`, `test_lldp.py`, `test_portdocs.py` — `ALL PASSED`.
- [ ] **Step 5: Commit** `snmpread: Port documentation, LLDP and map data over SNMP`.

### Task 4: Stack topology over SNMP

**Files:** Modify `topology.py`, `tests/test_topology.py`

**Interfaces:**
- Consumes: `facts`, `topology.evaluate_port`, `update_coverage`, `_touch_history`, `_vlan_legend`, `_port_count`,
  `port_position`, `_front_panel`, `basic_profile`, `port_copies`.
- Produces: `topology.build_stack_snmp(facts, host, months=6, history=None, now=None, where="") -> (data, history)`
  with every key `build_stack` returns; `has_config = False`; `data["read"] = "snmp"`; `links` from Cisco
  `stack_ports` (empty for Dell, with warning "Dell stack cables aren't shared over SNMP. Log in (CLI) to see
  them."); per-member `poe` from `poe_budget`; ports have no `config`/`copy` (page hides them when
  `data["read"] == "snmp"` and shows "Log in (CLI) to see port configs."). `topology.run_topology_snmp(address,
  vendor, creds, snmp_settings, months, data_dir, where) -> (data, history, path)` saves like `run_topology`.
- [ ] **Step 1: Failing tests:** `catalyst_stack()` -> 2 members, 48 port slots each, Gi1/0/1 VLAN "10" active,
  a broken stack port gives the "Stack ring is broken" warning, the summary counts add up, the rendered page HTML
  contains "Log in (CLI) to see port configs." and no copy buttons; `dell()` -> the Dell warning; history saved and
  reused (second run counts as a run).
- [ ] **Step 2: Run** `tests/test_topology.py` — fails.
- [ ] **Step 3: Implement** (+ the `templates/topology.html` condition).
- [ ] **Step 4: Run** `tests/test_topology.py` — `ALL PASSED`.
- [ ] **Step 5: Commit** `Stack topology over SNMP`.

### Task 5: Server collections over SNMP, and the `config` collection

**Files:** Modify `server/store.py` (`DEFAULTS["config"]`, `COLLECTIONS`), `server/collect.py`, `server/tasks.py`
(nothing but the new name, if it lists collections), `tests/test_server.py`

**Interfaces:**
- Consumes: `snmpread.read`, `check_switch`, `document_switch`, `lldp_switch`-neighbors, `topology.build_stack_snmp`.
- Produces:
  - `collect.SNMP_COLLECTIONS = ("status", "macs", "nightly", "inactive")`; `collect.config(switch, login, settings)`
    returns `{"config": text, "hostname": str}` (one CLI session: `show running-config`); saved as
    `<day>/config/<switch_dir_name>/config.txt` through `mask_secrets`.
  - `collect.nightly(switch, creds, settings)` from one `snmpread.read`: `version` text = `descr` + one line per
    hardware row (`model serial version`), `vlans`, `neighbors`, `topology` (`build_stack_snmp` for `topology.VENDORS`,
    else `None`), `portdocs` (rows), `uptime_seconds`, `members` (`{"<n>": {"model","uptime_seconds"}}`),
    `config_changed_s`, `hostname`. `_save_nightly` stops writing `config.txt` and adds `config_changed_s` to meta.
  - `collect.seen_up(root, address, since) -> {port: datetime}` from the saved `status.jsonl` days (`oper == "up"`).
  - `collect.inactive(switch, creds, settings)` = `snmpread.check_switch(..., seen_up=seen_up(root, address,
    now - months))`. The reader needs `root`: pass it through `settings["_root"]` set in `run()` (not saved).
- [ ] **Step 1: Failing tests:** defaults have `config` off at 12:30 limit 900; a `nightly` run against
  `snmp_samples` walkers writes `topology.json`, `portdocs.json`, `vlans.json`, `neighbors.json`, `meta.json` with
  `config_changed_s`, and no `config.txt`; `inactive` marks a port seen up in yesterday's `status.jsonl` Active;
  a `config` run writes the masked config under `config/`; a reader whose CLI connect raises is never called by
  `nightly`/`inactive` (patch `switches.connect` to raise and check both still succeed).
- [ ] **Step 2: Run** `tests/test_server.py` — fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `tests/test_server.py` — `ALL PASSED`.
- [ ] **Step 5: Commit** `Server: snapshot and inactive check over SNMP; config backup is its own collection`.

### Task 6: Server changes, logins, pages and docs

**Files:** Modify `server/changes.py`, `server/logins.py`, `server/__main__.py` (`check-access`, `set-logins`),
`server/web.py` + `server/templates/collections.html`, `switch.html`, `compare.html`, `README.md` (Server section),
`CLAUDE.md` (Server collector bullets), `tests/test_server.py`

**Interfaces:**
- `changes._config_file(root, day, address) -> Path | None`: `<day>/config/<dir>/config.txt`, else the old
  `<day>/nightly/<dir>/config.txt`. `_config_diff` uses it. When neither day has a config and `config_changed_s` says
  the change happened after the previous snapshot, the report says `The configuration changed (turn on config backup
  to see what).`
- `check-access`: SNMP on every switch; a CLI login test only when `collections.config.on`.
- `set-logins`: asks for the CLI login only when `config` is on or `--cli` is given.
- Collections page: the `config` row says "Logs in to every switch (telnet/SSH) to copy its configuration." in words,
  not only color.
- [ ] **Step 1: Failing tests:** diff across an old-layout day and a new-layout day finds the added line; the
  "configuration changed" sentence appears when only `config_changed_s` moved; `check-access` with `config` off
  never calls the CLI tester; the Collections page HTML contains the logs-in sentence.
- [ ] **Step 2: Run** — fails. **Step 3: Implement** + README/CLAUDE.md. **Step 4: Run** `tests/test_server.py` —
  `ALL PASSED`; screenshot `/collections` light and dark (`python -m server web --dev`, `PA_PORT=5077`).
- [ ] **Step 5: Commit** `Server: config diffs, logins and pages for SNMP first`.

### Task 7: PC app — "Read with: SNMP / Log in (CLI)" on five tabs

**Files:** Modify `app.py`, `analyzer.py`, `portdocs.py`, `lldp.py`, `network.py`, `topology.py` (`run_job`s take
`snmp=None`), `templates/index.html`, `docs.html`, `lldp.html`, `network.html`, `topology_form.html` (whatever each
tab's form template is), `static/app.css` if needed, `README.md`, tests `test_end_to_end.py`, `test_portdocs.py`,
`test_lldp.py`, `test_network.py`, `test_topology.py`

**Interfaces:**
- Each request payload carries `"read": "snmp" | "cli"` (missing -> `"snmp"`). `app._snmp_for_run(payload) ->
  (snmp or None, problems)`: for `"snmp"`, `{"creds": tracker.credentials(tracker settings), "settings": tracker
  settings}`; problems `["Set up the SNMP login on the Device tracker tab first."]` when `tracker.missing_login`
  says so. `"cli"` -> today's login checks.
- `run_job(..., snmp=None)` in `analyzer`, `portdocs`, `lldp`, `network`: when `snmp` is given, read each switch with
  the Task 2/3 functions (import `snmpread` inside the function), ignore `logins`; job log says
  "Reading over SNMP (no logins)." first.
- `/api/test-switch` and `/api/topology` follow the same choice; `/api/topology/cable-test` always logs in (it's an
  action) and its button says so.
- The choice is saved per tab in `settings.json` as `read_with: {"analyzer": "snmp", ...}` and pre-selected next time.
- Pages: a two-option radio "Read with: SNMP (no login) / Log in (CLI)" above the run button; the login fields show
  only for CLI.
- [ ] **Step 1: Failing tests** (end-to-end with the snmpsim simulator or patched `snmpread.read`): each of the 4
  jobs with `snmp` produces its normal report/CSV/page from `snmp_samples`; with no SNMP login saved, each POST
  returns 400 with the Device tracker sentence; `switches.connect` patched to raise -> an SNMP run still succeeds
  (proves no login); `"read": "cli"` still runs today's path against `mock_switch.py`.
- [ ] **Step 2: Run** — fail. **Step 3: Implement** pages and routes; README "Read with" section per tab.
- [ ] **Step 4: Run all eight test scripts plus `tests/test_snmpread.py`** — `ALL PASSED` each; screenshots of
  each tab's form, light and dark.
- [ ] **Step 5: Commit** `PC app: read over SNMP by default, log in only when picked`.

### Task 8: Finish

- [ ] Add `tests/test_snmpread.py` to CLAUDE.md's test list; add "SNMP reading of every tab" to "Not yet proven on
  real equipment"; History line stays for the merge.
- [ ] Run every test script; `ast.parse(feature_version=(3, 9))` on every changed `.py`.
- [ ] Commit, push `snmp-first`, give the PR link
  `https://github.com/JWu-Online/cisco-port-analyzer/pull/new/snmp-first` (base: `server-collector` until that merges).
