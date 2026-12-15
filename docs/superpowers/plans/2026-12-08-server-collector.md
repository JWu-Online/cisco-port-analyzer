# Server Collector Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A background collector for the department's Windows Server VM that reads every switch on a schedule, saves dated folders plus nightly "what changed", and a small IIS-hosted site to browse the record and turn collections on/off.

**Architecture:** A new `server/` package in this repo. `python -m server <command>` is the one entry point: Task Scheduler runs `python -m server collect <name>`, setup and admins run the other commands. Collectors call the existing readers (`topology`, `portdocs`, `lldp`, `tracker`, `analyzer`, `switches`) so the record matches the PC app. A Flask app (`server/web.py`) is served by IIS through HttpPlatformHandler + waitress with Windows Authentication. The PC app is not changed.

**Tech Stack:** Python 3.9+, Flask, waitress, netmiko, pysnmp 7, keyring (all already in `requirements.txt`) plus `pywin32` (Windows only, for the signed-in user's name); PowerShell for setup; plain-script tests (`check(label, condition)`, ends with `ALL PASSED`).

**Spec:** `docs/superpowers/specs/2026-12-08-server-collector-design.md`

## Global Constraints

- Python 3.9 floor: no `match`, no `X | Y` types, no `Path.write_text(newline=)`; check new files with `ast.parse(src, feature_version=(3, 9))`.
- Windows first: paths with spaces; subprocesses get `creationflags=0x08000000`; `.bat` files CRLF.
- Read-only: SNMP GETBULK only; CLI runs `show` commands only.
- No secret in any file, folder, page, log, URL or response. Logins live only in Windows Credential Manager, keyring service `"Port Analyzer server"`, names `cli_username`, `cli_password`, `cli_secret`, `snmp_community`, `snmp_auth_password`, `snmp_priv_password`.
- One CLI login for telnet and SSH (`switches.Login`); one SNMP login (same shape as `tracker.credentials`).
- Server data: `data\server\` (settings.json, switches.csv, installed.json); log root from settings, default `D:\PortAnalyzerLogs`.
- Switch identity = address; folder names are the address with `:` → `_`; the name is display only.
- Collections and defaults: `status` every 5 min, `macs` every 60 min, `nightly` daily 02:00, `inactive` weekly Sunday 03:00. Parallelism default 8; per-switch time limit default 120 s (CLI), 30 s (SNMP).
- Keep `status` and `macs` 90 days; keep everything else for good.
- Text/JSON only, UTF-8; CSVs UTF-8 with BOM through `portdocs._cell`.
- The PC app's existing tests must pass unchanged.

## Review Focus

- **A request for `/switch/..%5C..%5Cdata` or a date like `../../x`** → 404, never a file outside the log root. Test: Task 6 `safe paths`.
- **One switch hangs past its time limit** → the run still finishes for the others and records that switch as `failed: timed out`. Test: Task 3 `slow switch`.
- **The nightly is run twice in one day** (manual re-run) → the second overwrites that day's snapshot for each switch; "changes" still compare against the latest snapshot from an earlier day. Test: Task 4 `same-day re-run`.
- **A switch unreachable for several nights** → `changes.md` says "unreachable since <first failed date>" and the next good night compares with the last good snapshot, not an empty one. Test: Task 4 `unreachable streak`.
- **Secrets in configs in every vendor's syntax** → masked before saving. Test: Task 1 `mask secrets` (Cisco `username … secret 9 …`, `enable secret`, `snmp-server community`, `snmp-server user`, `key 7 …`, `tacacs/radius key`, Dell `password … encrypted`, Aruba `secret`/`password`).

---

### Task 1: Server storage — settings, switch list, folders, run log, locks, masking, pruning

**Files:**
- Create: `server/__init__.py`, `server/store.py`
- Test: `tests/test_server.py` (new; sets `PA_DATA_DIR` to a temp dir and a temp log root, like `tests/test_tracker.py`)

**Interfaces:**
- Produces:
  - `COLLECTIONS = ("status", "macs", "nightly", "inactive")`; `DEFAULTS = {"status": {"on": False, "every": 5}, "macs": {"on": False, "every": 60}, "nightly": {"on": False, "at": "02:00"}, "inactive": {"on": False, "at": "03:00", "day": "SUN", "months": 6}}` (all off until setup/the page turns them on).
  - `class Store(data_dir: Path)`: `.settings() -> dict` (defaults merged; keys `log_root`, `parallel`, `cli_timeout`, `snmp_timeout`, `collections`, `snmp` = non-secret SNMP fields as in `tracker` settings); `.save_settings(d)`; `.switches() -> list[dict]` (fields = `app.SWITCH_FIELDS`); `.save_switches(rows)`; `.import_switches(csv_path) -> int`; `.log_root() -> Path`.
  - `day_dir(root: Path, when: datetime) -> Path` → `root / "YYYY-MM-DD"`; `switch_dir_name(address: str) -> str`.
  - `append_jsonl(path: Path, record: dict) -> None` (creates parents; one line; UTF-8).
  - `record_run(root, collection, started, ended, results: list[dict], note="") -> dict` → appends to `day_dir(root, started)/runs.jsonl` `{"collection","started","ended","seconds","ok","failed","skipped","switches":[{"address","name","status":"ok|failed|skipped","why"}],"note"}`.
  - `log_setting_change(root, user, what: str, old, new, when)` → `root/settings-log.jsonl`.
  - `run_lock(data_dir, collection) -> contextmanager yielding bool` (True = got it; False = a previous run of this collection is still going). Lock = exclusive-create of `data/server/locks/<collection>.lock` holding the PID; a lock whose PID isn't running is taken over.
  - `mask_secrets(config_text: str) -> str` (replaces the secret part with `<removed>`).
  - `prune(root, now, keep_days=90) -> list[str]` (deletes `<day>/status` and `<day>/macs` older than 90 days; never `nightly`, `inactive`, `runs.jsonl`, `settings-log.jsonl`).

- [ ] **Step 1: Write the failing tests** in `tests/test_server.py`, function `storage()`:

```python
    ok &= check("defaults: every collection off, intervals from the design",
                st.settings()["collections"]["status"] == {"on": False, "every": 5}
                and st.settings()["collections"]["nightly"]["at"] == "02:00")
    ok &= check("switch folder name is the address", switch_dir_name("10.0.5.1") == "10.0.5.1"
                and switch_dir_name("10.0.5.1:2323") == "10.0.5.1_2323")
    ok &= check("run log line", json.loads((root / "2026-12-08" / "runs.jsonl").read_text("utf-8").splitlines()[-1])
                ["failed"] == 1)
    with run_lock(data_dir, "status") as got1:
        with run_lock(data_dir, "status") as got2:
            ok &= check("a run never overlaps itself", got1 and not got2)
    ok &= check("a lock left by a dead process is taken over", ...)   # write a lock with PID 999999, expect True
    cfg = ("username netops privilege 15 secret 9 $9$abc\nenable secret 5 $1$xyz\nsnmp-server community s3cr3t RO\n"
           "snmp-server user mon grp v3 auth sha AuthPass priv aes 128 PrivPass\ntacacs-server key 7 0822455D\n"
           " key 7 1234ABCD\nusername admin password 0 plain encrypted\nradius-server key mykey\n")
    m = mask_secrets(cfg)
    ok &= check("mask secrets", not any(s in m for s in ("$9$abc", "$1$xyz", "s3cr3t", "AuthPass", "PrivPass",
                                                          "0822455D", "1234ABCD", "plain", "mykey"))
                and "username netops privilege 15 secret <removed>" in m)
    ok &= check("prune keeps nightly, removes old status/macs", ...)   # 100-day-old day: status/macs gone, nightly kept
```

- [ ] **Step 2: Run** `python tests/test_server.py` → Expected: fails (ImportError on `server.store`).
- [ ] **Step 3: Implement** `server/store.py` per Interfaces. Settings and switches are written atomically (temp file + `os.replace`).
- [ ] **Step 4: Run** `python tests/test_server.py` → Expected: `ALL PASSED`.
- [ ] **Step 5: Commit** `git add server tests/test_server.py && git commit -m "Server: storage, run log, locks, secret masking, pruning"`

### Task 2: Saved logins on the server

**Files:**
- Create: `server/logins.py`
- Test: `tests/test_server.py` (function `logins()`; use an in-memory keyring backend: `keyring.set_keyring(FakeKeyring())` defined in the test)

**Interfaces:**
- Produces:
  - `SERVICE = "Port Analyzer server"`; `NAMES = ("cli_username", "cli_password", "cli_secret", "snmp_community", "snmp_auth_password", "snmp_priv_password")`.
  - `saved() -> dict[str, bool]` (never values); `save(name, value)`; `forget_all()`.
  - `cli_login() -> switches.Login` (blank secret = password, as today).
  - `snmp_creds(settings: dict) -> dict` (same keys as `tracker.credentials` returns: `version, username, auth_protocol, priv_protocol, community, auth_password, priv_password`).
  - `prompt_and_save(input_fn=input, getpass_fn=getpass.getpass) -> list[str]` (asks for each; Enter keeps the saved one; returns names changed).

- [ ] **Step 1: Write the failing tests**

```python
    save("cli_username", "netops"); save("cli_password", "pw")
    ok &= check("saved says which, never the values", saved()["cli_password"] is True
                and "pw" not in json.dumps(saved()))
    ok &= check("blank enable secret = the password", cli_login().secret in ("", "pw"))
    ok &= check("SNMP creds in tracker's shape", set(snmp_creds(st.settings()["snmp"])) ==
                {"version", "username", "auth_protocol", "priv_protocol", "community", "auth_password", "priv_password"})
```

- [ ] **Step 2: Run** → Expected: FAIL (no `server.logins`).
- [ ] **Step 3: Implement** `server/logins.py`.
- [ ] **Step 4: Run** → `ALL PASSED`.
- [ ] **Step 5: Commit** `"Server: saved switch logins in Credential Manager"`

### Task 3: The four collections

**Files:**
- Create: `server/collect.py`
- Test: `tests/test_server.py` (function `collections()`; readers injected, no real switches; plus one end-to-end run against `tests/mock_switch.py` for `nightly`)

**Interfaces:**
- Consumes: Task 1 `Store`, `day_dir`, `switch_dir_name`, `append_jsonl`, `record_run`, `run_lock`, `mask_secrets`, `prune`; Task 2 `cli_login`, `snmp_creds`.
- Produces:
  - `run(collection: str, store: Store, now: datetime = None, readers: dict = None) -> dict` → the `record_run` record; returns `{"skipped_overlap": True, ...}` (and records it) when `run_lock` says no. Off collections exit with note `"turned off"` without reading switches (so a stale task does nothing).
  - `for_each_switch(switches, fn, parallel: int, time_limit: float) -> list[dict]` (thread pool; each result `{"address","name","status","why","data"}`; a switch past `time_limit` → `status "failed", why "timed out after N s"`; its thread is abandoned, the run continues).
  - Default readers (`readers` keys override them in tests):
    - `status(switch, creds, settings) -> dict`: SNMP via `snmpwalk.Session` — `sysUpTime`, IF-MIB `ifName`, `ifAdminStatus`, `ifOperStatus`, `ifHighSpeed`, `ifInErrors`, `ifOutErrors`, `ifInDiscards`, `ifOutDiscards`; Cisco CPU (`cpmCPUTotal5minRev`) when it answers. Saved as one line per switch in `<day>/status/status.jsonl` with `{"time","address","name","uptime","cpu","ports":{port:{admin,oper,speed,in_err,out_err,in_disc,out_disc}}}`.
    - `macs(switch, creds, settings) -> dict`: `tracker.scan_switch`; saved to `<day>/macs/<HHMM>/<address>.json`.
    - `nightly(switch, login, settings) -> dict`: `topology.collect_outputs` with `extra` = `{"config": "show running-config"}` + portdocs MAC/policy commands, for vendors in `topology.VENDORS`; for `cisco_nxos`/`aruba_mas` a CLI session running `show running-config`, `show version` and `lldp.collect`. Writes `<day>/nightly/<address>/config.txt` (masked), `version.txt`, `topology.json` (`build_stack`/`build_dell_stack` result where supported), `vlans.json`, `portdocs.json` (`portdocs.rows_from_stack`), `neighbors.json` (`lldp.neighbors_from`), `meta.json` (`{"address","name","type","when","uptime"}`). Then runs Task 4's `write_changes` and `prune`.
    - `inactive(switch, login, settings) -> dict`: `analyzer.check_switch(switch, login, months)`; saved to `<day>/inactive/<address>.json`.
  - After a run, names read from switches fill empty `name` fields in the server switch list (like `analyzer.share_learned`).

- [ ] **Step 1: Write the failing tests**

```python
    fake = {"status": lambda sw, creds, s: {"uptime": 100, "ports": {"Gi1/0/1": {"oper": "up"}}}}
    rec = collect.run("status", st, now=NOW, readers=fake)     # collection turned on in settings first
    ok &= check("status: one line per switch", len((root / "2026-12-08/status/status.jsonl").read_text("utf-8")
                .splitlines()) == len(st.switches()))
    slow = {"status": lambda sw, c, s: time.sleep(5) if sw["address"] == "10.0.0.2" else {"ports": {}}}
    st.save_settings({**st.settings(), "snmp_timeout": 1})
    rec = collect.run("status", st, now=NOW, readers=slow)
    ok &= check("slow switch: the others finish, it's recorded as timed out",
                rec["ok"] == len(st.switches()) - 1 and any("timed out" in s["why"] for s in rec["switches"]))
    ok &= check("turned off: no switch is read", collect.run("macs", st, now=NOW, readers=boom)["note"] == "turned off")
    ok &= check("overlap: second run skips", ...)   # hold run_lock("status") then run -> skipped_overlap
    # nightly end to end against tests/mock_switch.py with tests/samples.py output (as test_topology.end_to_end does)
    ok &= check("nightly: config saved with secrets removed", "FAKE-SECRET-HASH" not in config_txt and "<removed>" in config_txt)
    ok &= check("nightly: topology, vlans, portdocs, neighbors, meta written", all((sw_dir / f).exists() for f in
                ("topology.json", "vlans.json", "portdocs.json", "neighbors.json", "meta.json", "config.txt")))
```

- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** `server/collect.py`.
- [ ] **Step 4: Run** `python tests/test_server.py` → `ALL PASSED`; also `python tests/test_topology.py` and `python tests/test_tracker.py` → `ALL PASSED` (shared readers untouched).
- [ ] **Step 5: Commit** `"Server: status, MAC, nightly and inactive-port collections"`

### Task 4: What changed since last night

**Files:**
- Create: `server/changes.py`
- Test: `tests/test_server.py` (function `changes()`; hand-built snapshot folders)

**Interfaces:**
- Consumes: Task 1 `day_dir`, `switch_dir_name`.
- Produces:
  - `previous_snapshot(root, address, before_day: str) -> Path | None` (latest `nightly/<address>` folder from a day earlier than `before_day` whose `meta.json` exists — i.e. a good snapshot).
  - `diff_switch(old: Path | None, new: Path | None, failed_since: str = "") -> dict` → `{"address","name","config":{"added":[..],"removed":[..]},"ports":[{"port","what","old","new"}],"members":[..],"neighbors":{"appeared":[..],"gone":[..]},"rebooted":bool,"unreachable_since":str,"first_snapshot":bool}`. `ports.what` ∈ `vlan, description, admin, mode`.
  - `write_changes(root, day: str, switches: list[dict], failed: dict[str, str]) -> None` → `<day>/nightly/changes.json` (list of `diff_switch` results with any change) and `changes.md` (one `## <name> (<address>)` section per switch with changes; "No changes." line otherwise; unreachable switches listed first).
  - `failed_since(root, address, day) -> str` (walks back through `runs.jsonl` of `nightly` runs to the first consecutive failed night).

- [ ] **Step 1: Write the failing tests**

```python
    ok &= check("config lines added/removed", d["config"]["added"] == [" switchport access vlan 30"]
                and d["config"]["removed"] == [" switchport access vlan 20"])
    ok &= check("port VLAN change named", {"port": "Gi1/0/5", "what": "vlan", "old": "20", "new": "30"} in d["ports"])
    ok &= check("reboot noticed from uptime going down", d["rebooted"])
    ok &= check("first snapshot isn't a wall of changes", diff_switch(None, new)["first_snapshot"]
                and not diff_switch(None, new)["config"]["added"])
    ok &= check("same-day re-run compares with an earlier day", previous_snapshot(root, "10.0.5.1", "2026-12-08")
                .parent.parent.name == "2026-12-07")
    ok &= check("unreachable streak: since the first failed night, compared with the last good one",
                failed_since(root, "10.0.5.2", "2026-12-08") == "2026-12-06"
                and "unreachable since 2026-12-06" in md)
```

- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** `server/changes.py`; config diff with `difflib` on masked text, ignoring lines starting `!` and the `Current configuration`/`Last configuration change`/`ntp clock-period` lines (they change every night).
- [ ] **Step 4: Run** → `ALL PASSED`.
- [ ] **Step 5: Commit** `"Server: nightly 'what changed' (changes.md and changes.json)"`

### Task 5: Command line and scheduled tasks

**Files:**
- Create: `server/__main__.py`, `server/tasks.py`
- Test: `tests/test_server.py` (function `commands()`; `schtasks` replaced by a recorder)

**Interfaces:**
- Consumes: Tasks 1-4.
- Produces:
  - `python -m server collect <name>` → `collect.run`; exit 0 even when some switches fail (failures are in the run log); exit 1 only if the run itself couldn't start.
  - `python -m server check-access` → per switch: CLI login (`switches.connect` + `prompt_name`), SNMP (`sysName` read); prints `address  name  CLI ok|failed (why)  SNMP ok|failed (why)`; exit 0.
  - `python -m server set-logins` → `logins.prompt_and_save`. `python -m server import-switches <csv>` → `Store.import_switches`.
  - `python -m server tasks sync` → `tasks.sync(store, run=_schtasks)`; `python -m server tasks definitions` → JSON `{name: definition args}` for setup.
  - `tasks.TASK_PREFIX = "Port Analyzer server - "`; `tasks.definition(collection, settings, app_dir, python) -> list[str]` (schtasks `/Create /F` args: `/SC MINUTE /MO <every>` for status/macs, `/SC DAILY /ST <at>` for nightly, `/SC WEEKLY /D <day> /ST <at>` for inactive; `/TR "<python> -m server collect <name>"` run from `app_dir`; `/RU <service account>` from settings `run_as`). Only `setup.ps1` creates tasks, adding `/RP` from the password typed once (the account's password is needed so the task can open its Credential Manager; S4U/`/NP` can't).
  - `tasks.sync(store, run) -> list[str]` uses **`/Change` only** (no password needed, the stored one is kept): `/ENABLE` or `/DISABLE` per collection, `/RI <every>` for status/macs, `/ST <at>` for nightly/inactive. Returns what changed. A missing task → reported as "not set up: run SetupServer.bat" (never created here). The weekly day isn't changeable from the page (Sunday; change it by re-running setup).
  - `tasks.status(run) -> dict[name, {"exists","enabled","last_run","last_result"}]`.

- [ ] **Step 1: Write the failing tests**

```python
    ok &= check("status task every 5 min", ["/SC", "MINUTE", "/MO", "5"] == defn[defn.index("/SC"):defn.index("/SC") + 4])
    ok &= check("nightly at 02:00", "/ST" in n and n[n.index("/ST") + 1] == "02:00")
    ok &= check("turning a collection off disables its task, nothing else", calls == [["/Change", "/TN",
                "Port Analyzer server - macs", "/DISABLE"]])
    ok &= check("collect exits 0 with a failed switch", proc.returncode == 0)   # subprocess with fake readers env
    ok &= check("sync only changes tasks, never creates them or passes a password",
                all(c[0] == "/Change" for c in sync_calls) and not any("/RP" in c for c in sync_calls))
    ok &= check("interval change -> /RI", ["/Change", "/TN", "Port Analyzer server - status", "/RI", "10"] in sync_calls)
    ok &= check("missing task reported, not created", "not set up" in " ".join(tasks.sync(st_missing, run=rec_missing)))
```

- [ ] **Step 2: Run** → FAIL.  - [ ] **Step 3: Implement.**  - [ ] **Step 4: Run** → `ALL PASSED`.
- [ ] **Step 5: Commit** `"Server: command line and scheduled tasks"`

### Task 6: The web pages

**Files:**
- Create: `server/web.py`, `server/templates/` (`base.html`, `days.html`, `day.html`, `switch.html`, `compare.html`, `collections.html`, `settings.html`), reuse `static/app.css`
- Test: `tests/test_server.py` (function `pages()`; Flask test client; the signed-in user comes from a test hook)

**Interfaces:**
- Consumes: Tasks 1, 4, 5 (`tasks.status`, `tasks.sync`).
- Produces:
  - `create_app(store: Store, run_tasks=tasks._schtasks, user_fn=None) -> Flask`. `user_fn(request) -> str` returns the Windows user. Default: read the `X-IIS-WindowsAuthToken` header (HttpPlatformHandler `forwardWindowsAuthToken="true"`), turn the handle into `DOMAIN\user` with `pywin32` (`win32security.GetTokenInformation(..., TokenUser)` + `LookupAccountSid`), close the handle. No header → 403 (only IIS may serve it). Who may enter is IIS's job (authorization rule for the group, set by setup).
  - Routes: `GET /` (days, newest first, with run summary and change count), `GET /day/<day>` (changes.md rendered as escaped text + runs), `GET /switch/<address>` (snapshots list, changes over time, status timeline of the last 7 days), `GET /compare/<address>?from=<day>&to=<day>` (config diff + port changes via `changes.diff_switch` on the two snapshots), `GET /collections` + `POST /api/collections` (JSON `{name, on, every|at|day}` → save settings, `log_setting_change` with the user, `tasks.sync`; returns new status), `GET /settings` (switch list, log root, which logins are set — booleans only) + `POST /api/switches` (JSON rows → `save_switches`).
  - `<day>` must match `^\d{4}-\d{2}-\d{2}$`, `<address>` must be on the switch list; every resolved path must be inside the log root (`Path.resolve()` + `is_relative_to` equivalent for 3.9) → else 404.
  - Collections page shows per collection: on/off, interval, last run (from `tasks.status` and `runs.jsonl`), last run seconds, disk per day (size of that collection's folders, averaged over the last 7 days), overlap skips in the last 7 days.
  - POSTs accept JSON only (415 otherwise), like the PC app.

- [ ] **Step 1: Write the failing tests**

```python
    ok &= check("no Windows token -> 403", plain_client.get("/").status_code == 403)
    ok &= check("days list shows the day and its change count", b"2026-12-08" in c.get("/").data)
    for bad in ("/day/..%5C..%5Cdata", "/day/2026-12-08%2F..%2F..", "/switch/..%5Csecrets", "/compare/10.0.5.1?from=../x&to=2026-12-08"):
        ok &= check(f"safe paths: {bad} -> 404", c.get(bad).status_code == 404)
    r = c.post("/api/collections", json={"name": "macs", "on": False})
    ok &= check("turning off: saved, logged with the user, task disabled",
                not st.settings()["collections"]["macs"]["on"]
                and "DOMAIN\\tester" in (root / "settings-log.jsonl").read_text("utf-8")
                and ["/Change", "/TN", "Port Analyzer server - macs", "/DISABLE"] in task_calls)
    ok &= check("settings page never shows a login", b"pw" not in c.get("/settings").data)
    ok &= check("form POST refused", c.post("/api/collections", data={"name": "macs"}).status_code == 415)
```

- [ ] **Step 2: Run** → FAIL.  - [ ] **Step 3: Implement.**  - [ ] **Step 4: Run** → `ALL PASSED`; screenshot `/`, `/switch/<addr>`, `/collections` in light and dark mode using a local run (`python -m server web --dev` serving on 127.0.0.1 with a fixed test user).
- [ ] **Step 5: Commit** `"Server: web pages (days, switch, compare, collections, settings)"`

### Task 7: Setup, removal and update

**Files:**
- Create: `SetupServer.bat` (CRLF), `server/setup.ps1`, `server/web.config.template`
- Modify: `update.bat` (after `git pull`), `.gitignore` if needed (`data/` already ignored)
- Test: `tests/test_server.py` (function `install_files()`; static checks — IIS can't run in tests)

**Interfaces:**
- Consumes: Task 5 commands.
- Produces:
  - `SetupServer.bat` → runs `powershell -ExecutionPolicy Bypass -File server\setup.ps1 %*`; must be run as administrator (checks and says so).
  - `setup.ps1` (no switches): asks for the service account and the domain group; makes `.venv` and installs `requirements.txt` + `pywin32`; `python -m server import-switches data\switches.csv` if the server list is empty; `python -m server set-logins` run **as the service account** (`runas /user:<account>` so the logins land in its Credential Manager); creates the log root; IIS: installs Web-Server, Web-Windows-Auth, HttpPlatformHandler (prompt with the download link if missing), an app pool running as the service account, a site on port 80 from `web.config.template` (Windows Authentication on, Anonymous off, authorization: allow the group, deny all); creates the share `PortAnalyzerLogs` read-only for the group; creates the four scheduled tasks from `python -m server tasks definitions` (prints each `tasks.definition` as JSON) with `/RP` from the service account's password typed once (`Read-Host -AsSecureString`, converted only in memory, never echoed or saved), then `python -m server tasks sync` to set on/off; runs `python -m server check-access`; writes `data\server\installed.json` `{"installed","account","group","site"}`.
  - `setup.ps1 /remove`: deletes the scheduled tasks, the IIS site and app pool, the share, and `installed.json`; keeps the log root and the rest of `data\server\`.
  - `update.bat`: after a successful pull, if `data\server\installed.json` exists → check admin (else say "run as administrator to update the server too" and stop with the PC part done), reinstall `requirements.txt` + `pywin32` into `.venv`, `appcmd recycle apppool "Port Analyzer server"`, `python -m server tasks sync`.

- [ ] **Step 1: Write the failing tests**

```python
    ok &= check("SetupServer.bat has CRLF line endings", b"\r\n" in raw and b"\n" not in raw.replace(b"\r\n", b""))
    ok &= check("web.config: Windows auth on, anonymous off, token forwarded, group allowed then all denied",
                all(s in wc for s in ('windowsAuthentication enabled="true"', 'anonymousAuthentication enabled="false"',
                                      'forwardWindowsAuthToken="true"', '<add accessType="Allow" roles="{{GROUP}}"',
                                      '<add accessType="Deny" users="*"')))
    ok &= check("update.bat updates the server only when installed", "data\\server\\installed.json" in upd
                and "recycle apppool" in upd and "-m server tasks sync" in upd)
    ok &= check("setup never writes a password to disk or the screen", "Read-Host -AsSecureString" in ps1
                and "ConvertFrom-SecureString" not in ps1)
    ok &= check("/remove keeps the logs", "/remove" in ps1 and "Remove-Item" not in ps1.split("/remove", 1)[1].split("log_root")[0])
```

- [ ] **Step 2: Run** → FAIL.  - [ ] **Step 3: Implement.**  - [ ] **Step 4: Run** → `ALL PASSED`; parse-check `setup.ps1` with `powershell -NoProfile -Command "[System.Management.Automation.Language.Parser]::ParseFile('server\setup.ps1',[ref]$null,[ref]$e); $e.Count"` → `0`.
- [ ] **Step 5: Commit** `"Server: setup, removal and update.bat"`

### Task 8: Docs and the full test run

**Files:**
- Modify: `README.md` (new section "Server (background documentation)"), `CLAUDE.md` (a short "Server collector" section: `server/`, the rules above, test file), `requirements.txt` (`pywin32>=306; sys_platform == "win32"`)

- [ ] **Step 1:** README section: what it is (the PC app is unchanged); setup on the VM (`SetupServer.bat` as admin, what it asks); `check-access`; the four collections and intervals; the folders and what's in them; keeping 90 days / for good; the share path; the web pages and the Collections on/off and intervals; updating with `update.bat` as administrator; removing with `SetupServer.bat /remove`; the logins live only in the service account's Credential Manager.
- [ ] **Step 2:** Run every test script: `tests/test_end_to_end.py`, `test_topology.py`, `test_portdocs.py`, `test_network.py`, `test_lldp.py`, `test_saved.py`, `test_tracker.py`, `test_server.py` → each `ALL PASSED`; `ast.parse(..., feature_version=(3, 9))` over `server/*.py` → no error.
- [ ] **Step 3: Commit and push**

```bash
git add README.md CLAUDE.md requirements.txt docs/superpowers/plans/2026-12-08-server-collector.md
git commit -m "Server collector: README, CLAUDE.md, plan"
git push -u origin server-collector
```

- [ ] **Step 4:** Give the PR link `https://github.com/JWu-Online/cisco-port-analyzer/pull/new/server-collector` and say what's not proven: IIS hosting, the Windows sign-in, the share and the scheduled tasks run only on the VM, so the first real check is `SetupServer.bat` there, followed by `check-access`.
