# Switch Multitool: notes for Claude Code

A Flask web app for checking, documenting and changing network switches. The LaGuardia Community College Network Management
team runs it on their Windows work PCs, but **it's meant for anyone**: nothing a user reads may say campus or college or name
the organization (only the LaGuardia color theme does; `tests/test_home.py` checks). Users start it with `RunAnalyzer.bat`. It serves on 127.0.0.1 only, through waitress.
The user guide and the map of the files are in `README.md` (see "For maintainers"); read it before changing a feature.

The app was called Port Analyzer until December 2026; that's now only the unused-ports tool (`/port-analyzer`). **Never rename
these, saved logins and scheduled tasks are kept under them:** "Port Analyzer device tracker" (`tracker.py`), "Port Analyzer server"
(`server/`, IIS, the share). `RunAnalyzer.bat` and the repo keep their names so shortcuts and `update.bat` still work.

The home page (`/`, `templates/home.html`) shows a card per tool and searches the features in `features.py`. **A new feature gets a line
there**, with the words a person might type for it. The switch list, the SNMP login and the colors aren't cards: they're `features.SETTINGS`,
behind the gear (`templates/_settings.html`, included in the home page's and every tool page's top bar).

Tools (also called tabs): Port Analyzer (inactive ports to an Excel report), Stack topology (and every switch in one PDF), Port documentation (CSVs), LLDP neighbors,
Network map (these five read over read-only SNMP by default, or log in when "Log in (CLI)" is picked for a run),
Access points (which switch and port each AP is on; SNMP, plus a login only to the switches SNMP couldn't read when
"SNMP, then log in where SNMP can't" is picked), Config change (run typed commands, or find a config line and remove it, compare
switches with a reference one, or copy a port's settings to other ports; always logs in), Port descriptions (what each should say, trunks
or one switch; the ticked ones are updated through Config change's engine), Voice VLAN check (ports with an Avaya phone and no voice VLAN; the ticked
ones get it through Config change's engine), Move a switch (puts the new building's config in a
Catalyst's startup config, so it comes up right after the move), Replace a switch (an old Catalyst's name, address, VLANs and ports on a new
9300, or a Dell's on a 2960 or 9300, prepared the same way or as a text file), Device tracker (daily SNMP scans, what moved, names
from DHCP).

## How we work

- **One branch per change**, cut from `origin/main`. Never commit to `main`.
- **When it's done:** run all the tests, commit, push the branch, and give the PR link:
  `https://github.com/JWu-Online/cisco-port-analyzer/pull/new/<branch>`. Jackie (the maintainer) merges, then runs
  `update.bat` on the work PC.
- **Explaining:** use simple words, step by step, with the reasoning. End with one short check-your-understanding
  question.
- **Ask first** when an open question would change what gets built. A small, clear change: just do it and say what
  you did.
- Anything a user will see goes in the README. Every change gets tests.
- Work code goes to GitHub. Jackie's laptop is personal: don't set up or copy work tools or data onto it.

## Rules that always hold

- **No stored passwords.** Switch logins are typed for each run. Saved pages, CSVs, logs and debug files never
  contain a secret. The exceptions are the Device tracker's SNMP login and the server collector's logins: they're saved in Windows
  Credential Manager (`keyring`), never in `data/`. The server's are saved only in the service account's Credential
  Manager (`server/logins.py`) and typed only by the setup script on the VM, never on the web. The DHCP lookup uses the Windows login, so nothing is saved for it.
- **SNMP is read-only** (GETBULK only).
- **Only `configchange.py` changes a switch.** Everything else runs `show` commands. A change needs `confirm: true` in
  the request after a review on the page, and goes only to switches on the switch list.
- **`data/` belongs to each user** (`PA_DATA_DIR`): the switch list (`switches.csv`), settings and saved runs. It's
  gitignored. Never commit a `.csv` or `.xlsx` other than `examples/`.
- **Python 3.9 or newer** (that's what `RunAnalyzer.bat` accepts).
  - No 3.10+ features: no `match`, no `X | Y` types, no `Path.write_text(newline=)`.
  - Check new code with `ast.parse(src, feature_version=(3, 9))`.
- **Windows first.**
  - `.bat` files use CRLF line endings.
  - Paths can contain spaces.
  - Subprocesses get no window (`creationflags=0x08000000`).
- **Locked down to this PC.** `app.local_only` rejects a request whose Host header port isn't `PA_PORT`, and any POST
  that isn't JSON (415). New routes stay behind it.
- **CSVs** are UTF-8 with a BOM, and every cell goes through `portdocs._cell` so formulas are escaped.
- **Pages:**
  - Each template is self-contained, with ES5 JavaScript and no build step.
  - Shared pieces: `static/app.css`; `static/picker.js` (`SwitchPicker`, type-to-find on a switch); `static/saved.js`
    (`Saved`: the Delete / Delete all buttons and the are-you-sure dialog).
  - **Themes** (`static/theme.css`, `static/theme.js`, the `/colors` page): `app.add_theme` puts both on every HTML page as it's
    sent, saved drawings included (not in the saved file, and not on `/topology/all/*`, which is paper). No theme picked
    = no `data-theme`, so a page's own light and dark apply. A color a page changes for dark mode must also be in
    theme.css's two `data-mode` rules (`tests/test_themes.py` fails if not). Themes never change what a color means. In
    the LaGuardia themes red is only the top band, because a red button here deletes. The server's website has none.
  - Flask's `tojson` sorts dict keys, so any display order lives in a JS array.
- **Names and locations read from switches** only fill *empty* fields in the switch list. That goes through
  `analyzer.share_learned` / `app.learn_from_switches`, under `switches_lock`.
- **Colors:**
  - Categorical: blue `#2a78d6` (dark mode `#3987e5`), orange `#eb6834` (`#d95926`), aqua `#1baf7a` (`#199e70`).
    Anything else gets a neutral grey.
  - Never color alone: also use words, letters or shapes.

## Running and testing

- **Windows:** `RunAnalyzer.bat` sets up `.venv`, installs `requirements.txt` when it changes, and opens the app on
  port 5000. `update.bat` pulls from GitHub. `tools/TrackDevices.bat` is the Device tracker's daily scan (Task Scheduler).
  **Mac/Linux:** `tools/start.sh`. Only `RunAnalyzer.bat` and `update.bat` are in the main folder.
- **The app's files are in `src/`** (every `.py`, `templates/` and `static/` named here without a folder). `APP_DIR` is the main folder, one
  up, because `data/` is there. `server/` stays beside it (IIS and the tasks run `python -m server` from the main folder) and adds
  `src/` to the path in its `__init__.py`.
- **`update.bat` replaces itself while it runs:** never change anything in it up to the `git pull` lines (a test checks). It also
  keeps scheduled tasks from before the batch files moved working (`tracker.fix_schedule`; a hidden `ServerTask.bat` on the VM).
- **Environment variables:** `PA_DATA_DIR`, `PA_PORT`, `PA_NO_BROWSER=1` (don't open a browser), `PA_SNMP_PORT`
  (tests only).
- **Tests** are plain scripts, not pytest. Each one prints `ALL PASSED` at the end. Run every one before pushing:
  `python tests/test_end_to_end.py`, `test_topology.py` (takes a few minutes), `test_portdocs.py`, `test_network.py`,
  `test_lldp.py`, `test_saved.py`, `test_tracker.py`, `test_server.py`, `test_snmpread.py`, `test_aps.py`,
  `test_topobook.py`,
  `test_configchange.py`, `test_configcompare.py`, `test_portcopy.py`, `test_portdesc.py`, `test_voicevlan.py`, `test_moveswitch.py`, `test_replaceswitch.py`, `test_home.py`, `test_themes.py`. They're separate processes with their own data folders, so run several at the same time.
- **Pretend switches:**
  - `tests/mock_switch.py` with `tests/samples.py` (SSH/telnet output).
  - `tests/snmp_samples.py` (SNMP tables; also usable as data for the `snmpsim` simulator).
- **Pages with made-up data** (no switches needed): `/topology/demo`, `/topology/all/demo` (`?style=color`), `/lldp/demo`, `/network/demo`, `/tracker/demo`, `/descriptions/demo` (`?kind=ports`), `/voice/demo`.
  Check page changes with a browser screenshot, in light and dark mode.

## The network (facts the code depends on)

- **Switch types:**
  - Cisco Catalyst (`cisco_ios`).
  - Cisco Nexus (`cisco_nxos`). It's both core and distribution: a collapsed core.
  - Dell PowerConnect (`dell_powerconnect`).
  - Aruba Mobility Access (`aruba_mas`).
- **Logging in** (the "Log in (CLI)" choice and the server's config backup): most switches over telnet, the core
  over SSH. Everything else reads over SNMP.
- **Addresses:** management IPs are `10.0.x.x`. The network map also draws unlisted switches in `10.0.0.0/16` by
  default.
- **What devices announce:** Cisco phones and APs use CDP, other phones LLDP-MED. Windows 10/11 can announce itself
  over LLDP; the app shows it as the "Computer" type.
- **Other systems:**
  - The campus runs LibreNMS and Observium, but the team has no API key, so the app reads the switches itself.
  - DHCP is Windows Server (e.g. `lgccdc1`). The Device tracker's DHCP servers field starts empty and users fill it
    in. Don't build a server name into the code.

## Where things are (beyond the README's file map)

- **Long runs** use `analyzer.Job` (log, progress, state, report_file, stop_requested, snapshot). Pages poll
  `/api/<feature>/job`.
- **Saved runs:** the `app.SAVED` dict maps each kind to its folder and name pattern. Deleting goes through
  `/api/saved/delete` and `/api/saved/delete-all` (the latter needs `confirm: true`).
- **Device tracker:**
  - The steps, in order: `tracker.read_switch` → `devices_from` → `apply_dhcp` → `compare` → `save_scan`, plus the
    `Store` class, the schedule (via `schtasks`) and the saved login (via `keyring`).
  - `snmpwalk.py` uses pysnmp 7 (asyncio), one event loop per switch thread.
  - Where things are saved: the history in `data/tracker/history.json`, the scans in
    `data/tracker/scans/<YYYYMMDD-HHMMSS>/`.
- **SNMP reading** (`snmpread.py`):
  - One SNMP read per switch into a `facts` dict, then one converter per tab (Port Analyzer, Port documentation,
    LLDP, Network map, Stack topology). The server's `nightly` and `inactive` use the same converters.
  - `facts["missing"]` holds tagged `{table, text}` entries. Each tab reports only the tables it uses.
  - Cisco-only MIBs are skipped on other vendors.
  - The PC uses the Device tracker's saved SNMP login. There's no automatic fallback to a login: an SNMP failure
    is that switch's problem, and a login happens only when the run says `"read": "cli"`.
- **Every switch in one PDF** (`topobook.py`, `templates/topology_all.html`): takes its look from `topology.html`'s
  own `<style>` with the print rules always on, so change the look there. No text shadows or drawn dots in it: they
  make the PDF many times bigger. The color set never shows a management address.
- **Config change** (`configchange.py`, `/api/config/*`):
  - `change_one`: read config → `plan(entries)` → `send_line` one at a time (never netmiko's `send_config_set`: it can
    miss a refusal) → read again and `compare` → save only when clean. Any problem means not saved.
  - `entries()` turns a config into `(section path, line)`. Dell sections aren't indented; banners are skipped.
  - On a Catalyst `no access-list 10 permit ...` deletes the whole list, so `removal_lines` goes in through
    `ip access-list standard 10`, and `clean_lines` refuses the typed form.
  - Everything shown, logged or saved goes through `mask_secrets`. The found lines stay unmasked in memory only
    (`_hits`), and Remove refuses a switch whose matches changed since the find.
  - `run_job`: one switch at a time until one is `changed`, then `GROUP` (5) at a time.
  - Tests use `ConfigCLI` in `tests/mock_switch.py`, a pretend switch whose config really changes.
  - Compare is `configcompare.py` (looks only): `differences(ref, entries)` splits into `settings`, `ports` and
    `expected` (name, own address, certificates, scrambled passwords; these don't make a switch "different").
    Nothing is dropped silently: a new thing to ignore goes in `expected`. `run_job(first=...)` reads the reference.
  - Copy ports is `portcopy.py`: `look_one` (looks only) → review → `change_one` with `plan_copy`, which runs `build`
    again on the config as it is then and sends nothing unless each port's settings and lines match the review.
    Uplinks (a CDP/LLDP neighbor of kind `network`), bundles and routed ports are never changed.
- **Design docs and plans:** `docs/superpowers/`.

- **Port descriptions** (`portdesc.py`, `/api/descriptions/*`):
  - Checking is its own job and reads through `aps.read_all` (SNMP first, a login only where SNMP failed and "cli" was picked).
  - Updating is a config job of kind `describe` (`config_lock`, `/api/config/job`): `change_one` with `plan_update`, which sends nothing
    to a switch where a description isn't what the report showed. The picks name a saved report, and `old` comes from it, never the page.
  - Every generated name goes through `tidy` and every typed one through `clean`: `?`, quotes and line breaks never reach a switch.
  - Order: computers, unknown devices, access points, phones last. On a port with a switch only the switch counts.
- **Voice VLAN check** (`voicevlan.py`, `/api/voice/*`):
  - Reads through `aps.read_all`, with its own login reader (`read_login`: it also needs the config). `facts["voice_ok"]` says the voice VLAN table
    really answered. Without it the result is "Can't tell", never "No voice VLAN".
  - A phone seen in a VLAN that isn't the port's own has a voice VLAN from somewhere (network-policy profiles don't show over SNMP).
  - Fixing is a config job of kind `voice`, Catalyst only: `plan_add` reads each port's config first (`_in_the_way`) and sends nothing to a switch
    where a ticked port isn't a plain desk port.
  - Restarting phones is `configchange.restart_power`: the change is saved before any power goes off, each port goes on `off` before
    `power inline never` is sent, and `_power_back_on` logs in again when the line drops. It never cuts the port this PC is on (`my_macs` in
    the switch's MAC table), and with no MAC table it cuts nothing.
- **Move a switch** (`moveswitch.py`, `/api/move/*`, Catalyst only):
  - Never touches the running config. `configchange.prepare_one` writes the whole new config to `flash:pa-move.cfg` with tclsh (`tcl_lines`
    escapes `?`, `$`, `[`, `|` and a banner's Ctrl-C), reads it back, copies it over startup-config and reads that back. Not exactly right =
    `write memory`, which puts it back.
  - Works out the plan again from what was read (`_facts`, memory only: it has the passwords) at both review and prepare. `stops` block
    prepare, `warnings` don't. VTP must be transparent, or the VLANs come from vlan.dat and not from the startup config.
  - Compare a running config with a startup one through `loose()`, never `plain()`: certificates print differently.
  - Every step is a config job (`/api/config/job`); only prepare and undo are kept in `data/config`. The moves are in `data/moves`.
  - The report (`/move/report/<run>`, `move_report.html`) shows `changes`, which `new_lines` notes as it makes each change. Don't work it
    out from `compare`: when 20 becomes 30 and 30 becomes 45, `vlan 30` looks unchanged. A new kind of change needs its `note`.
  - The report's by-hand list is `build`'s `manual` (`by_hand` also adds the review's warning, and the report doesn't repeat that one). Something new
    that a config doesn't show or the app doesn't change goes there. `check_one` compares with `move["lines"]` (masked, `_kept`): `not_taken`.
  - Saving the config erases a prepared move, so every page that can save shows the label (`static/moving.js`, `moveswitch.waiting`).

- **Replace a switch** (`replaceswitch.py`, `/api/replace/*`, Catalyst to Catalyst 9300, or Dell PowerConnect 5500 to a 2960 or 9300):
  - A Dell is read by `dellread.py`, which gives the same facts as `moveswitch.facts_from` with a made-up Cisco config as `_text`, so the rest doesn't know the difference. What it
    can't translate goes in `_manual`; an interface it doesn't know is listed there too. A trunk's VLANs come from `show vlan`, not from the config. "The 9300" in the code is the new switch.
  - On a 2960 the uplinks are ports like the others (`new_uplinks`), and only `ip default-gateway` is written unless it has `ip routing`.
  - Jackie decided: only name, location, address, VLANs and port settings are copied; everything else goes in `manual`. Nothing is dropped without being listed there.
  - The prepared config is the 9300's own running config with those parts put in (`_put`), so its logins stay. It goes through `configchange.prepare_one`, and
    ready / undo / check are Move a switch's (`app._move_step`, `check_one`): a saved replacement is a move with `kind: "replace"`, `replaces` and `ports`, in `data/replacements`.
  - `config.txt` has no secrets (a port line with one is left out and listed), so it's the one config that may be saved whole.
  - VLANs come from `show vlan brief`, because an old switch in VTP server mode doesn't show them in its config. Both `ip default-gateway` and a default route are
    written, because which one counts depends on `ip routing`.

## Planned next: a network monitor (idea only, nothing built)

A 24/7 system that collects syslog and SNMP from every switch, finds issues with rules, and writes a report a person
can hand to an AI. The notes so far, the decisions made and the open questions are in
`docs/superpowers/specs/2026-12-08-network-monitor-notes.md`. Read that before any work on it. The first open
question for Jackie is whether it runs on a Windows server/VM or a Linux VM. The server collector below is its first
piece (the collecting and keeping, with no rules, alerts or syslog yet).

## Server collector (built; the first piece of the network monitor)

Runs on the department's Windows Server VM: scheduled collections (SNMP, plus an optional config backup over telnet/SSH) into dated folders, what changed each
day, and web pages (IIS) to read it. The PC tabs share its SNMP reader (`snmpread.py`). The user guide is README's "Server (background
documentation)"; the design is `docs/superpowers/specs/2026-12-08-server-collector-design.md`.

- **Where:** `server/` (`store.py` settings, switch list, folders, run lock, secret masking, pruning; `collect.py`;
  `changes.py`; `logins.py`; `tasks.py`; `web.py` + `templates/`; `setup.ps1`; `web.config.template`),
  `server/SetupServer.bat`, `server/ServerTask.bat` (what the tasks run), `python -m server <collect|check-access|set-logins|
  import-switches|tasks|web>`. Its own files are in `data/server/`; the logs go to `log_root` (outside the repo).
  `update.bat` also updates the server when `data\server\installed.json` exists (it must be run as administrator).
- **Rules:**
  - Logins are saved only in the service account's Credential Manager (`keyring`, service "Port Analyzer server").
    No file, log, page or URL ever has one. The pages never take a password; logins are typed on the VM through
    `set-logins`.
  - SNMP is read-only (GETBULK). CLI sessions run `show` commands only.
  - **Five collections:** `status`, `macs`, `nightly`, `inactive` read over SNMP and never log in (an SNMP failure is
    that switch's `problem`; nothing falls back to a login). `config` (config backup) is off by default and is the
    only one that logs in: `<day>/config/<switch>/config.txt` through `mask_secrets`. `nightly` no longer writes
    `config.txt`; its meta.json has `config_changed_s` (Cisco).
  - **Config diffs** (`changes.py`): per day, `config/<dir>/config.txt`, else the old `nightly/<dir>/config.txt`; the
    diff goes against the newest earlier day that has either. When today has no config there's no diff; the earlier
    side is the newest day that has one. If
    `config_changed_s` says it changed after the previous snapshot and there's no text to diff (and no config that
    day), the report says "The configuration changed (turn on config backup to see what)."; with config backup on,
    "The configuration changed (the config backup didn't run or failed today)." `nightly` writes the day's changes,
    and a `config` run that saved at least one config writes them again (`failed` rebuilt from that day's nightly
    run record), so the config diff gets in. A switch with no nightly snapshot that day still gets its config diff.
  - **`check-access`** tests SNMP on every switch; the CLI login only when `collections.config.on` (else the CLI column
    says "not used (config backup is off)" and no CLI session opens) and a CLI login is saved. **`set-logins`** asks
    for the SNMP login; the CLI login too when config is on or `--cli` is given.
  - **No blank logins:** with `config` on and no CLI login saved (`logins.has_cli_login()`), `collect.run` records
    "skipped: no switch login saved (run set-logins --cli on the VM)" before the lock, contacting no switch, and
    check-access says the same. The web page only says so in words (IIS may not read the account's Credential
    Manager), it doesn't block the toggle.
  - **Existing installs:** only `setup.ps1` creates tasks (it needs the account's password); `tasks sync` only
    /Changes. A missing `config` task gives `tasks.CONFIG_NOT_SET_UP` ("run server\SetupServer.bat again") and the page puts
    the old settings back.
  - **Once-a-day rule: each collection runs at most once a day, on weekdays, inside business hours** (settings `hours`,
    default MON-FRI 09:00-17:00). Tasks are weekly triggers on those days at each collection's `at`; the page refuses
    other times and weekend days; `collect.run` itself skips a run outside the hours or a second real run that day
    (`store.why_not_now`, `store.ran_today`). Never add an interval or a night-time default.
  - Every settings change goes through `store.log_setting_change` into `settings-log.jsonl` with the signed-in name.
  - A run never overlaps itself (a lock per collection); an overlap is recorded as a skip in `runs.jsonl`. The tasks
    use `-MultipleInstances Parallel` so the overlapping run starts and records that skip. A lock from before the
    last boot, or older than 24 h, is stale.
  - Each collection's per-switch time limit is `collections.<name>.limit` in `settings.json`. Pruning runs in the
    day's first run of any collection (marker `data/server/pruned.txt`).
  - When Task Scheduler refuses a Collections change (`tasks.sync_report`), the page puts the old settings back.
  - Saved configs go through `store.mask_secrets`.
  - `tasks.sync(store, run, old_settings=...)` touches only the collections that changed. Pass the settings from
    before the save. Without `old_settings` it re-makes every task.
  - `web.py` guards every request: no signed-in user (the `X-IIS-WindowsAuthToken` header from IIS, turned into a
    name with pywin32) means 403; a POST that isn't JSON means 415. `<day>` must be a real date and `<address>` must
    be on the switch list, and any folder opened must resolve inside the log root. `--dev` uses a fixed test user.
- **Tests:** `python tests/test_server.py`.

## Not yet proven on real equipment

- **Device tracker SNMP** is tested only against made-up tables and the `snmpsim` simulator. On SNMPv3, reading a
  Cisco Catalyst's per-VLAN MAC tables needs `context vlan- match prefix` on the switch's SNMP group.
- **DHCP names:** the PowerShell script has only been checked by reading it. Its first real run is the Test button on
  the work PC.
- **SNMP reading** behind every PC tab and the server's `nightly` / `inactive` collections is tested only with
  made-up SNMP tables. These vendor MIBs need a check on real gear: ENTITY-MIB hardware, CISCO-STACKWISE,
  VTP / vmVlan / vmVoiceVlan, Q-BRIDGE egress / untagged, POWER-ETHERNET, EtherLike duplex, CONFIG-MAN,
  snmpEngineTime.
- **Every switch in one PDF** (`topobook.py`): the PDFs are made with real Edge here, but not yet on a work PC, where
  a policy could block Edge from running without a window. Drawing a real Nexus (FEX names like `Eth101/1/3`) or Aruba
  (ports numbered from 0) is tested only with made-up tables.
- **Port descriptions**: the names and ports are only from made-up tables. Unproven: how each vendor sends its LLDP port id, and a
  Dell's or Aruba's quotes around a description with spaces.
- **Voice VLAN check**: tested only with made-up tables. Unproven: that vmVoiceVlan answers on each Catalyst model, what an Avaya phone sends over
  LLDP (its `AVX` + half a MAC name is from memory; the MAC prefixes were checked against two copies of the IEEE list), how long a phone takes to change VLANs,
  and restarting phones (`show power inline`'s layout per model, and logging in again after a drop).
- **Config change** (with Compare and Copy ports) is tested only with pretend switches. Unproven on real gear: each vendor's wording for a refused
  line, its save command and questions, and the config prompts. Try one spare switch of each kind first.
- **Move a switch** is tested only with a pretend Catalyst. Unproven: tclsh on each model (2960 LAN Base above all), `more` on the file, that a
  copied startup config keeps SSH keys and SNMPv3 users, and that a stack loads it the same way.
- **Replacing a Dell** is tested only with a made-up 5548P config. Dell's manuals couldn't be opened from here, so from memory: the config's exact layout, `/24` masks, that `mode auto` is LACP, and how a
  phone gets the voice VLAN. That a Dell trunk carries every VLAN by default is from Dell's transition guide, and 2960-X uplink names from forum answers.
- **Replace a switch** is tested only with pretend switches. Port type names were checked online (forum answers quoting Cisco); from memory: which ports the 48UXM, 48UN and 24UX have (`MODELS`), which old port settings a 9300 refuses (`_GONE`),
  and that `show interfaces status` lists only the installed uplink module's ports. A refused line shows up in the report after the swap.
- **Access points** (`aps.py`) is tested only with made-up tables. The Aruba MAC prefix list (`aps.DEFAULT_PREFIXES`)
  is from memory, not checked against the IEEE registry: check it against real AP MAC addresses. Also unproven:
  what Aruba APs send over LLDP (`ArubaOS (MODEL: 515)` is assumed), and POWER-ETHERNET's power class.
- **The server collector** is tested only with pretend switches and a fake Task Scheduler. These run only on the VM:
  IIS hosting (HttpPlatformHandler, the app pool, the `web.config` authorization that lets only the group in),
  the Windows sign-in (`iis_user` reading the IIS token), the share, the scheduled tasks (`Register-ScheduledTask`
  with the account's password, then `schtasks /Change` from `tasks sync`), the `runas` logins window (the account
  needs the right to log on interactively), and a real switch over each protocol. The first real check is
  `server/SetupServer.bat` on the VM, then `check-access`.

## Known small issues (left for later)

- **DHCP names:**
  - An error in one scope skips that server's remaining scopes.
  - All servers share one 120-second limit.
  - An InactiveReservation beats an Active lease.
  - Stop isn't checked during the lookup.
  - "Missing" rows don't show the DHCP tag.
- **Server collector:** the `status` collection doesn't yet read temperature, fans or PSU (the spec says "where
  available"). That needs vendor MIBs (CISCO-ENVMON / ENTITY-SENSOR, Dell, Aruba) checked on real gear first.

## History (merged pull requests, newest first)

- #26 dhcp-names: the Device tracker names MAC-table-only devices from Windows DHCP leases.
- #25 device-tracker: daily SNMP scans (LLDP, CDP, MAC tables, ARP); Moved / New / Missing / Back / VLAN changed;
  CSVs; Task Scheduler.
- #24 map-line-fix: network map links routed through the gaps; hovering lights only that closet's own path.
- #23 map-switch-list: the network map suggests switch list updates (add / fix address / gone).
- #22 delete-saved: delete saved runs one at a time, or all with an are-you-sure.
- #21 docs-network-policy: Port documentation's tagged VLAN comes from the network-policy voice VLAN.
- #20 lldp-neighbors: the LLDP neighbors tab (faceplate view, CSVs).
- #19 docs-status-location: Port documentation's Status in the switch's own words, and the SNMP location column.
- #18 switch-names: the switch list Name column and the type-to-find picker.
- #15–#17: the network map. #15 drew it in three layers (core, distribution, access). #16 read Observium's
  database, an approach later dropped. #17 reads the switches directly over CDP/LLDP and also draws unlisted
  `10.0.x.x` switches.
- #7–#14: Stack topology for Dell stacks and chassis switches, power and cable checks; Port documentation (CSVs,
  MAC counts).
