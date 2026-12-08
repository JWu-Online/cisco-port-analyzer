# Server collector: documentation of the network over time

**Status:** approved by Jackie on 2026-12-08. Size: a project.

## Why

The team wants a record of what every switch looked like and what changed, built up automatically, so that when
something breaks they can look back. Later (not in this project), an AI will read the same record to help diagnose
issues and suggest fixes, so the record must be plain, consistent and readable without the app.

This is the first, smaller step toward the network monitor idea in `2026-12-08-network-monitor-notes.md`: it collects
and keeps the record, but has no rules, alerts or syslog yet.

## Decided with Jackie

- **Where:** the department's Windows Server VM, on the campus domain, running 24/7.
- **Switch logins are stored on the server, securely.** (An exception to "no stored passwords", like the Device
  tracker's SNMP login.)
- **The PC app stays exactly as it is.** People keep using it for on-demand reports and troubleshooting, with typed
  logins. The server is a background documentation tool and does not replace it.
- **Collection intervals are the builder's (Claude's) call per feature** (proposed below and accepted).
- **Two ways to read the record:** a read-only Windows file share of the folders, and web pages on the server.
- **Approach A** (below): Windows Task Scheduler for collecting, a small Flask site in IIS for the pages.
- **The web pages can turn each collection on and off**, because Jackie is worried the frequent MAC-table collection
  could overload the server.
- **Sign-in:** Windows login against the campus domain. Who gets in = the department group that can RDP into the VM.

## Goals

- Collect from every switch in the server's switch list on a schedule, unattended, and save it in dated, organized
  folders.
- For each nightly snapshot, write what changed since the previous one, per switch, in plain words.
- Keep a record of every run: what ran, how long it took, which switches failed and why.
- Web pages: browse days and switches, see changes, compare two dates; turn each collection on or off; see what each
  collection costs (run time, disk per day, overlapping runs).
- Install on the VM with one setup script.

## Non-goals (this project)

- Rules, alerts, Teams messages, syslog, the "Copy for AI" report (all network monitor, later).
- The AI itself.
- Running the PC app's hands-on tools (draw a stack, move list, LLDP view) from the server.
- Changing the PC app's behavior. Shared code may be refactored only if the PC app's tests still pass unchanged.
- Changing switch configuration. Everything is read-only.

## Anti-goals

- A secret (switch password, SNMP key, enable secret) in any file, folder, page, log or URL.
- The collector hurting the switches or the network: overlapping runs piling up, or too many sessions at once.
- A record that only the app can read (binary formats, app-specific encodings).
- A gap in the record with no explanation.

## Constraints

- Everything in `CLAUDE.md` "Rules that always hold" still holds for the PC app. For the server:
  - Python 3.9+, Windows first, paths with spaces, subprocesses get no window.
  - SNMP is read-only (GETBULK). CLI sessions run `show` commands only.
  - CSVs are UTF-8 with a BOM, through `portdocs._cell`.
- Switch types: Cisco Catalyst (`cisco_ios`), Cisco Nexus (`cisco_nxos`), Dell PowerConnect, Aruba Mobility Access.
  Most log in over telnet, the core over SSH.
- Reuse the existing readers and parsers (`switches.py`, `snmpwalk.py`, `topology.py`, `portdocs.py`, `lldp.py`,
  `network.py`, `tracker.py`, `analyzer.py`) so the server records exactly what the PC app shows.

## Approaches

- **A. Task Scheduler + IIS site (picked).** One Windows scheduled task per collection runs a collector script. A
  small read-only Flask app (plus the on/off settings) runs in IIS with Windows Authentication. A normal file share for
  the folders. Each run is independent, Windows keeps run history and handles reboots, and IIS does the domain sign-in.
  The project already schedules the Device tracker this way. Cost: several pieces to set up, handled by a setup script.
- **B. One always-running Windows service** doing scheduling, collecting and the website. Not picked: the app would
  have to do its own scheduling, crash recovery and Windows sign-in; Python Windows services are awkward; one stuck
  switch could hold everything up.
- **C. Existing tools** (Oxidized/RANCID, LibreNMS). Not picked: Linux tools, no LibreNMS access, and they wouldn't
  match what the app shows.

## Design

### Collections and intervals (Claude's call, accepted)

> **Changed 2026-12-08 (campus rule, from Jackie):** each collection may run at most once a day, only Monday to
> Friday, only 09:00-17:00. The table below is the original design. The defaults are now status 09:30, macs 10:30,
> nightly (the daily snapshot) 11:30, each business day, and inactive Monday 14:00. The pages set start times only (no
> intervals), and the server refuses any run outside those rules. The README is the current description.

| Collection | Interval | How | What's saved per switch |
|---|---|---|---|
| `status` | every 5 min | SNMP (read-only) | port oper/admin status, speed, error and discard counters, uptime, CPU, temperature/fans/PSU where available |
| `macs` | every hour | SNMP, like the Device tracker | MAC table per port and VLAN, ARP (from the core), LLDP/CDP neighbors |
| `nightly` | daily, 02:00 | CLI `show` commands | running config, stack topology data, VLANs, port docs data, LLDP/CDP neighbors, version/inventory |
| `inactive` | weekly, Sunday 03:00 | CLI | the Port Analyzer's inactive-ports result |

- Each collection can be turned off, or its interval changed, in the web pages. Turning one off disables its scheduled task; the gap is
  recorded.
- Within one run, switches are read a few at a time (proposed: 8 in parallel), with a per-switch time limit, so one
  stuck switch doesn't hold up the run.
- **A run never overlaps itself.** If the previous run of the same collection is still going, the new one exits at once
  and records "skipped: previous run still going". Those skips are what the cost view counts.

### The folders

Under one root on the VM (proposed `D:\PortAnalyzerLogs`, set in the server settings):

```
PortAnalyzerLogs\
  2026-12-08\
    nightly\
      <switch-address>\         config.txt, topology.json, vlans.json, portdocs.json, neighbors.json, version.txt
      changes.md                what changed since the previous nightly, switch by switch, in plain words
      changes.json              the same, for a program
    macs\
      0900\<switch-address>.json   one file per switch per hourly run
    status\
      status.jsonl              one line per switch per 5-minute run (append only)
    runs.jsonl                  every run: collection, start, end, switches ok/failed/skipped, why
  settings-log.jsonl            who turned what on/off, and when
```

- Switch folders are named by the switch's address (stable); the switch list's Name is shown alongside it.
- Text and JSON only, UTF-8. Config files have secrets removed before saving (`username ... secret`,
  `enable secret`, `snmp-server user/community`, `key`, `password` lines masked), the same way the PC app treats
  saved files.
- **Keeping:** `status` and `macs` for 90 days, then deleted by the nightly run; `nightly`, `inactive`, `runs.jsonl`
  and `settings-log.jsonl` kept for good.

### Changes ("what changed since last night")

Per switch, compared with the previous successful nightly snapshot of that switch:
- config lines added/removed (a diff, secrets already masked);
- ports whose VLAN, description, admin state or mode changed;
- stack members added/removed or rebooted (uptime went down);
- neighbors that appeared or disappeared;
- a switch that couldn't be reached tonight (and since when).

`changes.md` is written for a person; `changes.json` for a program or the future AI.

### Logins on the server

- The collector runs as a dedicated service account on the VM.
- The CLI login (username, password, enable secret) and the SNMPv3 login are saved in Windows Credential Manager
  (`keyring`) under that account, entered once through the setup script or the web settings page. They are never shown
  again, written to a file or returned by any page.

### The web pages

Hosted in IIS on the VM, Windows Authentication, allowed only for the department's domain group (configured in setup).
Pages:
- **Days:** a calendar/list of days; each day shows its changes summary and the runs (ok/failed/skipped).
- **Switch:** one switch's history: its nightly snapshots, the changes over time, and its 5-minute status as a simple
  timeline (up/down, errors).
- **Compare:** pick a switch and two dates, see the config diff and port changes between them.
- **Collections:** each collection with an on/off switch, its interval, last run, last run time, disk used per day, and
  overlapping-run skips in the last 7 days. Changes go to `settings-log.jsonl` with the signed-in user's name.
- **Server settings:** the switch list (same CSV format as the PC app's `switches.csv`), the folder root, and whether
  each saved login is set (never the login itself; logins are entered only on the VM, see below).

The pages only read the folders, except for the Collections and Server settings pages, which change the settings and
the scheduled tasks.

### The share

`\\<vm-name>\PortAnalyzerLogs`, read-only, for the same domain group.

### Same repo, same update (asked by Jackie)

- **One repository for both.** The server code lives in this repo (a `server/` folder plus `SetupServer.bat`). A work
  PC and the VM are the same git clone; the PC just never runs the server setup, and the PC app works as before.
- **`update.bat` updates both.** On a PC it does what it does today. On the VM, after `git pull`, it sees the server
  is installed (a marker file the setup writes, `data\server\installed.json`) and also:
  - installs any new libraries into `.venv`;
  - restarts the website (recycles the IIS app pool), so the pages run the new code;
  - re-registers the scheduled tasks only if their definitions changed.
  Collections pick up the new code on their next run; a run already going finishes on the old code.
  Restarting the website needs administrator rights, so on the VM `update.bat` asks to be run as administrator.
- **The server's data is separate.** The server's own settings, switch list and marker live under the repo's `data\`
  folder (gitignored, like the PC's); the logs go to the folder root from the settings (proposed
  `D:\PortAnalyzerLogs`), outside the repo, so a fresh clone or `git clean` never touches the record.

### Running it (no switching between modes)

- **The server has no "start" button.** Once set up, Windows runs it: the scheduled tasks collect on their own, and
  IIS serves the pages from boot. It keeps running after a reboot or sign-out.
- **The PC app still starts with `RunAnalyzer.bat`**, on a work PC or on the VM itself. On the VM both run side by
  side: the PC app on `127.0.0.1:5000` with typed logins and its own `data\` files, the server on the IIS site with
  its saved logins and `data\server\`. Neither touches the other's settings or saved runs.
- **Pausing:** turn collections off on the Collections page (the pages stay up). **Removing:**
  `SetupServer.bat /remove` deletes the scheduled tasks, the IIS site and the share, and leaves the logs and
  `data\server\` in place.

### Setup

`SetupServer.bat` (which runs a PowerShell script), run once as an administrator on the VM:
- installs Python dependencies into the app's own `.venv`;
- creates the service account's scheduled tasks (one per collection);
- creates the IIS site with Windows Authentication for the group;
- creates the read-only share;
- asks for the switch logins and saves them in Credential Manager.

## Left to the builder

- Code layout (a `server/` folder is suggested) and how shared readers are called.
- How IIS runs the Flask app (for example HttpPlatformHandler with waitress, or wfastcgi).
- Exact JSON fields per file; page layout and styling (follow `static/app.css`).
- How the 5-minute status timeline is drawn.

## Calls made after the builder check (Claude's)

- **Logins are entered only through the setup script** (or a small `set-logins` command), run on the VM over RDP. The
  web pages never take a password, so no secret crosses the network even without an HTTPS certificate. The Server
  settings page shows only whether each login is set and when it was last changed.
- **The IIS site runs as the same service account as the collector**, so both see the same Credential Manager and
  the Collections page can turn its own scheduled tasks on and off.
- **Each switch is identified by its address**, not its name. The address is the folder name (e.g. `10.0.5.1`), and
  the name is shown next to it in pages and `changes.md`. A rename doesn't split a switch's history.
- **The server keeps its own switch list** (same CSV format as the PC app's `switches.csv`, imported once from it).
  Names read from switches fill empty Name fields, as in the PC app.

## Answers from Jackie (2026-12-08)

- **Service account:** the team has a dedicated domain account for network tools. The scheduled tasks and the IIS
  app pool run as it, and its Credential Manager holds the switch logins.
- **One CLI login** works for both telnet and SSH. Save one CLI login (username, password, enable secret) plus the
  SNMPv3 login.
- **The VM has git**; Python is being installed. The code goes on as a git clone and is updated with `git pull`, like
  `update.bat` on the work PCs. (Assumed: the VM can reach GitHub and PyPI. If not, the setup script needs an offline
  package folder; that's a small change.)
- **Switch access is not yet known.** Jackie will test telnet/SSH from the VM.

### Following from those (Claude's calls)

- **Setup includes a "check access" step** (`check-access` command): for every switch on the list it tries the CLI
  login and an SNMPv3 read, and prints one line per switch (CLI ok/failed, SNMP ok/failed, why). It's run before
  turning on the collections, and again any time. A collection skips switches it can't reach and says so in
  `runs.jsonl`; it never stops the whole run.
- **Number of switches is unknown, so the intervals are adjustable.** The Collections page lets you change each
  interval (e.g. `status` 5/10/15 min), not just turn it on/off. Defaults as in the table. The cost view (run time,
  overlap skips) shows when an interval is too short.
- **If SNMP isn't allowed on some switches yet,** `status` and `macs` skip them and `check-access` lists them; the
  nightly CLI collection still covers them.
