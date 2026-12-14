"""
The server's command line.

    python -m server collect <status|macs|nightly|inactive|config>
    python -m server check-access           per switch: can the SNMP login read it? (and the CLI login, when
                                            config backup is on)
    python -m server set-logins [--cli]     the SNMP version (v3: username, protocols) into settings.json, then
                                            the SNMP login once; the CLI login too when config backup is on or
                                            --cli is given. They go in Windows Credential Manager
    python -m server import-switches <csv>  replace the switch list
    python -m server tasks sync|definitions
    python -m server web [--dev]            the web pages (IIS starts them; --dev: on 127.0.0.1 for trying out)

Never prints a password.
"""

import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path

import snmpwalk
import switches as sw
import tracker

from . import collect, logins, tasks
from .store import COLLECTIONS, Store, append_jsonl, day_dir

APP_DIR = Path(__file__).resolve().parent.parent


def _store():
    store = Store(os.environ.get("PA_DATA_DIR") or APP_DIR / "data")
    store.dir.mkdir(parents=True, exist_ok=True)
    return store


def cmd_collect(args, readers):
    store = _store()
    try:
        rec = collect.run(args.name, store, readers=readers)
    except Exception as exc:                        # noqa: BLE001 - the run was recorded or couldn't start; say so
        rec = {"collection": args.name, "time": datetime.now().isoformat(timespec="seconds"),
               "error": f"{type(exc).__name__}: {exc}"}
        try:
            append_jsonl(day_dir(store.log_root(), datetime.now()) / "runs.jsonl", rec)
        except Exception:                           # noqa: BLE001 - nowhere to log it; the exit code still says
            pass
        print(f"{args.name}: failed: {rec['error']}")
        return 1
    if rec.get("note"):
        print(f"{args.name}: {rec['note']}")
    else:
        print(f"{args.name}: {rec.get('ok', 0)} ok, {rec.get('failed', 0)} failed")
    return 0


CLI_NOT_USED = "not used (config backup is off)"


def _access(switch, cli, creds, settings, not_used=CLI_NOT_USED):
    """One switch: can the SNMP read and (cli is not None) the CLI login get in? Never raises, never returns a
    secret. cli None: config backup is off, or no switch login is saved, so no CLI session is opened; not_used
    says which."""
    out = {"name": switch.get("name", ""), "cli": "ok" if cli is not None else not_used, "snmp": "ok"}
    if cli is not None:
        try:
            with sw.connect(switch["address"], switch["type"], switch["protocol"], cli, collect.CONNECT_TIMEOUT) as conn:
                prompt = sw.prompt_name(conn)
            out["name"] = out["name"] or prompt or ""
        except Exception as exc:                    # noqa: BLE001
            out["cli"] = f"failed ({sw.friendly_error(exc)})"
    try:
        with collect._session(switch, creds) as session:
            rows = tracker.snmp_walker(session)(tracker.SYS_NAME)
        got = tracker._text(rows[0][1]) if rows else ""
        out["name"] = out["name"] or got
        if not rows:
            out["snmp"] = "failed (no sysName came back)"
    except Exception as exc:                        # noqa: BLE001
        out["snmp"] = f"failed ({collect._why(exc)})"
    return out


def cmd_check_access(args, readers):
    store = _store()
    settings = store.settings()
    rows = store.switches()
    config_on = bool(settings["collections"]["config"]["on"])
    # Config on but no switch login saved: say so; never try a blank login on every switch.
    not_used = CLI_NOT_USED if not config_on else collect.NO_CLI_LOGIN
    use_cli = config_on and logins.has_cli_login()
    cli, creds = (logins.cli_login() if use_cli else None), logins.snmp_creds(settings["snmp"])
    limit = float(settings["snmp_timeout"]) + (float(settings["cli_timeout"]) if use_cli else 0)
    results = collect.for_each_switch(rows, lambda s: _access(s, cli, creds, settings, not_used),
                                      settings["parallel"], limit)
    for r in results:
        d = r["data"] or {}
        if r["status"] == "ok":
            print(f"{r['address']}  {d['name'] or r['name']}  CLI {d['cli']}  SNMP {d['snmp']}")
        else:
            cli_part = f"CLI failed ({r['why']})" if use_cli else f"CLI {not_used}"
            print(f"{r['address']}  {r['name']}  {cli_part}  SNMP failed ({r['why']})")
    return 0


def cmd_set_logins(args, readers):
    store = _store()
    cli = bool(args.cli or store.settings()["collections"]["config"]["on"])
    if not cli:
        print("Config backup is off, so only the SNMP login is asked (add --cli to type the switch login too).")
    changed = logins.prompt_and_save(store=store, cli=cli)
    print("Saved: " + (", ".join(changed) if changed else "nothing changed"))
    return 0


def cmd_import(args, readers):
    try:
        n = _store().import_switches(args.csv)
    except OSError as exc:
        print(f"Couldn't read {args.csv}: {exc}")
        return 1
    except ValueError as exc:                       # no switches in it, or a bad address: the list is unchanged
        print(f"Not imported: {exc}")
        return 1
    print(f"Imported {n} switches")
    return 0


def cmd_tasks(args, readers):
    store = _store()
    if args.action == "sync":
        for line in tasks.sync(store):
            print(line)
    else:
        settings = store.settings()
        print(json.dumps({tasks.task_name(n): tasks.definition(n, settings, str(APP_DIR), sys.executable)
                          for n in COLLECTIONS}, indent=2))
    return 0


def cmd_web(args, readers):
    from . import web                               # Flask is only needed for the pages
    web.serve(_store(), dev=args.dev)
    return 0


def main(argv=None, readers=None):
    parser = argparse.ArgumentParser(prog="python -m server", description="Port Analyzer server collector")
    sub = parser.add_subparsers(dest="command", required=True)
    c = sub.add_parser("collect", help="run one collection now")
    c.add_argument("name", choices=COLLECTIONS)
    c.set_defaults(fn=cmd_collect)
    sub.add_parser("check-access", help="try the saved logins on every switch").set_defaults(fn=cmd_check_access)
    sl = sub.add_parser("set-logins", help="type and save the switch logins (SNMP; CLI too when config backup is on)")
    sl.add_argument("--cli", action="store_true", help="ask for the CLI login even though config backup is off")
    sl.set_defaults(fn=cmd_set_logins)
    i = sub.add_parser("import-switches", help="replace the switch list with a CSV")
    i.add_argument("csv")
    i.set_defaults(fn=cmd_import)
    t = sub.add_parser("tasks", help="scheduled tasks")
    t.add_argument("action", choices=("sync", "definitions"))
    t.set_defaults(fn=cmd_tasks)
    w = sub.add_parser("web", help="serve the web pages (IIS runs this)")
    w.add_argument("--dev", action="store_true", help="on 127.0.0.1 (PA_PORT, default 5001) as a fixed test user")
    w.set_defaults(fn=cmd_web)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:                       # usage errors: argparse exits 2
        return exc.code if isinstance(exc.code, int) else 2
    return args.fn(args, readers)


if __name__ == "__main__":
    sys.exit(main())
