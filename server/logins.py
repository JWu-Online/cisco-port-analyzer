"""The server's saved switch logins, kept in Windows Credential Manager (never in a file)."""

import getpass

import snmpwalk
import switches
import tracker

SERVICE = "Port Analyzer server"
NAMES = ("cli_username", "cli_password", "cli_secret", "snmp_community", "snmp_auth_password", "snmp_priv_password")
_LABELS = {"cli_username": "Switch login username", "cli_password": "Switch login password",
           "cli_secret": "Enable secret (Enter for none)", "snmp_community": "SNMP community string",
           "snmp_auth_password": "SNMPv3 authentication password", "snmp_priv_password": "SNMPv3 privacy password"}


def saved():
    """Which logins are saved (never their values)."""
    kr = tracker._keyring()
    return {name: bool(kr.get_password(SERVICE, name)) for name in NAMES}


def _get(name):
    return tracker._keyring().get_password(SERVICE, name) or ""


def save(name, value):
    if name in NAMES and value:
        tracker._keyring().set_password(SERVICE, name, value)


def forget_all():
    kr = tracker._keyring()
    for name in NAMES:
        try:
            kr.delete_password(SERVICE, name)
        except Exception:      # noqa: BLE001 - wasn't saved
            pass


def has_cli_login():
    """Is a switch login (username and password) saved? Asks nothing and reads no value out."""
    have = saved()
    return bool(have["cli_username"] and have["cli_password"])


def cli_login():
    """The switch login for CLI collections; a blank secret means 'same as the password'."""
    return switches.Login(username=_get("cli_username"), password=_get("cli_password"), secret=_get("cli_secret"))


def snmp_creds(settings):
    """The SNMP login, in the shape tracker.credentials returns; only the secrets this version needs are read."""
    creds = {"version": settings["version"], "username": settings["username"],
             "auth_protocol": settings["auth_protocol"], "priv_protocol": settings["priv_protocol"]}
    for name in tracker.SECRETS:
        creds[name] = _get("snmp_" + name) if tracker._needed(creds, name) else ""
    return creds


def _choose(input_fn, question, current, choices):
    """Ask until the answer is one of the choices (any case); Enter keeps the current one."""
    by_lower = {c.lower(): c for c in choices}
    while True:
        answer = input_fn(f"{question} ({', '.join(choices)}) [{current}]: ").strip()
        if not answer:
            return current
        if answer.lower() in by_lower:
            return by_lower[answer.lower()]
        print(f"  Pick one of: {', '.join(choices)}")


def ask_snmp(store, input_fn=input):
    """Ask the SNMP version, and for v3 the username and the protocols (none of them secret). Saves them in
    settings.json through the store. Returns the SNMP settings."""
    settings = store.settings()
    snmp = dict(settings["snmp"])
    version = _choose(input_fn, "SNMP version", snmp["version"], ["2c", "3"])
    snmp["version"] = version
    if version == snmpwalk.V3:
        while True:
            name = input_fn(f"SNMPv3 username [{snmp['username']}]: ").strip() or snmp["username"]
            if name:
                break
            print("  SNMPv3 needs a username.")
        snmp["username"] = name
        snmp["auth_protocol"] = _choose(input_fn, "SNMPv3 authentication protocol", snmp["auth_protocol"],
                                        list(snmpwalk.AUTH))
        if snmp["auth_protocol"] == "none":
            snmp["priv_protocol"] = "none"          # SNMPv3 has no privacy without authentication
        else:
            snmp["priv_protocol"] = _choose(input_fn, "SNMPv3 privacy protocol", snmp["priv_protocol"],
                                            list(snmpwalk.PRIV))
    if snmp != settings["snmp"]:
        settings["snmp"] = snmp
        store.save_settings(settings)
    return snmp


def prompt_and_save(input_fn=input, getpass_fn=getpass.getpass, store=None, cli=True):
    """Ask for each login; Enter keeps the saved one. Returns the names that changed. Never prints a secret.
    cli=False leaves the CLI login (username, password, enable secret) alone: only config backup logs in.
    With the store, the SNMP version (and for v3 the username and protocols) comes first and is saved in
    settings.json; then only the SNMP secrets that version needs are asked."""
    changed = []
    snmp = None
    if store is not None:
        before = dict(store.settings()["snmp"])
        snmp = ask_snmp(store, input_fn)
        if snmp != before:
            changed.append("snmp settings")
    have = saved()
    for name in NAMES:
        if not cli and name.startswith("cli_"):
            continue
        if snmp is not None and name.startswith("snmp_") and not tracker._needed(snmp, name[len("snmp_"):]):
            continue
        label = _LABELS[name] + (" [saved, Enter keeps it]" if have[name] else "") + ": "
        value = (input_fn if name == "cli_username" else getpass_fn)(label).strip()
        if value:
            save(name, value)
            changed.append(name)
    return changed
