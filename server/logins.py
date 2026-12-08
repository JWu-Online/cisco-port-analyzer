"""The server's saved switch logins, kept in Windows Credential Manager (never in a file)."""

import getpass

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


def prompt_and_save(input_fn=input, getpass_fn=getpass.getpass):
    """Ask for each login; Enter keeps the saved one. Returns the names that changed. Never prints a secret."""
    have = saved()
    changed = []
    for name in NAMES:
        label = _LABELS[name] + (" [saved, Enter keeps it]" if have[name] else "") + ": "
        value = (input_fn if name == "cli_username" else getpass_fn)(label).strip()
        if value:
            save(name, value)
            changed.append(name)
    return changed
