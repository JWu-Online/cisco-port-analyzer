"""
Server collector: storage, logins, changes, collections, commands and pages.

    python tests/test_server.py

No real switch is asked anything (the nightly run talks to pretend switches from tests/mock_switch.py), and
everything is written to temp folders.
"""

import hashlib
import json
import logging
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))
os.environ["PA_DATA_DIR"] = tempfile.mkdtemp(prefix="pa-server-test-")

import server.store as store_mod  # noqa: E402
from server.store import (Store, COLLECTIONS, SWITCH_FIELDS, append_jsonl, day_dir, log_setting_change,  # noqa: E402
                          mask_secrets, prune, record_run, run_lock, switch_dir_name)

import keyring  # noqa: E402
import keyring.backend  # noqa: E402
import keyring.errors  # noqa: E402
from server.logins import (NAMES, cli_login, forget_all, prompt_and_save, save, saved,  # noqa: E402
                           snmp_creds)
from server.changes import _config_file, diff_switch, failed_since, previous_snapshot, write_changes  # noqa: E402

ok = True


def check(label, condition, detail=""):
    global ok
    print(("  PASS  " if condition else "  FAIL  ") + label + (f"   ({detail})" if detail and not condition else ""))
    ok &= bool(condition)
    return bool(condition)


def storage():
    global ok
    print("storage")
    data_dir = Path(tempfile.mkdtemp(prefix="pa-server-data-"))
    root = Path(tempfile.mkdtemp(prefix="pa-server-logs-"))
    st = Store(data_dir)
    ok &= check("log root defaults to D:\\PortAnalyzerLogs", str(st.log_root()) == r"D:\PortAnalyzerLogs")
    ok &= check("default limits: 8 in parallel, 120 s CLI and 30 s SNMP per switch",
                (st.settings()["parallel"], st.settings()["cli_timeout"], st.settings()["snmp_timeout"]) == (8, 120, 30))
    s = st.settings()
    s["log_root"] = str(root)
    st.save_settings(s)
    ok &= check("log root can be changed", st.log_root() == root)
    ok &= check("defaults: each collection's own time limit per switch (I1)",
                {n: st.settings()["collections"][n].get("limit") for n in COLLECTIONS}
                == {"status": 120, "macs": 600, "nightly": 900, "inactive": 900, "config": 900},
                str({n: st.settings()["collections"][n].get("limit") for n in COLLECTIONS}))
    s = st.settings()
    s["collections"]["nightly"]["limit"] = 1800
    st.save_settings(s)
    ok &= check("a saved limit sticks and merges like the other keys",
                st.settings()["collections"]["nightly"]["limit"] == 1800
                and st.settings()["collections"]["nightly"]["at"] == "11:30"
                and st.settings()["collections"]["macs"]["limit"] == 600)
    s["collections"]["nightly"]["limit"] = 900
    st.save_settings(s)
    ok &= check("defaults: every collection off, once a day at its own time inside business hours",
                st.settings()["collections"]["status"] == {"on": False, "at": "09:30", "limit": 120}
                and {n: c["at"] for n, c in st.settings()["collections"].items()}
                == {"status": "09:30", "macs": "10:30", "nightly": "11:30", "inactive": "14:00", "config": "12:30"}
                and st.settings()["collections"]["inactive"]["day"] == "MON"
                and st.settings()["collections"]["config"] == {"on": False, "at": "12:30", "limit": 900}
                and COLLECTIONS == ("status", "macs", "nightly", "inactive", "config")
                and st.settings()["hours"] == {"start": "09:00", "end": "17:00",
                                               "days": ["MON", "TUE", "WED", "THU", "FRI"]}
                and set(st.settings()["collections"]) == set(COLLECTIONS))
    s = st.settings()
    s["collections"]["status"]["on"] = True
    st.save_settings(s)
    ok &= check("a saved setting sticks and the rest stay default",
                st.settings()["collections"]["status"] == {"on": True, "at": "09:30", "limit": 120}
                and st.settings()["collections"]["inactive"]["months"] == 6
                and st.settings()["snmp"]["version"] == "2c")
    ok &= check("settings are in data/server", (data_dir / "server" / "settings.json").exists())

    ok &= check("no switches at first", st.switches() == [])
    rows = [{"address": "10.0.5.1", "type": "cisco", "protocol": "telnet", "building": "B", "location": "Rm 1",
             "name": "sw-é"}]
    st.save_switches(rows)
    ok &= check("switch list round-trips", st.switches() == rows)
    ok &= check("switch list is UTF-8 with a BOM",
                (data_dir / "server" / "switches.csv").read_bytes().startswith(b"\xef\xbb\xbf"))
    ok &= check("switch fields match the PC app",
                SWITCH_FIELDS == ["address", "type", "protocol", "building", "location", "name"])
    src = data_dir / "pc.csv"
    src.write_text("address,type,protocol,building,location,name\n10.1.1.1,cisco,ssh,A,,x\n,,,,,\n10.1.1.2,,,,,\n",
                   encoding="utf-8-sig")
    ok &= check("import returns the count and replaces the list",
                st.import_switches(src) == 2 and [r["address"] for r in st.switches()] == ["10.1.1.1", "10.1.1.2"])
    # M1: a CSV that gives no switches, or a bad address, is refused and the list stays as it was
    before = st.switches()
    for label, text in (("wrong headers (0 rows)", "ip,kind\n10.1.1.9,cisco\n"),
                        ("only empty rows", "address,type\n,,\n"),
                        ("an address of ..", "address,type\n10.1.1.9,cisco\n..,cisco\n"),
                        ("an address of .", "address,type\n.,cisco\n"),
                        ("an address that is all symbols", "address,type\n\\/,cisco\n"),
                        ("an address with a path in it", "address,type\n..\\..\\x,cisco\n")):
        bad = data_dir / "bad.csv"
        bad.write_text(text, encoding="utf-8-sig")
        try:
            st.import_switches(bad)
            refused, why = False, ""
        except ValueError as exc:
            refused, why = True, str(exc)
        ok &= check(f"import refuses {label}, says why, keeps the list",
                    refused and why and "Nothing was imported" in why and st.switches() == before, why)
    from server import store as store_mod, web as web_mod
    ok &= check("one address check, shared by import and the web's switch list",
                hasattr(store_mod, "valid_address") and web_mod.valid_address is store_mod.valid_address
                and store_mod.valid_address("10.0.5.1") and store_mod.valid_address("sw-1.lagcc.cuny.edu")
                and not any(store_mod.valid_address(a) for a in ("", ".", "..", "a..b", "a\\b", "/x", " ")))

    ok &= check("switch folder name is the address", switch_dir_name("10.0.5.1") == "10.0.5.1"
                and switch_dir_name("10.0.5.1:2323") == "10.0.5.1_2323")
    when = datetime(2026, 12, 8, 9, 0, 0)
    ok &= check("day folder", day_dir(root, when) == root / "2026-12-08")
    append_jsonl(root / "x" / "a.jsonl", {"k": "é"})
    ok &= check("append_jsonl makes parents and writes one UTF-8 line",
                (root / "x" / "a.jsonl").read_text("utf-8") == '{"k": "é"}\n')

    rec = record_run(root, "status", when, when + timedelta(seconds=30), [
        {"address": "10.1.1.1", "name": "a", "status": "ok", "why": ""},
        {"address": "10.1.1.2", "name": "b", "status": "failed", "why": "timed out"},
        {"address": "10.1.1.3", "name": "c", "status": "skipped", "why": "previous run still going"}], note="n")
    line = json.loads((root / "2026-12-08" / "runs.jsonl").read_text("utf-8").splitlines()[-1])
    ok &= check("run log line", line["failed"] == 1 and line["ok"] == 1 and line["skipped"] == 1
                and line["seconds"] == 30 and line["collection"] == "status" and line["note"] == "n"
                and line["switches"][1]["why"] == "timed out" and rec == line)
    log_setting_change(root, "DOMAIN\\jwu", "status.on", False, True, when)
    chg = json.loads((root / "settings-log.jsonl").read_text("utf-8").splitlines()[-1])
    ok &= check("setting change is logged", chg["user"] == "DOMAIN\\jwu" and chg["old"] is False and chg["new"] is True)

    with run_lock(data_dir, "status") as got1:
        with run_lock(data_dir, "status") as got2:
            ok &= check("a run never overlaps itself", got1 and not got2)
        with run_lock(data_dir, "macs") as got3:
            ok &= check("another collection isn't blocked", got3)
    ok &= check("the lock is released afterwards", not (data_dir / "server" / "locks" / "status.lock").exists())
    stale = data_dir / "server" / "locks" / "status.lock"
    stale.write_text("999999", encoding="utf-8")
    with run_lock(data_dir, "status") as got:
        ok &= check("a lock left by a dead process is taken over", got)
        ok &= check("the new lock holds our PID", stale.read_text("utf-8") == str(os.getpid()))
    stale.write_text(str(os.getpid()), encoding="utf-8")
    with run_lock(data_dir, "status") as got:
        ok &= check("a lock held by a running process is respected", not got)
    ok &= check("a lock we didn't get isn't deleted", stale.exists())
    # I5: a PID can be reused after a reboot, so a lock from before the last boot, or older than a day, is stale
    from server import store as store_mod
    day_old = time.time() - 25 * 3600
    os.utime(str(stale), (day_old, day_old))
    with run_lock(data_dir, "status") as got:
        ok &= check("a lock older than 24 h is taken over even though its PID is running", got)
    stale.write_text(str(os.getpid()), encoding="utf-8")
    real_boot = store_mod.boot_time
    store_mod.boot_time = lambda: time.time() - 3600                      # booted an hour ago
    try:
        before_boot = time.time() - 7200
        os.utime(str(stale), (before_boot, before_boot))
        with run_lock(data_dir, "status") as got:
            ok &= check("a lock from before the last boot is taken over even though its PID is running", got)
        stale.write_text(str(os.getpid()), encoding="utf-8")                   # written after the boot
        with run_lock(data_dir, "status") as got:
            ok &= check("a lock from after the boot with a live PID is still respected", not got)
    finally:
        store_mod.boot_time = real_boot
    boot = store_mod.boot_time()
    ok &= check("boot time: on Windows from GetTickCount64 (in the past), elsewhere not checked",
                (boot is not None and 0 < boot < time.time()) if sys.platform == "win32" else boot is None, str(boot))
    stale.unlink()

    cfg = ("username netops privilege 15 secret 9 $9$abc\nenable secret 5 $1$xyz\nsnmp-server community s3cr3t RO\n"
           "snmp-server user mon grp v3 auth sha AuthPass priv aes 128 PrivPass\ntacacs-server key 7 0822455D\n"
           " key 7 1234ABCD\nusername admin password 0 plain encrypted\nradius-server key mykey\n"
           "key chain KC\n interface Gi1/0/1\n description keep me\n")
    cfg += ("ntp authentication-key 1 md5 NTPSECRET 7\n ip ospf message-digest-key 1 md5 7 OSPFSECRET\n"
            "enable secret level 15 5 $1$LVLSECRET\ncrypto key generate rsa modulus 2048\n key 1\n"
            "tacacs-server host 10.1.1.1 key TACHOST\n key-string 7 CHAINSECRET\n")
    m = mask_secrets(cfg)
    ok &= check("md5 keys and secret level are masked, structure kept",
                not any(x in m for x in ("NTPSECRET", "OSPFSECRET", "LVLSECRET", "TACHOST", "CHAINSECRET"))
                and "ntp authentication-key 1 md5 <removed>" in m
                and " ip ospf message-digest-key 1 md5 7 <removed>" in m
                and "enable secret level 15 5 <removed>" in m)
    must_mask = [   # (line, the secret that must be gone)
        ("username netops privilege 15 secret 9 $9$abc", "$9$abc"), ("enable secret 5 $1$xyz", "$1$xyz"),
        ("enable secret level 15 5 $1$LVL", "$1$LVL"), ("enable password level 5 7 0822455D", "0822455D"),
        ("snmp-server community s3cr3t RO", "s3cr3t"),
        ("username admin password encrypted DELLHASH privilege 15", "DELLHASH"), ("username admin password DELLHASH level 15 encrypted", "DELLHASH"),
        ("enable password level 15 encrypted DELLHASH", "DELLHASH"), ("tacacs-server key encrypted DELLKEY", "DELLKEY"),
        ("snmp-server community encrypted DELLCOMM ro", "DELLCOMM"), ("passphrase encrypted DELLPASS", "DELLPASS"),
        ("snmp-server user mon grp v3 auth sha AuthPass priv aes 128 PrivPass", "AuthPass"),
        ("snmp-server user mon grp v3 auth sha AuthPass priv aes 128 PrivPass", "PrivPass"),
        ("snmp-server host 10.1.1.1 version 2c TRAPCOMM", "TRAPCOMM"),
        ("tacacs-server key 7 0822455D", "0822455D"), ("tacacs-server host 10.1.1.1 key TACHOST", "TACHOST"),
        (" key 7 1234ABCD", "1234ABCD"), ("radius-server key mykey", "mykey"),
        ("username admin password 0 plain encrypted", "plain"), (" password 12345", "12345"),
        ("ntp authentication-key 1 md5 NTPSECRET 7", "NTPSECRET"),
        (" ip ospf message-digest-key 1 md5 7 OSPFSECRET", "OSPFSECRET"),
        ("crypto isakmp key SEKRET1 address 10.0.0.1", "SEKRET1"),
        (" ip ospf authentication-key 7 OSPFPLAIN", "OSPFPLAIN"),
        (" client 10.0.0.2 server-key DYNKEY", "DYNKEY"), (" key-string 7 CHAINSECRET", "CHAINSECRET"),
        (" pre-shared-key PSK123", "PSK123"), ("key config-key password-encrypt MASTERKEY", "MASTERKEY"),
        # C1: the lines the final review found leaking (NX-OS, HSRP/GLBP/VRRP, Aruba, Dell)
        ("snmp-server user admin network-admin auth md5 0x11aa priv 0x22bb localizedkey", "0x11aa"),
        ("snmp-server user admin network-admin auth md5 0x11aa priv 0x22bb localizedkey", "0x22bb"),
        ("snmp-server user admin network-admin auth sha 0x33cc priv aes-128 0x44dd localizedkey", "0x33cc"),
        ("snmp-server user admin network-admin auth sha 0x33cc priv aes-128 0x44dd localizedkey", "0x44dd"),
        (" standby 1 authentication md5 key-string 7 HSRPK", "HSRPK"),
        (" glbp 1 authentication md5 key-string GLBPK", "GLBPK"),
        ("    authentication md5 key-string NXHSRPK", "NXHSRPK"),          # NX-OS: under hsrp 1
        ("    authentication text NXTEXTK", "NXTEXTK"),                   # NX-OS: under hsrp 1 / vrrp 1
        (" standby 1 authentication STBYPLAIN", "STBYPLAIN"),
        (" standby authentication STBYNOGRP", "STBYNOGRP"),
        (" standby 1 authentication text STBYTEXT", "STBYTEXT"),
        (" vrrp 1 authentication text VRRPK", "VRRPK"),
        (" vrrp 1 authentication md5 key-string VRRPMD5", "VRRPMD5"),
        ("mgmt-user admin root 3a1f8c0d9e7b6a5f", "3a1f8c0d9e7b6a5f"),
        ("snmp-server user u auth-prot sha ARUBAAUTH priv-prot AES ARUBAPRIV", "ARUBAAUTH"),
        ("snmp-server user u auth-prot sha ARUBAAUTH priv-prot AES ARUBAPRIV", "ARUBAPRIV"),
        ('snmp-server community "DELL COMM2" rw', "DELL"),
        ('snmp-server community "DELL COMM2" rw', "COMM2"),
        ('snmp-server host 10.1.1.1 "DELL TRAP" traps v2', "TRAP"),
        ("snmp-server user u grp auth-sha-key DELLSHAK priv-des-key DELLDESK", "DELLSHAK"),
        ("snmp-server user u grp auth-sha-key DELLSHAK priv-des-key DELLDESK", "DELLDESK"),
        ("snmp-server user u grp auth-md5-key DELLMD5K", "DELLMD5K"),
        ("snmp-server user u grp auth-sha DELLSHAP priv-des DELLDESP", "DELLSHAP"),
        ("snmp-server user u grp auth-sha DELLSHAP priv-des DELLDESP", "DELLDESP"),
    ]
    ok &= check("every line in the must-be-masked list loses its secret",
                all(secret not in mask_secrets(line) and "<removed>" in mask_secrets(line) for line, secret in must_mask),
                str([l for l, sec in must_mask if sec in mask_secrets(l)]))
    must_stay = ["crypto key generate rsa modulus 2048", "key chain OSPF", " key 1", "crypto key zeroize rsa",
                 "crypto key pubkey-chain rsa", "key config-key password-encrypt", " description uplink to core",
                 "interface Gi1/0/1", "no service password-encryption",
                 # 802.1X, AAA, OSPF and HSRP lines that only look like they might hold a secret
                 " authentication port-control auto", " authentication host-mode multi-auth",
                 " authentication order dot1x mab", "aaa authentication login default group tacacs+ local",
                 " ip ospf authentication message-digest", " ip ospf authentication null",
                 " standby 1 ip 10.0.0.1", " standby 1 priority 110", " standby 1 preempt",
                 "radius-server host 10.1.1.1 auth-port 1812 acct-port 1813"]
    ok &= check("every line in the must-stay list is unchanged", all(mask_secrets(l) == l for l in must_stay),
                str([l for l in must_stay if mask_secrets(l) != l]))
    shapes = {   # the structure around a secret is kept, so a config diff still reads
        "snmp-server user admin network-admin auth md5 0x11aa priv 0x22bb localizedkey":
            "snmp-server user admin network-admin auth md5 <removed> priv <removed> localizedkey",
        " standby 1 authentication md5 key-string 7 HSRPK": " standby 1 authentication md5 key-string <removed>",
        " glbp 1 authentication md5 key-string GLBPK": " glbp 1 authentication md5 key-string <removed>",
        " vrrp 1 authentication text VRRPK": " vrrp 1 authentication text <removed>",
        "mgmt-user admin root 3a1f8c0d9e7b6a5f": "mgmt-user admin root <removed>",
        "snmp-server user u auth-prot sha ARUBAAUTH priv-prot AES ARUBAPRIV":
            "snmp-server user u auth-prot sha <removed> priv-prot AES <removed>",
        'snmp-server community "DELL COMM2" rw': "snmp-server community <removed> rw",
        "snmp-server user u grp auth-sha-key DELLSHAK priv-des-key DELLDESK":
            "snmp-server user u grp auth-sha-key <removed> priv-des-key <removed>",
    }
    ok &= check("vendor secret lines keep their shape around <removed>",
                all(mask_secrets(l) == want for l, want in shapes.items()),
                str({l: mask_secrets(l) for l, want in shapes.items() if mask_secrets(l) != want}))
    vendor_cfg = "\n".join(line for line, _ in must_mask)
    masked_cfg = mask_secrets(vendor_cfg)
    ok &= check("no secret token survives anywhere in a config made of every must-mask line",
                not [sec for _, sec in must_mask if sec in masked_cfg],
                str([sec for _, sec in must_mask if sec in masked_cfg]))
    ok &= check("crypto key generate and a bare key id are left alone",
                "crypto key generate rsa modulus 2048" in m and "\n key 1\n" in m)
    ok &= check("mask secrets", not any(x in m for x in ("$9$abc", "$1$xyz", "s3cr3t", "AuthPass", "PrivPass",
                                                          "0822455D", "1234ABCD", "plain", "mykey"))
                and "username netops privilege 15 secret <removed>" in m)
    ok &= check("masking keeps the rest of the config",
                "snmp-server user mon grp v3 auth sha <removed> priv aes 128 <removed>" in m
                and "key chain KC" in m and " description keep me" in m and m.count("\n") == cfg.count("\n"))

    for name, days in (("old", 100), ("recent", 89)):
        d = root / (datetime(2026, 12, 8) - timedelta(days=days)).strftime("%Y-%m-%d")
        for sub in ("status", "macs", "nightly", "inactive"):
            (d / sub).mkdir(parents=True)
            (d / sub / "f.txt").write_text("x")
        (d / "runs.jsonl").write_text("{}\n")
    old = root / (datetime(2026, 12, 8) - timedelta(days=100)).strftime("%Y-%m-%d")
    recent = root / (datetime(2026, 12, 8) - timedelta(days=89)).strftime("%Y-%m-%d")
    gone = prune(root, datetime(2026, 12, 8))
    ok &= check("prune removes old status and macs", not (old / "status").exists() and not (old / "macs").exists()
                and len(gone) == 2)
    ok &= check("prune keeps nightly, inactive and runs.jsonl",
                (old / "nightly" / "f.txt").exists() and (old / "inactive" / "f.txt").exists()
                and (old / "runs.jsonl").exists() and (root / "settings-log.jsonl").exists())
    ok &= check("prune leaves an 89-day-old day alone",
                all((recent / s).exists() for s in ("status", "macs", "nightly", "inactive")))


class FakeKeyring(keyring.backend.KeyringBackend):
    """In-memory backend: nothing touches the real Credential Manager."""
    priority = 1

    def __init__(self):
        self.items = {}

    def get_password(self, service, username):
        return self.items.get((service, username))

    def set_password(self, service, username, password):
        self.items[(service, username)] = password

    def delete_password(self, service, username):
        if (service, username) not in self.items:
            raise keyring.errors.PasswordDeleteError("not saved")
        del self.items[(service, username)]


def logins():
    global ok
    print("logins")
    fake = FakeKeyring()
    keyring.set_keyring(fake)
    st = Store(Path(tempfile.mkdtemp(prefix="pa-server-data-")))
    ok &= check("nothing saved at first", not any(saved().values()) and set(saved()) == set(NAMES))
    save("cli_username", "netops"); save("cli_password", "pw")
    ok &= check("saved says which, never the values", saved()["cli_password"] is True
                and "pw" not in json.dumps(saved()))
    ok &= check("stored under the server's own service name", ("Port Analyzer server", "cli_password") in fake.items)
    ok &= check("blank enable secret = the password", cli_login().secret in ("", "pw"))
    save("cli_secret", "en")
    lg = cli_login()
    ok &= check("CLI login read back", (lg.username, lg.password, lg.secret) == ("netops", "pw", "en"))
    ok &= check("SNMP creds in tracker's shape", set(snmp_creds(st.settings()["snmp"])) ==
                {"version", "username", "auth_protocol", "priv_protocol", "community", "auth_password", "priv_password"})
    save("snmp_community", "public")
    save("snmp_auth_password", "authpw")
    c = snmp_creds(st.settings()["snmp"])
    ok &= check("v2c needs only the community", c["community"] == "public" and c["auth_password"] == ""
                and c["priv_password"] == "")
    v3 = dict(st.settings()["snmp"], version="3", username="mon", auth_protocol="SHA", priv_protocol="none")
    c = snmp_creds(v3)
    ok &= check("v3 reads the auth password, skips the unneeded ones",
                c["auth_password"] == "authpw" and c["priv_password"] == "" and c["community"] == "")

    typed, hidden, shown = iter(["newuser"]), iter(["", "newen", "", "", ""]), []
    changed = prompt_and_save(input_fn=lambda p: shown.append(p) or next(typed),
                              getpass_fn=lambda p: next(hidden))
    ok &= check("prompt: Enter keeps the saved one, returns what changed", changed == ["cli_username", "cli_secret"],
                str(changed))
    ok &= check("prompt saved the new values", fake.items[("Port Analyzer server", "cli_username")] == "newuser"
                and fake.items[("Port Analyzer server", "cli_secret")] == "newen"
                and fake.items[("Port Analyzer server", "cli_password")] == "pw")
    ok &= check("prompt never prints a secret", not any("pw" in p or "newen" in p for p in shown))

    # I3: with the store, it asks the SNMP version first; for v3 the username and protocols too (not secret),
    # saves those in settings.json, then asks only for the secrets that version needs
    forget_all()
    st3 = Store(Path(tempfile.mkdtemp(prefix="pa-server-data-")))
    asked, hidden_asked = [], []

    def ask(answers):
        it = iter(answers)
        return lambda p: asked.append(p) or next(it)

    def ask_hidden(answers):
        it = iter(answers)
        return lambda p: hidden_asked.append(p) or next(it)
    typed = ["4", "3", "monv3", "sha-1024", "sha-256", "aes-256", "admin"]      # a bad version and protocol re-ask
    secrets = ["pw", "", "AUTH-V3-PW", "PRIV-V3-PW"]
    changed = prompt_and_save(input_fn=ask(typed), getpass_fn=ask_hidden(secrets), store=st3)
    ok &= check("set-logins v3: version, username and protocols saved in settings.json (names as snmpwalk has them)",
                st3.settings()["snmp"] == {"version": "3", "username": "monv3", "auth_protocol": "SHA-256",
                                           "priv_protocol": "AES-256"}, str(st3.settings()["snmp"]))
    ok &= check("set-logins: the SNMP version is the first question", "version" in asked[0].lower(), str(asked))
    ok &= check("set-logins v3: asks the auth and priv passwords, never the community",
                not any("community" in p.lower() for p in hidden_asked) and len(hidden_asked) == 4
                and fake.items[("Port Analyzer server", "snmp_auth_password")] == "AUTH-V3-PW"
                and fake.items[("Port Analyzer server", "snmp_priv_password")] == "PRIV-V3-PW", str(hidden_asked))
    ok &= check("set-logins v3: says the SNMP settings changed, never a secret in a prompt",
                "snmp settings" in changed and not any("PW" in p for p in asked + hidden_asked), str(changed))
    ok &= check("set-logins v3: the saved creds are what the collections use",
                snmp_creds(st3.settings()["snmp"])["auth_password"] == "AUTH-V3-PW")
    del asked[:], hidden_asked[:]
    changed = prompt_and_save(input_fn=ask(["", "", "", "", ""]), getpass_fn=ask_hidden(["", "", "", ""]), store=st3)
    ok &= check("set-logins: Enter keeps the SNMP version, username and protocols",
                st3.settings()["snmp"]["version"] == "3" and st3.settings()["snmp"]["username"] == "monv3"
                and st3.settings()["snmp"]["auth_protocol"] == "SHA-256" and changed == []
                and "[3]" in asked[0] and any("[monv3]" in p for p in asked), str(asked))
    del asked[:], hidden_asked[:]
    prompt_and_save(input_fn=ask(["3", "", "none", ""]), getpass_fn=ask_hidden(["", ""]), store=st3)
    ok &= check("set-logins v3 with no authentication: no privacy either, and no SNMP password asked",
                st3.settings()["snmp"]["auth_protocol"] == "none" and st3.settings()["snmp"]["priv_protocol"] == "none"
                and not any("snmp" in p.lower() for p in hidden_asked), str(hidden_asked))
    del asked[:], hidden_asked[:]
    prompt_and_save(input_fn=ask(["2c", ""]), getpass_fn=ask_hidden(["", "", "COMM-V2"]), store=st3)
    ok &= check("set-logins v2c: no username or protocol questions, only the community is asked",
                st3.settings()["snmp"]["version"] == "2c" and len(asked) == 2
                and [p for p in hidden_asked if "snmp" in p.lower()] == [hidden_asked[-1]]
                and "community" in hidden_asked[-1].lower()
                and fake.items[("Port Analyzer server", "snmp_community")] == "COMM-V2", str(hidden_asked))

    # SNMP only: no CLI question, nothing CLI saved or changed
    forget_all()
    del asked[:], hidden_asked[:]
    changed = prompt_and_save(input_fn=ask(["2c"]), getpass_fn=ask_hidden(["COMM-ONLY"]), store=st3, cli=False)
    ok &= check("set-logins without the CLI login asks only the SNMP version and community",
                len(asked) == 1 and len(hidden_asked) == 1 and "community" in hidden_asked[0].lower()
                and not any("switch login" in p.lower() or "enable" in p.lower() for p in asked + hidden_asked)
                and not any(k[1].startswith("cli_") for k in fake.items)
                and fake.items[("Port Analyzer server", "snmp_community")] == "COMM-ONLY", str(asked + hidden_asked))

    forget_all()
    ok &= check("forget_all clears everything", not any(saved().values()))
    forget_all()
    ok &= check("forget_all with nothing saved is fine", True)


def _snap(root, day, address, name, config, rows, uptime, members=None, neighbors=()):
    """Build one nightly snapshot folder by hand, in the agreed format (meta.json last)."""
    d = day_dir(root, datetime.strptime(day, "%Y-%m-%d")) / "nightly" / switch_dir_name(address)
    d.mkdir(parents=True)
    (d / "config.txt").write_text(config, encoding="utf-8")
    (d / "portdocs.json").write_text(json.dumps(rows), encoding="utf-8")
    (d / "neighbors.json").write_text(json.dumps(list(neighbors)), encoding="utf-8")
    meta = {"address": address, "name": name, "type": "cisco_ios", "when": day + "T02:00:00",
            "uptime_seconds": uptime, "members": members or {}}
    (d / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
    return d


def changes():
    global ok
    print("changes")
    root = Path(tempfile.mkdtemp(prefix="pa-server-changes-"))
    row = lambda port, vlan, desc="", status="connected", tagged="": {
        "interface": port, "vlan": vlan, "description": desc, "status": status, "tagged": tagged}
    cfg_old = ("Current configuration : 1000 bytes\n! Last configuration change at 01:00\ninterface Gi1/0/5\n"
               " switchport access vlan 20\nntp clock-period 111\n")
    cfg_new = ("Current configuration : 1010 bytes\n! Last configuration change at 02:00\ninterface Gi1/0/5\n"
               " switchport access vlan 30\nntp clock-period 222\n")
    nb = lambda local, name, port: {"local": local, "name": name, "port": port, "ip": "", "source": "CDP"}
    two = {"1": {"model": "A", "uptime_seconds": 90000}, "2": {"model": "A", "uptime_seconds": 90000}}
    old = _snap(root, "2026-12-06", "10.0.5.1", "sw1", cfg_old,
                [row("Gi1/0/5", "20", "desk"), row("Gi1/0/6", "10"), row("Gi1/0/7", "10"), row("Gi1/0/8", "10")],
                90000, two, [nb("Gi1/0/48", "core", "Te1/1"), nb("Gi1/0/47", "ap1", "Gi0")])
    # a bad snapshot (no meta.json) must be skipped
    (day_dir(root, datetime(2026, 12, 7)) / "nightly" / "10.0.5.9").mkdir(parents=True)
    _snap(root, "2026-12-07", "10.0.5.1", "sw1", cfg_old, [row("Gi1/0/5", "20")], 100000)
    _snap(root, "2026-12-06", "10.0.5.2", "sw2", cfg_old, [], 5000)
    new = _snap(root, "2026-12-08", "10.0.5.1", "sw1", cfg_new,
                [row("Gi1/0/5", "30", "desk 2"), row("Gi1/0/6", "10", status="disabled"),
                 row("Gi1/0/7", "Trunk", tagged="10, 20"), row("Gi1/0/8", "10")],
                300, {"1": {"model": "A", "uptime_seconds": 300}},
                [nb("Gi1/0/48", "core", "Te1/1"), nb("Gi1/0/46", "phone", "Port 1")])
    d = diff_switch(old, new)
    ok &= check("config lines added/removed", d["config"]["added"] == [" switchport access vlan 30"]
                and d["config"]["removed"] == [" switchport access vlan 20"], str(d["config"]))
    ok &= check("port VLAN change named", {"port": "Gi1/0/5", "what": "vlan", "old": "20", "new": "30"} in d["ports"])
    ok &= check("description change named", {"port": "Gi1/0/5", "what": "description", "old": "desk", "new": "desk 2"} in d["ports"])
    ok &= check("shut port named as admin", {"port": "Gi1/0/6", "what": "admin", "old": "connected", "new": "disabled"} in d["ports"])
    ok &= check("trunk change named as mode", {"port": "Gi1/0/7", "what": "mode", "old": "10", "new": "Trunk"} in d["ports"])
    ok &= check("untouched port not listed", not any(p["port"] == "Gi1/0/8" for p in d["ports"]))
    ok &= check("reboot noticed from uptime going down", d["rebooted"])
    ok &= check("a lost stack member is listed", len(d["members"]) == 1 and "2" in d["members"][0], str(d["members"]))
    ok &= check("neighbors appeared and gone", d["neighbors"]["appeared"] == ["Gi1/0/46 phone (Port 1)"]
                and d["neighbors"]["gone"] == ["Gi1/0/47 ap1 (Gi0)"], str(d["neighbors"]))
    ok &= check("first snapshot isn't a wall of changes", diff_switch(None, new)["first_snapshot"]
                and not diff_switch(None, new)["config"]["added"])
    ok &= check("same-day re-run compares with an earlier day", previous_snapshot(root, "10.0.5.1", "2026-12-08")
                .parent.parent.name == "2026-12-07")
    ok &= check("no earlier snapshot gives None", previous_snapshot(root, "10.0.5.1", "2026-12-06") is None)
    nocfg = Path(tempfile.mkdtemp(prefix="pa-server-nocfg-"))
    _snap(nocfg, "2026-12-07", "10.0.6.1", "sw6", cfg_old, [row("Gi1/0/5", "20")], 1000)
    (_snap(nocfg, "2026-12-08", "10.0.6.1", "sw6", cfg_old, [row("Gi1/0/5", "30")], 2000) / "config.txt").unlink()
    write_changes(nocfg, "2026-12-08", [{"address": "10.0.6.1", "name": "sw6"}], {})
    md6 = (nocfg / "2026-12-08" / "nightly" / "changes.md").read_text("utf-8")
    ok &= check("a snapshot without config.txt (SNMP nightly) never shows the old config as removed",
                "Configuration:" not in md6 and "removed:" not in md6 and "VLAN 20 -> 30" in md6, md6)
    back = diff_switch(previous_snapshot(nocfg, "10.0.6.1", "2026-12-08"),
                       nocfg / "2026-12-08" / "nightly" / "10.0.6.1")
    ok &= check("no config on either side: an empty config diff", back["config"] == {"added": [], "removed": []},
                str(back["config"]))
    # config backup lives in <day>/config/<switch>/config.txt; older days kept it in nightly/<switch>/config.txt
    mixed = Path(tempfile.mkdtemp(prefix="pa-server-mixed-"))

    def put_config(day, address, text):
        d = day_dir(mixed, datetime.strptime(day, "%Y-%m-%d")) / "config" / switch_dir_name(address)
        d.mkdir(parents=True)
        (d / "config.txt").write_text(text, encoding="utf-8")

    def set_meta(folder, **kw):
        m = json.loads((folder / "meta.json").read_text("utf-8"))
        m.update(kw)
        (folder / "meta.json").write_text(json.dumps(m), encoding="utf-8")
    _snap(mixed, "2026-12-05", "10.0.7.1", "sw7", cfg_old, [row("Gi1/0/5", "20")], 1000)          # old layout
    (_snap(mixed, "2026-12-06", "10.0.7.1", "sw7", cfg_old, [row("Gi1/0/5", "20")], 2000) / "config.txt").unlink()
    (_snap(mixed, "2026-12-08", "10.0.7.1", "sw7", cfg_old, [row("Gi1/0/5", "20")], 3000) / "config.txt").unlink()
    put_config("2026-12-08", "10.0.7.1", cfg_new)                                               # new layout
    ok &= check("_config_file: the config folder first, else the old nightly one, else None",
                _config_file(mixed, "2026-12-08", "10.0.7.1") == mixed / "2026-12-08" / "config" / "10.0.7.1" / "config.txt"
                and _config_file(mixed, "2026-12-05", "10.0.7.1") == mixed / "2026-12-05" / "nightly" / "10.0.7.1" / "config.txt"
                and _config_file(mixed, "2026-12-06", "10.0.7.1") is None)
    write_changes(mixed, "2026-12-08", [{"address": "10.0.7.1", "name": "sw7"}], {})
    md7 = (mixed / "2026-12-08" / "nightly" / "changes.md").read_text("utf-8")
    ok &= check("config diff across an old-layout day and a new-layout day (skipping a day with no config)",
                "added: switchport access vlan 30" in md7 and "removed: switchport access vlan 20" in md7, md7)
    _snap(mixed, "2026-12-09", "10.0.7.1", "sw7", cfg_new, [row("Gi1/0/5", "20")], 4000)
    put_config("2026-12-09", "10.0.7.1", cfg_new)
    both_new = diff_switch(mixed / "2026-12-08" / "nightly" / "10.0.7.1", mixed / "2026-12-09" / "nightly" / "10.0.7.1")
    ok &= check("two new-layout days with the same config: nothing changed", both_new["config"] ==
                {"added": [], "removed": []} and not both_new["config_note"], str(both_new))
    # no config text on the day, but config_changed_s says it changed since the last snapshot
    note = Path(tempfile.mkdtemp(prefix="pa-server-note-"))
    (_snap(note, "2026-12-08", "10.0.8.1", "sw8", cfg_old, [row("Gi1/0/5", "20")], 1000) / "config.txt").unlink()
    for day, secs in (("2026-12-09", 3600), ("2026-12-10", 10 * 86400), ("2026-12-11", None)):
        f = _snap(note, day, "10.0.8.1", "sw8", cfg_old, [row("Gi1/0/5", "20")], 1000)
        (f / "config.txt").unlink()
        set_meta(f, config_changed_s=secs)
    said = "The configuration changed (turn on config backup to see what)."
    for day, expect in (("2026-12-09", True), ("2026-12-11", False)):
        write_changes(note, day, [{"address": "10.0.8.1", "name": "sw8"}], {})
        md8 = (note / day / "nightly" / "changes.md").read_text("utf-8")
        ok &= check(f"config_changed_s on {day}: the 'configuration changed' sentence {'appears' if expect else 'is absent'}",
                    (said in md8) == expect, md8)
    ok &= check("config_changed_s from before the last snapshot is not a new change",
                not diff_switch(note / "2026-12-09" / "nightly" / "10.0.8.1",
                                note / "2026-12-10" / "nightly" / "10.0.8.1")["config_note"])
    d8 = json.loads((note / "2026-12-09" / "nightly" / "changes.json").read_text("utf-8"))
    ok &= check("that note counts as a change (the switch is listed)", len(d8) == 1 and d8[0]["config_note"] == said, str(d8))
    ok &= check("a folder without meta.json is not a good snapshot", previous_snapshot(root, "10.0.5.9", "2026-12-08") is None)
    q = diff_switch(old, old)
    ok &= check("quiet switch has no changes", not q["ports"] and not q["rebooted"] and not q["config"]["added"])

    # unreachable streak: sw2 good on 12-06, failed 12-07 and 12-08; sw1 ok throughout
    for day, st2 in (("2026-12-06", "ok"), ("2026-12-07", "failed"), ("2026-12-08", "failed")):
        t = datetime.strptime(day, "%Y-%m-%d") + timedelta(hours=2)
        record_run(root, "nightly", t, t + timedelta(minutes=5),
                   [{"address": "10.0.5.1", "name": "sw1", "status": "ok", "why": ""},
                    {"address": "10.0.5.2", "name": "sw2", "status": st2, "why": "timeout" if st2 == "failed" else ""}])
    since = failed_since(root, "10.0.5.2", "2026-12-08")
    ok &= check("unreachable streak: since the first failed night", since == "2026-12-07", since)
    ok &= check("a switch that was fine tonight has no streak", failed_since(root, "10.0.5.1", "2026-12-08") == "")
    u = diff_switch(previous_snapshot(root, "10.0.5.2", "2026-12-08"), None, since)
    ok &= check("unreachable diff carries the date", u["unreachable_since"] == "2026-12-07" and not u["first_snapshot"])

    switches = [{"address": "10.0.5.1", "name": "sw1"}, {"address": "10.0.5.2", "name": "sw2"},
                {"address": "10.0.5.3", "name": "sw3"}]
    _snap(root, "2026-12-08", "10.0.5.3", "sw3", cfg_new, [], 10)
    write_changes(root, "2026-12-08", switches, {"10.0.5.2": since})
    nd = day_dir(root, datetime(2026, 12, 8)) / "nightly"
    md = (nd / "changes.md").read_text(encoding="utf-8")
    js = json.loads((nd / "changes.json").read_text(encoding="utf-8"))
    ok &= check("changes.md names the unreachable switch first with its date",
                "## sw2 (10.0.5.2)" in md and "## sw1 (10.0.5.1)" in md
                and md.index("## sw2 (10.0.5.2)") < md.index("## sw1 (10.0.5.1)")
                and "unreachable since 2026-12-07" in md, md)
    ok &= check("changes.md lists the VLAN change in words", "Gi1/0/5" in md and "20" in md and "30" in md)
    ok &= check("a first snapshot says so, not a wall", "sw3" in md and "first snapshot" in md.lower())
    ok &= check("changes.json lists switches with something to say",
                sorted(x["address"] for x in js) == ["10.0.5.1", "10.0.5.2", "10.0.5.3"], str([x["address"] for x in js]))
    write_changes(root, "2026-12-08", [], {})
    ok &= check("nothing changed says so", "No changes." in (nd / "changes.md").read_text(encoding="utf-8")
                and json.loads((nd / "changes.json").read_text(encoding="utf-8")) == [])


def _status_walk(tables):
    """A made-up SNMP walk for the status reader: {oid: [(index, value)]}."""
    return lambda oid, vlan=None: tables.get(oid, [])


def _closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def collections():
    global ok
    print("collections")
    from server import collect
    keyring.set_keyring(FakeKeyring())
    data_dir = Path(tempfile.mkdtemp(prefix="pa-server-data-"))
    root = Path(tempfile.mkdtemp(prefix="pa-server-logs-"))
    st = Store(data_dir)
    s = st.settings()
    s["log_root"] = str(root)
    for name in COLLECTIONS:
        s["collections"][name]["on"] = True
    st.save_settings(s)
    st.save_switches([{"address": a, "type": "cisco_ios", "protocol": "telnet", "building": "", "location": "",
                       "name": n} for a, n in (("10.0.0.1", "sw1"), ("10.0.0.2", ""), ("10.0.0.3", "sw3"))])
    NOW = datetime(2026, 12, 8, 9, 5)                                       # a Tuesday, inside business hours
    (root / "2026-07-01" / "status").mkdir(parents=True)                    # older than 90 days: pruned

    def new_day():
        """Each collection runs once a day; these checks run several on one date, so forget today's real runs."""
        runs = root / "2026-12-08" / "runs.jsonl"
        if runs.exists():
            runs.unlink()

    # status ----------------------------------------------------------------
    fake = {"status": lambda sw, creds, s: {"uptime": 100, "ports": {"Gi1/0/1": {"oper": "up"}}}}
    rec = collect.run("status", st, now=NOW, readers=fake)
    ok &= check("the day's first run prunes old status/macs", not (root / "2026-07-01" / "status").exists())
    lines = (root / "2026-12-08/status/status.jsonl").read_text("utf-8").splitlines()
    ok &= check("status: one line per switch", len(lines) == len(st.switches()), str(lines))
    first = json.loads(lines[0])
    ok &= check("status line holds time, address, name, uptime, cpu and ports",
                set(first) == {"time", "address", "name", "uptime", "cpu", "ports"} and first["address"] == "10.0.0.1"
                and first["name"] == "sw1" and first["uptime"] == 100 and first["ports"]["Gi1/0/1"]["oper"] == "up",
                str(first))
    ok &= check("status: the run is recorded", rec["ok"] == 3 and rec["collection"] == "status" and json.loads(
        (root / "2026-12-08/runs.jsonl").read_text("utf-8").splitlines()[-1]) == rec)

    slow = {"status": lambda sw, c, s: time.sleep(5) if sw["address"] == "10.0.0.2" else {"ports": {}}}
    s = st.settings()
    s["collections"]["status"]["limit"] = 1
    st.save_settings(s)
    new_day()
    started = time.monotonic()
    rec = collect.run("status", st, now=NOW, readers=slow)
    ok &= check("slow switch: the others finish, it's recorded as timed out",
                rec["ok"] == len(st.switches()) - 1 and any("timed out" in s["why"] for s in rec["switches"]), str(rec))
    ok &= check("slow switch: the run doesn't wait for it", time.monotonic() - started < 4)
    ok &= check("timed out says after how long",
                [s["why"] for s in rec["switches"] if s["address"] == "10.0.0.2"] == ["timed out after 1 s"])

    # I1: each collection's own limit is the per-switch time limit (not cli_timeout / snmp_timeout)
    limits = {}
    real_each = collect.for_each_switch

    def spy(rows, fn, parallel, limit):
        limits[current[0]] = limit
        return []
    s = st.settings()
    for name, lim in (("status", 77), ("macs", 66), ("nightly", 55), ("inactive", 44), ("config", 33)):
        s["collections"][name]["limit"] = lim
    s["cli_timeout"], s["snmp_timeout"] = 5, 3
    st.save_settings(s)
    save("cli_username", "netops"); save("cli_password", "sw-pass")      # config needs a saved login to run
    collect.for_each_switch = spy
    try:
        for name in COLLECTIONS:
            current = [name]
            collect.run(name, st, now=NOW - timedelta(days=400), readers={name: lambda *a: {}})
    finally:
        collect.for_each_switch = real_each
    ok &= check("run passes the collection's own limit to for_each_switch",
                limits == {"status": 77.0, "macs": 66.0, "nightly": 55.0, "inactive": 44.0, "config": 33.0},
                str(limits))
    s = st.settings()
    for name in COLLECTIONS:
        s["collections"][name]["limit"] = {"status": 1, "macs": 600, "nightly": 900, "inactive": 900,
                                           "config": 900}[name]
    st.save_settings(s)

    def broken(sw, c, s):
        if sw["address"] == "10.0.0.3":
            raise RuntimeError("bad answer\nsecond line")
        return {"ports": {}}
    new_day()
    rec = collect.run("status", st, now=NOW, readers={"status": broken})
    ok &= check("a reader that raises fails only that switch, with a short why",
                rec["ok"] == 2 and rec["failed"] == 1 and rec["switches"][2]["why"] == "bad answer", str(rec))

    def boom(*a):
        raise AssertionError("a switch was read")
    s = st.settings()
    s["collections"]["macs"]["on"] = False
    st.save_settings(s)
    off = collect.run("macs", st, now=NOW, readers={"macs": boom})
    ok &= check("turned off: no switch is read", off["note"] == "turned off" and off["switches"] == [])
    new_day()
    with run_lock(data_dir, "status") as got:
        rec = collect.run("status", st, now=NOW, readers={"status": boom})
    ok &= check("overlap: second run skips", got and rec.get("skipped_overlap") is True
                and rec["note"] == "skipped: previous run still going" and rec["switches"] == [])

    # the once-a-day rule: once a day, weekdays, business hours, whatever started the run
    new_day()
    first = collect.run("status", st, now=NOW, readers={"status": lambda sw, c, s: {"ports": {}}})
    again = collect.run("status", st, now=NOW + timedelta(hours=2), readers={"status": boom})
    ok &= check("once a day: a second run the same day reads nothing and says why",
                first["ok"] == 3 and again["switches"] == [] and again["note"] == "skipped: already ran today (once a day only)",
                str(again))
    for when, why in ((datetime(2026, 12, 12, 10, 0), "not a business day"),          # Saturday
                      (datetime(2026, 12, 13, 10, 0), "not a business day"),          # Sunday
                      (datetime(2026, 12, 9, 8, 59), "outside business hours"),
                      (datetime(2026, 12, 9, 17, 0), "outside business hours"),
                      (datetime(2026, 12, 9, 2, 0), "outside business hours")):
        rec = collect.run("status", st, now=when, readers={"status": boom})
        ok &= check(f"no run at {when:%a %H:%M}: {why}", rec["switches"] == [] and rec["note"].startswith("skipped: " + why)
                    and "Monday to Friday, 09:00 to 17:00" in rec["note"], rec["note"])
    rec = collect.run("status", st, now=datetime(2026, 12, 9, 16, 59), readers={"status": lambda sw, c, s: {"ports": {}}})
    ok &= check("a run at 16:59 on a weekday goes ahead", rec["ok"] == 3 and not rec["note"], str(rec))
    errored = root / "2026-12-10" / "runs.jsonl"
    errored.parent.mkdir(parents=True, exist_ok=True)
    errored.write_text(json.dumps({"collection": "status", "error": "crashed"}) + "\n" + json.dumps(
        {"collection": "status", "note": "skipped: previous run still going"}) + "\n", encoding="utf-8")
    ok &= check("a crashed or skipped run doesn't use up the day", not store_mod.ran_today(
        root, "status", datetime(2026, 12, 10, 12, 0)))
    s = st.settings()
    s["hours"] = {"start": "08:00", "end": "16:00", "days": ["MON", "TUE", "WED", "THU", "FRI", "SAT"]}
    st.save_settings(s)
    ok &= check("business hours can be set in settings.json", st.settings()["hours"]["start"] == "08:00"
                and store_mod.why_not_now(st.settings()["hours"], datetime(2026, 12, 12, 8, 30)) == "")
    for bad in ({"start": "9am"}, {"start": "18:00", "end": "09:00"}, {"days": ["FUNDAY"]}, {"days": []}, "x"):
        s["hours"] = bad
        st.save_settings(s)
        ok &= check(f"bad business hours fall back to the defaults: {bad}", st.settings()["hours"] == store_mod.HOURS)
    del s["hours"]
    st.save_settings(s)

    # the status reader itself, on made-up tables
    tables = {
        collect.SYS_UPTIME: [((0,), 123456)],
        collect.IF_NAME: [((1,), b"Gi1/0/1"), ((2,), b"Gi1/0/2")],
        collect.IF_ADMIN: [((1,), 1), ((2,), 2)], collect.IF_OPER: [((1,), 1), ((2,), 2)],
        collect.IF_SPEED: [((1,), 1000), ((2,), 0)], collect.IF_IN_ERR: [((1,), 5)], collect.IF_OUT_ERR: [((1,), 6)],
        collect.IF_IN_DISC: [((1,), 7)], collect.IF_OUT_DISC: [((1,), 8)], collect.CISCO_CPU_5MIN: [((1,), 12)],
    }
    r = collect.read_status(_status_walk(tables))
    ok &= check("status reader: uptime in seconds, CPU, each port's state and counters",
                r["uptime"] == 1234 and r["cpu"] == 12 and r["ports"]["Gi1/0/1"] == {
                    "admin": "up", "oper": "up", "speed": 1000, "in_err": 5, "out_err": 6, "in_disc": 7,
                    "out_disc": 8} and r["ports"]["Gi1/0/2"]["admin"] == "down", str(r))
    ok &= check("status reader: no CPU table gives None", collect.read_status(_status_walk(
        {k: v for k, v in tables.items() if k != collect.CISCO_CPU_5MIN}))["cpu"] is None)

    # macs and inactive (readers injected) ----------------------------------
    s = st.settings()
    s["collections"]["macs"]["on"] = True
    st.save_settings(s)
    new_day()
    rec = collect.run("macs", st, now=NOW, readers={"macs": lambda sw, c, s: {
        "name": sw["name"] or "learned-" + sw["address"][-1], "hostname": "", "macs": [{"mac": "aaaa.bbbb.cccc"}]}})
    mac_file = root / "2026-12-08" / "macs" / "0905" / "10.0.0.1.json"
    ok &= check("macs: one file per switch under the hour and minute",
                rec["ok"] == 3 and mac_file.exists()
                and json.loads(mac_file.read_text("utf-8"))["macs"] == [{"mac": "aaaa.bbbb.cccc"}])
    seen = {}
    rec = collect.run("inactive", st, now=NOW, readers={"inactive": lambda sw, lg, s: seen.setdefault(
        "months", s["collections"]["inactive"]["months"]) and seen.setdefault("now", s.get("_now"))
        and seen.setdefault("seen", s.get("_seen")) is not None
        and {"hostname": "", "ports": [{"port": "Gi1/0/1"}]}})
    inactive_file = root / "2026-12-08" / "inactive" / "10.0.0.2.json"
    ok &= check("inactive: one file per switch, months from the settings",
                rec["ok"] == 3 and inactive_file.exists() and seen["months"] == 6)
    ok &= check("inactive: the reader gets the run's now and the status history read once (_now, _seen)",
                seen.get("now") == NOW and isinstance(seen.get("seen"), dict), str(seen))

    # nightly and inactive over SNMP: made-up tables, and a CLI login that must never be opened ----------
    import snmpread
    import snmp_samples as S
    import switches as swmod
    from mock_switch import MockCLI, SSHSwitch, TelnetSwitch
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)    # the pretend SSH server's hang-up isn't news
    stack = S.catalyst_stack()
    stack[None][snmpread.SYS_UPTIME + ".0"] = 400 * 8640000          # up 400 days: long enough for "Inactive"
    stack[None][snmpread.SNMP_ENGINE_TIME + ".0"] = 400 * 86400
    tables = {"10.0.1.11": stack, "10.0.2.12": S.dell(), "10.0.0.1": S.nexus()}
    switches = [
        {"address": "10.0.1.11", "type": "cisco_ios", "protocol": "telnet", "building": "C", "location": "",
         "name": ""},
        {"address": "10.0.2.12", "type": "dell_powerconnect", "protocol": "telnet", "building": "B",
         "location": "", "name": "keep-me"},
        {"address": "10.0.0.1", "type": "cisco_nxos", "protocol": "ssh", "building": "M", "location": "",
         "name": ""},
        {"address": "10.0.9.9", "type": "cisco_ios", "protocol": "telnet", "building": "", "location": "",
         "name": "dead"},
    ]
    st.save_switches(switches)
    save("snmp_community", "COMMUNITY-SECRET")
    asked, logged_in = [], []

    def fake_read(switch, creds, snmp_settings):
        asked.append((switch["address"], creds.get("community"), snmp_settings))
        if switch["address"] not in tables:
            return snmpread._empty(switch, "No answer from the switch.")
        return snmpread.read_facts(S.walker(tables[switch["address"]]), switch)

    def no_login(*a, **k):
        logged_in.append(a[0] if a else "?")
        raise OSError("a CLI session was opened")
    real_read, real_connect, real_collect_connect = snmpread.read, swmod.connect, collect.sw.connect
    snmpread.read, swmod.connect, collect.sw.connect = fake_read, no_login, no_login
    try:
        old_day = root / "2026-11-01" / "nightly"
        old_day.mkdir(parents=True)
        night = datetime(2026, 12, 8, 11, 30)
        rec = collect.run("nightly", st, now=night)
        ok &= check("nightly: three switches read over SNMP, the one that doesn't answer failed with why",
                    rec["ok"] == 3 and rec["failed"] == 1 and rec["switches"][3]["status"] == "failed"
                    and "No answer" in rec["switches"][3]["why"], str(rec))
        ok &= check("nightly: one SNMP read per switch, with the SNMP login and collect.SNMP",
                    sorted(a for a, _, _ in asked) == sorted(s["address"] for s in switches)
                    and all(c == "COMMUNITY-SECRET" and t == collect.SNMP for _, c, t in asked), str(asked))
        ok &= check("nightly: never logs in (telnet/SSH)", logged_in == [], str(logged_in))
        sw_dir = root / "2026-12-08" / "nightly" / switch_dir_name(switches[0]["address"])
        ok &= check("nightly: topology, vlans, portdocs, neighbors, version, meta written; no config.txt",
                    all((sw_dir / f).exists() for f in ("topology.json", "vlans.json", "portdocs.json",
                                                         "neighbors.json", "meta.json", "version.txt"))
                    and not (sw_dir / "config.txt").exists(), str(list(sw_dir.iterdir())))
        ok &= check("nightly: no secret in any saved file", not any(
            "COMMUNITY-SECRET" in p.read_text("utf-8") for p in sw_dir.iterdir()))
        facts = snmpread.read_facts(S.walker(stack), switches[0])
        meta = json.loads((sw_dir / "meta.json").read_text("utf-8"))
        ok &= check("nightly: meta.json in the agreed format, with config_changed_s",
                    set(meta) == {"address", "name", "type", "when", "uptime_seconds", "members", "config_changed_s"}
                    and meta["name"] == "C449_2960S" and meta["type"] == "cisco_ios"
                    and meta["when"] == "2026-12-08T11:30:00" and meta["uptime_seconds"] == 400 * 86400
                    and isinstance(meta["config_changed_s"], int)
                    and meta["config_changed_s"] == facts["config_changed_s"]
                    and meta["members"] == {"1": {"model": "WS-C2960S-48FPS-L", "uptime_seconds": None},
                                            "2": {"model": "WS-C2960S-48LPS-L", "uptime_seconds": None}}, str(meta))
        version = (sw_dir / "version.txt").read_text("utf-8")
        ok &= check("nightly: version.txt is sysDescr and one line per chassis (model serial version)",
                    version.splitlines()[0].startswith("Cisco IOS Software, C2960S")
                    and "WS-C2960S-48FPS-L FOC1111A1AA 15.2(2)E" in version.splitlines()
                    and "WS-C2960S-48LPS-L FOC2222B2BB 15.2(2)E" in version.splitlines(), version)
        rows = json.loads((sw_dir / "portdocs.json").read_text("utf-8"))
        ok &= check("nightly: port docs rows keyed by interface",
                    rows and all("interface" in r and "vlan" in r and "status" in r for r in rows)
                    and not any(k.startswith("_") for r in rows for k in r), str(rows[:2]))
        topo = json.loads((sw_dir / "topology.json").read_text("utf-8"))
        ok &= check("nightly: Stack topology page data from build_stack_snmp", isinstance(topo, dict)
                    and topo.get("members"), str(topo)[:300])
        nbs = json.loads((sw_dir / "neighbors.json").read_text("utf-8"))
        ok &= check("nightly: neighbors from CDP and LLDP, each with its local port, name and their port",
                    {n["name"] for n in nbs} >= {"SEP001122334401", "AP-C449-1", "CORE-1"}
                    and all({"local", "name", "port"} <= set(n) for n in nbs)
                    and any(n["local"] == "Gi1/0/1" and n["name"] == "SEP001122334401" for n in nbs), str(nbs))
        ok &= check("nightly: VLAN names", json.loads((sw_dir / "vlans.json").read_text("utf-8")).get("10") == "Data")
        dell_dir = root / "2026-12-08" / "nightly" / switch_dir_name(switches[1]["address"])
        dmeta = json.loads((dell_dir / "meta.json").read_text("utf-8"))
        dfacts = snmpread.read_facts(S.walker(tables["10.0.2.12"]), switches[1])
        ok &= check("nightly: Dell snapshot with its uptime and members",
                    (dell_dir / "portdocs.json").exists() and (dell_dir / "topology.json").exists()
                    and dmeta["uptime_seconds"] == dfacts["uptime_s"]
                    and set(dmeta["members"]) == {str(m["number"]) for m in dfacts["members"]}
                    and not (dell_dir / "config.txt").exists(), str(dmeta))
        nx_dir = root / "2026-12-08" / "nightly" / switch_dir_name(switches[2]["address"])
        nmeta = json.loads((nx_dir / "meta.json").read_text("utf-8"))
        ok &= check("nightly: Nexus gets version, VLANs, port docs, neighbors and meta (no stack page, no config)",
                    json.loads((nx_dir / "vlans.json").read_text("utf-8")) == {"10": "Data", "20": "Voice"}
                    and isinstance(json.loads((nx_dir / "neighbors.json").read_text("utf-8")), list)
                    and "NX-OS" in (nx_dir / "version.txt").read_text("utf-8")
                    and not (nx_dir / "topology.json").exists() and (nx_dir / "portdocs.json").exists()
                    and not (nx_dir / "config.txt").exists()
                    and nmeta["name"] == "CORE-1" and nmeta["uptime_seconds"] == 1234567, str(nmeta))
        ok &= check("nightly: nothing saved for the switch that didn't answer",
                    not (root / "2026-12-08" / "nightly" / switch_dir_name(switches[3]["address"])).exists())
        md = (root / "2026-12-08" / "nightly" / "changes.md").read_text("utf-8")
        ok &= check("nightly: changes.md written, the unreachable switch named with tonight's date",
                    "unreachable since 2026-12-08" in md and "## dead" in md and "First snapshot" in md, md)
        names = {r["address"]: r["name"] for r in st.switches()}
        ok &= check("nightly: names learned fill only empty names",
                    names["10.0.1.11"] == "C449_2960S" and names["10.0.2.12"] == "keep-me"
                    and names["10.0.0.1"] == "CORE-1" and names["10.0.9.9"] == "dead", str(names))

        # inactive: the SNMP check, with the server's own status history -----------------------------
        real_now = datetime.now()
        yesterday = real_now - timedelta(days=1)
        status_file = day_dir(root, yesterday) / "status" / "status.jsonl"
        append_jsonl(status_file, {"time": yesterday.isoformat(timespec="seconds"), "address": "10.0.1.11",
                                   "name": "", "uptime": 1, "cpu": None,
                                   "ports": {"GigabitEthernet2/0/1": {"oper": "up"}}})
        append_jsonl(day_dir(root, NOW - timedelta(days=2)) / "status" / "status.jsonl",
                     {"time": (NOW - timedelta(days=2)).isoformat(), "address": "10.0.2.12", "ports": {}})
        new_day()
        asked.clear()
        opened = []
        import builtins
        real_open = builtins.open

        def counting_open(path, *a, **k):
            if str(path).endswith("status.jsonl"):
                opened.append(str(path))
            return real_open(path, *a, **k)
        collect.open = counting_open                   # the module's own open, ahead of the builtin
        try:
            rec = collect.run("inactive", st, now=NOW)
        finally:
            del collect.open
        ok &= check("inactive: each status.jsonl is opened once per run, not once per switch",
                    len(opened) >= 2 and len(opened) == len(set(opened)), str(opened))
        saved_settings = (data_dir / "server" / "settings.json").read_text("utf-8")
        ok &= check("inactive: _root, _now and _seen never reach settings.json",
                    not any(k in saved_settings for k in ('"_root"', '"_now"', '"_seen"')))
        ok &= check("inactive: read over SNMP, never logs in", rec["ok"] == 3 and rec["failed"] == 1
                    and logged_in == [] and len(asked) == 4, str(rec))
        info = json.loads((root / "2026-12-08" / "inactive" / "10.0.1.11.json").read_text("utf-8"))
        by_port = {p["port"]: p for p in info["ports"]}
        plain = snmpread.check_switch(switches[0], {}, 6, collect.SNMP,
                                      facts=snmpread.read_facts(S.walker(stack), switches[0]))
        ok &= check("inactive: without history Gi2/0/1 is Inactive (never used in 400 days)",
                    {p["port"]: p for p in plain["ports"]}["Gi2/0/1"]["result"] == "INACTIVE")
        ok &= check("inactive: a port seen up in yesterday's status.jsonl is Active",
                    by_port["Gi2/0/1"]["result"] == "ACTIVE" and "earlier runs" in by_port["Gi2/0/1"]["how"]
                    and info["protocol"] == "snmp", str(by_port.get("Gi2/0/1")))
    finally:
        snmpread.read, swmod.connect, collect.sw.connect = real_read, real_connect, real_collect_connect

    # seen_up on its own -----------------------------------------------------------------------------
    hist = Path(tempfile.mkdtemp(prefix="pa-server-seen-"))
    t0 = datetime(2026, 12, 1, 10, 0)
    f1 = day_dir(hist, t0) / "status" / "status.jsonl"
    append_jsonl(f1, {"time": "2026-12-01T10:00:00", "address": "10.0.0.5",
                      "ports": {"GigabitEthernet1/0/1": {"oper": "up"}, "Gi1/0/2": {"oper": "down"}}})
    with open(f1, "a", encoding="utf-8") as f:
        f.write("not json at all\n{\"time\": \"bad\", \"address\": \"10.0.0.5\", \"ports\": {\"Gi1/0/9\": {\"oper\": \"up\"}}}\n"
                "[1, 2]\n{\"address\": \"10.0.0.5\", \"time\": \"2026-12-01T11:00:00\", \"ports\": \"x\"}\n")
    append_jsonl(f1, {"time": "2026-12-01T12:00:00", "address": "10.0.0.6", "ports": {"Gi1/0/3": {"oper": "up"}}})
    append_jsonl(day_dir(hist, t0 + timedelta(days=2)) / "status" / "status.jsonl",
                 {"time": "2026-12-03T09:30:00", "address": "10.0.0.5", "ports": {"Gi1/0/1": {"oper": "up"}}})
    append_jsonl(day_dir(hist, t0 - timedelta(days=5)) / "status" / "status.jsonl",
                 {"time": "2026-11-26T09:30:00", "address": "10.0.0.5", "ports": {"Gi1/0/4": {"oper": "up"}}})
    (hist / "not-a-day").mkdir()
    seen = collect.seen_up(hist, "10.0.0.5", datetime(2026, 11, 30))
    every = collect.seen_up_all(hist, datetime(2026, 11, 30))
    ok &= check("seen_up_all: every switch at once", every.get("10.0.0.6") == {"Gi1/0/3": datetime(2026, 12, 1, 12)}
                and every.get("10.0.0.5") == seen, str(every))
    ok &= check("seen_up: latest time up per port, short names, only this switch, only since; bad lines skipped",
                seen == {"Gi1/0/1": datetime(2026, 12, 3, 9, 30)}, str(seen))
    ok &= check("seen_up: no history is empty", collect.seen_up(hist / "nowhere", "10.0.0.5", t0) == {})

    # config: the only collection that logs in -------------------------------------------------------
    cisco = TelnetSwitch(MockCLI("DEMO-IDF-E3", {
        "show running-config": "Building configuration...\n!\nhostname DEMO-IDF-E3\n"
                               "username netops privilege 15 secret 9 $9$FAKE-SECRET-HASH\n!\n"
                               "snmp-server community FAKE-COMMUNITY RO\nend\n"},
        start_enabled=False, enable_secret="en-secret"), "netops", "sw-pass")
    nexus = SSHSwitch(MockCLI("CORE-9", {
        "show running-config": "!Command: show running-config\nhostname CORE-9\n"
                               "username admin password 5 $5$NX-FAKE-SECRET role network-admin\n"}),
        "netops", "sw-pass")
    blank = TelnetSwitch(MockCLI("BLANK-1", {}), "netops", "sw-pass")
    cswitches = [
        {"address": f"127.0.0.1:{cisco.port}", "type": "cisco_ios", "protocol": "telnet", "building": "",
         "location": "", "name": ""},
        {"address": f"127.0.0.1:{nexus.port}", "type": "cisco_nxos", "protocol": "ssh", "building": "",
         "location": "", "name": "keep-me"},
        {"address": f"127.0.0.1:{blank.port}", "type": "cisco_ios", "protocol": "telnet", "building": "",
         "location": "", "name": "blank"},
        {"address": f"127.0.0.1:{_closed_port()}", "type": "cisco_ios", "protocol": "telnet", "building": "",
         "location": "", "name": "dead"},
    ]
    st.save_switches(cswitches)
    save("cli_username", "netops"); save("cli_password", "sw-pass"); save("cli_secret", "en-secret")
    logins_seen = []
    real_config = collect.READERS["config"]
    spy = {"config": lambda sw_, login, s_: logins_seen.append(login) or real_config(sw_, login, s_)}
    new_day()
    rec = collect.run("config", st, now=NOW, readers=spy)
    ok &= check("config: two copied, the empty one and the unreachable one failed with why",
                rec["ok"] == 2 and rec["failed"] == 2
                and rec["switches"][2]["why"] == "the running config came back empty"
                and rec["switches"][3]["status"] == "failed", str(rec))
    ok &= check("config: given the CLI login, not the SNMP one",
                len(logins_seen) == 4 and all(isinstance(lg, swmod.Login) and lg.username == "netops" for lg in logins_seen), str(logins_seen))
    cfg_dir = root / "2026-12-08" / "config" / switch_dir_name(cswitches[0]["address"])
    config_txt = (cfg_dir / "config.txt").read_text("utf-8")
    ok &= check("config: saved under config/<switch>/config.txt with secrets removed",
                "FAKE-SECRET-HASH" not in config_txt and "<removed>" in config_txt
                and "FAKE-COMMUNITY" not in config_txt and "hostname DEMO-IDF-E3" in config_txt, config_txt)
    nx_cfg = (root / "2026-12-08" / "config" / switch_dir_name(cswitches[1]["address"]) / "config.txt")
    ok &= check("config: Nexus over SSH, masked too", nx_cfg.exists()
                and "NX-FAKE-SECRET" not in nx_cfg.read_text("utf-8") and "hostname CORE-9" in nx_cfg.read_text("utf-8"))
    ok &= check("config: nothing saved for the failed ones", not (
        root / "2026-12-08" / "config" / switch_dir_name(cswitches[2]["address"])).exists() and not (
        root / "2026-12-08" / "config" / switch_dir_name(cswitches[3]["address"])).exists())
    ok &= check("config: only show running-config was sent",
                [c for c in cisco.cli.commands if c.startswith("show")] == ["show running-config"], str(cisco.cli.commands))
    names = {r["address"]: r["name"] for r in st.switches()}
    ok &= check("config: the prompt's name fills an empty name only",
                names[cswitches[0]["address"]] == "DEMO-IDF-E3" and names[cswitches[1]["address"]] == "keep-me",
                str(names))
    for server in (cisco, nexus, blank):
        server.stop()


def config_in_changes():
    """I-2: with config backup on, the day's changes.md shows the config diff (config runs after nightly)."""
    global ok
    print("config diffs in the daily changes")
    from server import collect
    keyring.set_keyring(FakeKeyring())
    save("cli_username", "netops")
    save("cli_password", "sw-pass")
    data_dir = Path(tempfile.mkdtemp(prefix="pa-server-cfgdiff-"))
    root = Path(tempfile.mkdtemp(prefix="pa-server-cfgdiff-logs-"))
    st = Store(data_dir)
    s = st.settings()
    s["log_root"] = str(root)
    for name in ("nightly", "config"):
        s["collections"][name]["on"] = True
    st.save_settings(s)
    st.save_switches([{"address": a, "type": "cisco_ios", "protocol": "telnet", "building": "", "location": "",
                       "name": n} for a, n in (("10.0.4.1", "sw1"), ("10.0.4.2", "sw2"), ("10.0.4.3", "sw3"))])
    cfg = lambda vlan: f"Current configuration : 100 bytes\ninterface Gi1/0/5\n switchport access vlan {vlan}\nend\n"
    state = {"changed": None, "uptime": 1000, "dead": set(), "configs": {}}

    def nightly(sw, creds, settings):
        if sw["address"] in state["dead"]:
            raise RuntimeError("No answer from the switch.")
        return {"version": "", "vlans": {}, "neighbors": [], "hostname": sw["name"],
                "uptime_seconds": state["uptime"], "members": {}, "config_changed_s": state["changed"],
                "topology": None, "portdocs": [], "problem": ""}

    def config(sw, login, settings):
        text = state["configs"].get(sw["address"])
        if text is None:
            raise RuntimeError("refused")
        return {"config": text, "hostname": sw["name"]}
    readers = {"nightly": nightly, "config": config}
    day1, day2, day3 = datetime(2026, 12, 7), datetime(2026, 12, 8), datetime(2026, 12, 9)
    state["configs"] = {"10.0.4.1": cfg(20), "10.0.4.2": cfg(20), "10.0.4.3": cfg(20)}
    collect.run("nightly", st, now=day1.replace(hour=11, minute=30), readers=readers)
    collect.run("config", st, now=day1.replace(hour=12, minute=30), readers=readers)

    state.update(changed=600, uptime=1000 + 86400, dead={"10.0.4.3"})
    collect.run("nightly", st, now=day2.replace(hour=11, minute=30), readers=readers)
    md = (root / "2026-12-08" / "nightly" / "changes.md").read_text("utf-8")
    ok &= check("before today's config run, config on: the note says the backup hasn't run, not 'turn it on'",
                "turn on config backup" not in md
                and "The configuration changed (the config backup didn't run or failed today)." in md, md)
    state["configs"] = {"10.0.4.1": cfg(30), "10.0.4.3": cfg(20)}           # sw2's config backup fails today
    rec = collect.run("config", st, now=day2.replace(hour=12, minute=30), readers=readers)
    md = (root / "2026-12-08" / "nightly" / "changes.md").read_text("utf-8")
    sections = {block.split(" (")[0]: block for block in md.split("## ")[1:]}
    ok &= check("after nightly then config on the same day: changes.md lists the added and removed lines",
                rec["ok"] == 2 and "- removed: switchport access vlan 20" in sections.get("sw1", "")
                and "- added: switchport access vlan 30" in sections.get("sw1", ""), md)
    ok &= check("no 'turn on config backup' note once that day's config.txt exists", "turn on config backup" not in md,
                md)
    ok &= check("a switch whose config backup failed today says so",
                "The configuration changed (the config backup didn't run or failed today)." in sections.get("sw2", ""),
                md)
    ok &= check("the switch that failed nightly is still listed as unreachable (from nightly's run record)",
                "unreachable since 2026-12-08" in sections.get("sw3", ""), md)
    cj = json.loads((root / "2026-12-08" / "nightly" / "changes.json").read_text("utf-8"))
    ok &= check("changes.json has the config lines too", any(d["address"] == "10.0.4.1" and d["config"]["added"]
                                                            == [" switchport access vlan 30"] for d in cj), str(cj))

    state["configs"] = {"10.0.4.1": cfg(40)}
    try:
        collect.run("config", st, now=day3.replace(hour=12, minute=30), readers=readers)
        md3 = (root / "2026-12-09" / "nightly" / "changes.md").read_text("utf-8")
        crashed = ""
    except Exception as exc:                    # noqa: BLE001
        md3, crashed = "", f"{type(exc).__name__}: {exc}"
    ok &= check("a config run on a day with no nightly snapshot: no crash, and the config diff is still there",
                not crashed and "- added: switchport access vlan 40" in md3
                and "- removed: switchport access vlan 30" in md3, crashed or md3)


NO_CLI_LOGIN = "skipped: no switch login saved (run set-logins --cli on the VM)"


def config_needs_login():
    """I-3: config backup with no saved CLI login records a skip and contacts no switch."""
    global ok
    print("config backup with no saved switch login")
    import switches as swmod
    from server import collect
    keyring.set_keyring(FakeKeyring())
    save("snmp_community", "COMMUNITY-SECRET")              # only the SNMP login, as SetupServer.bat leaves it
    data_dir = Path(tempfile.mkdtemp(prefix="pa-server-nologin-"))
    root = Path(tempfile.mkdtemp(prefix="pa-server-nologin-logs-"))
    st = Store(data_dir)
    s = st.settings()
    s["log_root"] = str(root)
    s["collections"]["config"]["on"] = True
    st.save_settings(s)
    st.save_switches([{"address": "10.0.4.1", "type": "cisco_ios", "protocol": "telnet", "building": "",
                       "location": "", "name": "sw1"}])
    opened = []

    def never(*a, **k):
        opened.append(a[0] if a else "?")
        raise AssertionError("a CLI session was opened")
    real = (swmod.connect, collect.sw.connect, collect.for_each_switch)
    swmod.connect = collect.sw.connect = never
    collect.for_each_switch = lambda *a, **k: never("for_each_switch")
    try:
        try:
            rec = collect.run("config", st, now=datetime(2026, 12, 8, 12, 30))
        except Exception as exc:             # noqa: BLE001
            rec = {"note": f"{type(exc).__name__}: {exc}", "switches": None}
    finally:
        swmod.connect, collect.sw.connect, collect.for_each_switch = real
    ok &= check("config on, no CLI login saved: the run is recorded as skipped and says why",
                rec.get("note") == NO_CLI_LOGIN and rec.get("switches") == [], str(rec))
    ok &= check("config on, no CLI login saved: no switch is contacted", opened == [], str(opened))
    runs = (root / "2026-12-08" / "runs.jsonl")
    ok &= check("the skip is in runs.jsonl", runs.exists() and NO_CLI_LOGIN in runs.read_text("utf-8"))
    ok &= check("the skip doesn't use up the day", not store_mod.ran_today(root, "config", datetime(2026, 12, 8, 13)))
    ok &= check("the skip took no run lock", not any((data_dir).rglob("*.lock")), str(list(data_dir.rglob("*"))))
    save("cli_username", "netops")                          # a username alone isn't a login
    rec = collect.run("config", st, now=datetime(2026, 12, 8, 12, 31), readers={"config": never})
    ok &= check("a username without a password is still no login", rec.get("note") == NO_CLI_LOGIN and opened == [],
                str(rec))


def daily_prune():
    """M6: pruning runs once a day from whichever collection runs first, so it still happens with nightly off."""
    global ok
    print("daily prune")
    from server import collect
    keyring.set_keyring(FakeKeyring())
    data_dir = Path(tempfile.mkdtemp(prefix="pa-server-data-"))
    root = Path(tempfile.mkdtemp(prefix="pa-server-logs-"))
    st = Store(data_dir)
    s = st.settings()
    s["log_root"] = str(root)
    s["collections"]["status"]["on"] = True                                  # nightly stays off
    st.save_settings(s)
    st.save_switches([{"address": "10.0.0.1", "type": "cisco_ios", "protocol": "telnet", "building": "",
                       "location": "", "name": "sw1"}])
    for sub in ("status", "macs", "nightly"):
        (root / "2026-07-01" / sub).mkdir(parents=True)
    (root / "2026-11-30" / "status").mkdir(parents=True)                    # 8 days old: kept
    reader = {"status": lambda sw, c, s_: {"ports": {}}}
    collect.run("status", st, now=datetime(2026, 12, 8, 9, 0), readers=reader)
    ok &= check("nightly off: a status run prunes old status and macs folders",
                not (root / "2026-07-01" / "status").exists() and not (root / "2026-07-01" / "macs").exists()
                and (root / "2026-07-01" / "nightly").exists() and (root / "2026-11-30" / "status").exists())
    (root / "2026-07-02" / "status").mkdir(parents=True)
    collect.run("status", st, now=datetime(2026, 12, 8, 9, 5), readers=reader)
    ok &= check("pruning runs once a day: a later run the same day doesn't prune again",
                (root / "2026-07-02" / "status").exists())
    collect.run("status", st, now=datetime(2026, 12, 9, 9, 0), readers=reader)
    ok &= check("the next day's first run prunes again", not (root / "2026-07-02" / "status").exists())
    ok &= check("the once-a-day marker lives in data/server, not in the logs",
                any(p.name.startswith("pruned") for p in (data_dir / "server").iterdir())
                and not any(p.name.startswith("pruned") for p in root.iterdir()))
    s = st.settings()
    s["collections"]["status"]["on"] = False
    st.save_settings(s)
    (root / "2026-07-03" / "status").mkdir(parents=True)
    collect.run("status", st, now=datetime(2026, 12, 10, 9, 0), readers=reader)
    ok &= check("a turned-off collection doesn't run, so it doesn't prune", (root / "2026-07-03" / "status").exists())


def commands():
    global ok
    print("commands")
    import contextlib
    import io
    import switches as sw
    from server import __main__ as cli_main, collect, tasks
    keyring.set_keyring(FakeKeyring())
    data_dir = Path(tempfile.mkdtemp(prefix="pa-server-cmd-"))
    root = Path(tempfile.mkdtemp(prefix="pa-server-cmdlogs-"))
    old_env = os.environ.get("PA_DATA_DIR")
    os.environ["PA_DATA_DIR"] = str(data_dir)
    st = Store(data_dir)
    s = st.settings()
    s["log_root"] = str(root)
    s["run_as"] = r"PCNAME\\svc-ports"
    for name in COLLECTIONS:
        s["collections"][name]["on"] = True
    st.save_settings(s)
    rows = [{"address": a, "type": "cisco_ios", "protocol": "telnet", "building": "", "location": "", "name": n}
            for a, n in (("10.0.0.1", "sw1"), ("10.0.0.2", ""))]
    st.save_switches(rows)

    def run_cli(argv, readers=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli_main.main(argv, readers=readers)
        return code, out.getvalue()

    # task definitions ------------------------------------------------------
    app, py = r"C:\Program Files\Port Analyzer", r"C:\Program Files\Port Analyzer\venv\Scripts\python.exe"
    cfg = st.settings()
    defn = tasks.definition("status", cfg, app, py)
    ok &= check("status task: once each business day at its time, never a weekend",
                defn[defn.index("/SC"):defn.index("/SC") + 6] == ["/SC", "WEEKLY", "/D", "MON,TUE,WED,THU,FRI", "/ST", "09:30"]
                and "MINUTE" not in defn and "/RI" not in defn and "/MO" not in defn, str(defn))
    ok &= check("create is forced, named with the prefix, runs as the service account",
                defn[:4] == ["/Create", "/F", "/TN", "Port Analyzer server - status"]
                and defn[defn.index("/RU") + 1] == r"PCNAME\\svc-ports" and "/RP" not in defn)
    n = tasks.definition("nightly", cfg, app, py)
    ok &= check("nightly (the daily snapshot) at 11:30 on business days", n[n.index("/ST") + 1] == "11:30"
                and n[n.index("/D") + 1] == "MON,TUE,WED,THU,FRI" and "DAILY" not in n)
    w = tasks.definition("inactive", cfg, app, py)
    ok &= check("inactive weekly on its day at its time", w[w.index("/SC"):w.index("/SC") + 4] == ["/SC", "WEEKLY", "/D", "MON"]
                and w[w.index("/ST") + 1] == "14:00")
    tr = defn[defn.index("/TR") + 1]
    ok &= check("/TR runs ServerTask.bat <name>: one quoted path (it has spaces) plus the name",
                tr == f'"{app}\\server\\ServerTask.bat" status', tr)
    deep = "C:\\" + "\\".join(["a long folder name"] * 8)[:150]
    ok &= check("/TR stays under Task Scheduler's 261 character limit for a 150-character path",
                len(deep) == 153 and len(tasks.definition("inactive", cfg, deep, py)[-3]) < 261)
    bat = (ROOT / "server" / "ServerTask.bat").read_bytes()
    ok &= check("ServerTask.bat has CRLF line endings and runs the collection",
                b"\r\n" in bat and b"\n" not in bat.replace(b"\r\n", b"")
                and b'-m server collect %1' in bat and b"exit /b %errorlevel%" in bat)
    ok &= check("no /RU when no account is set", "/RU" not in tasks.definition("status", {**cfg, "run_as": ""}, app, py))
    code, text = run_cli(["tasks", "definitions"])
    shown = json.loads(text)
    ok &= check("tasks definitions prints JSON of every task's arguments", code == 0 and set(shown) == {
        tasks.TASK_PREFIX + c for c in COLLECTIONS} and shown[tasks.TASK_PREFIX + "macs"][0] == "/Create", text)

    # sync: /Change only ----------------------------------------------------
    calls = []

    def rec(args):
        calls.append(list(args))
        return 0, "SUCCESS"

    old = st.settings()
    cfg["collections"]["macs"]["on"] = False
    st.save_settings(cfg)
    tasks.sync(st, run=rec, old_settings=old)
    ok &= check("turning a collection off disables its task, nothing else",
                calls == [["/Change", "/TN", "Port Analyzer server - macs", "/DISABLE"]], str(calls))
    del calls[:]
    old = st.settings()
    cfg["collections"]["status"]["at"] = "09:45"
    cfg["collections"]["nightly"]["at"] = "12:30"
    st.save_settings(cfg)
    tasks.sync(st, run=rec, old_settings=old)
    ok &= check("time changes -> /ST on just those tasks, nothing else",
                calls == [["/Change", "/TN", "Port Analyzer server - status", "/ST", "09:45"],
                          ["/Change", "/TN", "Port Analyzer server - nightly", "/ST", "12:30"]], str(calls))
    del calls[:]
    said = tasks.sync(st, run=rec)
    ok &= check("sync with no old settings applies every collection, /Change only, no password",
                len(said) == 5 and all(c[0] == "/Change" for c in calls) and not any("/RP" in c or "/RU" in c for c in calls)
                and ["/Change", "/TN", "Port Analyzer server - status", "/ENABLE"] in calls
                and ["/Change", "/TN", "Port Analyzer server - macs", "/DISABLE"] in calls
                and ["/Change", "/TN", "Port Analyzer server - config", "/ST", "12:30"] in calls, str(calls))
    ok &= check("sync says what it did, one line per collection", "macs: off" in said[1], str(said))
    # M2: schtasks never waits on the keyboard (a password prompt would hang the page or update.bat)
    seen_kw = {}
    real_sub_run = tasks.subprocess.run

    class Done:
        returncode, stdout, stderr = 0, "SUCCESS", ""
    tasks.subprocess.run = lambda cmd, **kw: seen_kw.update(kw) or Done()
    try:
        tasks._schtasks(["/Query"])
    finally:
        tasks.subprocess.run = real_sub_run
    ok &= check("schtasks gets stdin=DEVNULL", seen_kw.get("stdin") is tasks.subprocess.DEVNULL, str(seen_kw))
    # I4: sync's report says per collection whether Task Scheduler took the change
    denied = lambda args: (1, "ERROR: Access is denied.")
    old = st.settings()
    cfg["collections"]["status"]["on"] = not cfg["collections"]["status"]["on"]
    st.save_settings(cfg)
    rep = tasks.sync_report(st, run=denied, old_settings=old)
    ok &= check("sync_report: one entry for the changed collection, marked failed, with Task Scheduler's words",
                len(rep) == 1 and rep[0]["collection"] == "status" and rep[0]["ok"] is False
                and "Access is denied" in rep[0]["text"] and rep[0]["applied"] == 0, str(rep))
    ok &= check("sync still returns the same lines (for the command line)",
                tasks.sync(st, run=denied, old_settings=old) == [r["text"] for r in rep])
    cfg["collections"]["status"]["on"] = old["collections"]["status"]["on"]
    st.save_settings(cfg)
    missing = lambda args: (1, "ERROR: The system cannot find the file specified.")
    ok &= check("missing task reported, not created",
                "not set up" in " ".join(tasks.sync(st, run=missing)) and len(tasks.sync(st, run=missing)) == 5)

    # status ----------------------------------------------------------------
    csv_text = ('"HostName","TaskName","Next Run Time","Status","Last Run Time","Last Result","Scheduled Task State"\r\n'
                '"PC","\\Port Analyzer server - status","N/A","Ready","12/8/2026 9:00:00 AM","0","Enabled"\r\n'
                '"PC","\\Port Analyzer server - macs","N/A","Ready","12/8/2026 8:00:00 AM","1","Disabled"\r\n')

    def query(args):
        assert args[:1] == ["/Query"] and "CSV" in args
        name = args[args.index("/TN") + 1]
        return (0, csv_text) if name.endswith(("status", "macs")) else (1, "ERROR: The system cannot find the file")
    got = tasks.status(query)
    ok &= check("status: exists, enabled, last run and result per task",
                got["status"] == {"exists": True, "enabled": True, "last_run": "12/8/2026 9:00:00 AM", "last_result": "0"}
                and got["macs"]["enabled"] is False and got["macs"]["last_result"] == "1"
                and got["nightly"]["exists"] is False, str(got))

    # collect ---------------------------------------------------------------
    def half(sw_, c, s_):
        if sw_["address"] == "10.0.0.2":
            raise RuntimeError("no answer")
        return {"ports": {}}
    class BusinessHours(datetime):          # the command line uses the clock: pin it to a weekday morning, so
        @classmethod                         # this check doesn't depend on when the test is run
        def now(cls, tz=None):
            return cls(2026, 12, 2, 10, 0)
    real_datetime = collect.datetime
    collect.datetime = BusinessHours
    try:
        code, text = run_cli(["collect", "status"], readers={"status": half})
    finally:
        collect.datetime = real_datetime
    ok &= check("collect exits 0 with a failed switch", code == 0 and "1 ok, 1 failed" in text, text)
    last = json.loads(next(root.glob("*/runs.jsonl")).read_text("utf-8").splitlines()[-1])
    ok &= check("the failure is in the run log", last["failed"] == 1 and last["switches"][1]["why"] == "no answer")
    code, text = run_cli(["collect", "bogus"])
    ok &= check("unknown collection -> usage, exit 2", code == 2 and "usage" in text.lower(), text)
    code, _ = run_cli([])
    ok &= check("no command -> exit 2", code == 2)
    real_run = collect.run

    def boom(*a, **k):
        raise OSError("disk gone")
    collect.run = boom
    try:
        code, text = run_cli(["collect", "nightly"])
    finally:
        collect.run = real_run
    errs = [json.loads(l) for f in root.glob("*/runs.jsonl") for l in f.read_text("utf-8").splitlines()
            if "error" in l]
    ok &= check("a run that can't finish: exit 1, error logged to runs.jsonl and printed",
                code == 1 and errs and errs[-1]["collection"] == "nightly" and errs[-1]["error"] == "OSError: disk gone"
                and "OSError: disk gone" in text, text)

    # import-switches / set-logins -------------------------------------------
    csv_file = data_dir / "list.csv"
    csv_file.write_text("address,type,protocol,building,location,name\n10.9.9.9,cisco_ios,ssh,,,new\n", "utf-8")
    code, text = run_cli(["import-switches", str(csv_file)])
    ok &= check("import-switches replaces the list", code == 0 and [r["address"] for r in st.switches()] == ["10.9.9.9"], text)
    code, _ = run_cli(["import-switches", str(data_dir / "nope.csv")])
    ok &= check("import-switches of a missing file -> exit 1", code == 1)
    wrong = data_dir / "wrong.csv"
    wrong.write_text("ip,kind\n10.9.9.8,cisco\n", "utf-8")
    code, text = run_cli(["import-switches", str(wrong)])
    ok &= check("import-switches that finds no switches -> exit 1, says why, list kept",
                code == 1 and "Imported" not in text and "address" in text
                and [r["address"] for r in st.switches()] == ["10.9.9.9"], text)
    got_store = {}
    s_ = st.settings()
    s_["collections"]["config"]["on"] = False
    st.save_settings(s_)
    real_prompt = cli_main.logins.prompt_and_save
    cli_main.logins.prompt_and_save = lambda **kw: got_store.update(kw) or ["snmp settings"]
    try:
        code, text = run_cli(["set-logins"])
    finally:
        cli_main.logins.prompt_and_save = real_prompt
    ok &= check("set-logins hands the store over, so the SNMP version and v3 names are saved in settings.json",
                code == 0 and isinstance(got_store.get("store"), Store)
                and got_store["store"].settings_file == st.settings_file and "snmp settings" in text, text)
    ok &= check("set-logins with config backup off: the CLI login is not asked", got_store.get("cli") is False,
                str(got_store))
    for argv, want_on, expect in ((["set-logins", "--cli"], False, True), (["set-logins"], True, True),
                                  (["set-logins"], False, False)):
        s_ = st.settings()
        s_["collections"]["config"]["on"] = want_on
        st.save_settings(s_)
        got_store.clear()
        cli_main.logins.prompt_and_save = lambda **kw: got_store.update(kw) or []
        try:
            run_cli(argv)
        finally:
            cli_main.logins.prompt_and_save = real_prompt
        ok &= check(f"set-logins {' '.join(argv[1:])} with config {'on' if want_on else 'off'}: CLI login "
                    f"{'asked' if expect else 'not asked'}", got_store.get("cli") is expect, str(got_store))
    st.save_switches(rows)

    # check-access -----------------------------------------------------------
    forget_all()
    save("cli_username", "admin")
    save("cli_password", "S3CRET-PW")
    save("snmp_community", "COMMUNITY-SECRET")

    class FakeConn:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class FakeSession:
        def __init__(self, address, creds, **kw):
            self.address = address

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def walk(self, oid, vlan=None):
            if self.address == "10.0.0.2":
                raise collect.snmpwalk.SnmpError("no response from 10.0.0.2")
            return [((0,), b"SNMP-NAME")]

    def fake_connect(address, vtype, protocol, login, timeout=20):
        if address == "10.0.0.2":
            raise OSError("refused")
        return FakeConn()
    real = (sw.connect, sw.prompt_name, collect.snmpwalk.Session)

    def never_connect(*a, **k):
        raise AssertionError("opened a CLI session with config backup off")
    sw.connect, sw.prompt_name, collect.snmpwalk.Session = never_connect, lambda conn: "PROMPT-NAME", FakeSession
    try:
        code, text = run_cli(["check-access"])           # config backup is off (the default)
    finally:
        sw.connect, sw.prompt_name, collect.snmpwalk.Session = real
    lines = text.strip().splitlines()
    ok &= check("check-access with config backup off: SNMP on every switch, no CLI session, says so in words",
                code == 0 and len(lines) == 2
                and lines[0].startswith("10.0.0.1  sw1  CLI not used (config backup is off)  SNMP ok")
                and "CLI not used (config backup is off)" in lines[1] and "SNMP failed (no response" in lines[1], text)
    s_ = st.settings()
    s_["collections"]["config"]["on"] = True
    st.save_settings(s_)
    sw.connect, sw.prompt_name, collect.snmpwalk.Session = fake_connect, lambda conn: "PROMPT-NAME", FakeSession
    try:
        code, text = run_cli(["check-access"])
    finally:
        sw.connect, sw.prompt_name, collect.snmpwalk.Session = real
    lines = text.strip().splitlines()
    ok &= check("check-access: a line per switch, CLI and SNMP each ok or failed with why",
                code == 0 and len(lines) == 2 and lines[0].startswith("10.0.0.1  sw1  CLI ok  SNMP ok")
                and lines[1].startswith("10.0.0.2  ") and "CLI failed (" in lines[1] and "SNMP failed (no response" in lines[1],
                text)
    ok &= check("check-access never prints a secret", "S3CRET-PW" not in text and "COMMUNITY-SECRET" not in text)
    forget_all()
    save("snmp_community", "COMMUNITY-SECRET")              # config on, but no CLI login saved
    sw.connect, sw.prompt_name, collect.snmpwalk.Session = never_connect, lambda conn: "PROMPT-NAME", FakeSession
    try:
        code, text = run_cli(["check-access"])
    except AssertionError as exc:
        code, text = 1, f"AssertionError: {exc}"
    finally:
        sw.connect, sw.prompt_name, collect.snmpwalk.Session = real
    lines = text.strip().splitlines()
    ok &= check("check-access with config on and no CLI login: says so, opens no CLI session, still tests SNMP",
                code == 0 and len(lines) == 2 and all(NO_CLI_LOGIN in l for l in lines)
                and lines[0].startswith("10.0.0.1  ") and "SNMP ok" in lines[0], text)
    forget_all()
    if old_env is None:
        os.environ.pop("PA_DATA_DIR", None)
    else:
        os.environ["PA_DATA_DIR"] = old_env


def _snapshot(root, day, address, name, config, ports, uptime=1000):
    folder = root / day / "nightly" / switch_dir_name(address)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "config.txt").write_text(config, encoding="utf-8")
    (folder / "portdocs.json").write_text(json.dumps(ports), encoding="utf-8")
    (folder / "neighbors.json").write_text("[]", encoding="utf-8")
    (folder / "meta.json").write_text(json.dumps({"address": address, "name": name, "type": "cisco_ios",
                                                  "when": day + "T02:00:00", "uptime_seconds": uptime,
                                                  "members": {}}), encoding="utf-8")
    return folder


def pages():
    global ok
    print("pages")
    from server import web, tasks, __main__ as cli_main
    from server.changes import write_changes as write_changes_
    keyring.set_keyring(FakeKeyring())
    save("cli_username", "netops"); save("cli_password", "pw-SECRET-77")
    data_dir = Path(tempfile.mkdtemp(prefix="pa-server-data-"))
    root = Path(tempfile.mkdtemp(prefix="pa-server-logs-"))
    st = Store(data_dir)
    s = st.settings()
    s["log_root"] = str(root)
    s["collections"]["macs"]["on"] = True
    st.save_settings(s)
    st.save_switches([
        {"address": "10.0.5.1", "type": "cisco_ios", "protocol": "telnet", "building": "B", "location": "",
         "name": "idf-5"},
        {"address": "10.0.5.2", "type": "cisco_ios", "protocol": "telnet", "building": "B", "location": "",
         "name": "idf-6"},
        {"address": "..", "type": "cisco_ios", "protocol": "telnet", "building": "", "location": "", "name": ""}])

    _snapshot(root, "2026-12-07", "10.0.5.1", "idf-5", "hostname idf-5\nvlan 20\n",
              [{"interface": "Gi1/0/1", "vlan": "20", "description": "desk", "status": "connected"}])
    _snapshot(root, "2026-12-08", "10.0.5.1", "idf-5", "hostname idf-5\nvlan 20\nvlan 30\n",
              [{"interface": "Gi1/0/1", "vlan": "30", "description": "<script>alert(1)</script>",
                "status": "connected"}])
    write_changes_(root, "2026-12-08", st.switches()[:2], {"10.0.5.2": "2026-12-08"})
    record_run(root, "nightly", datetime(2026, 12, 8, 2, 0), datetime(2026, 12, 8, 2, 3),
               [{"address": "10.0.5.1", "name": "idf-5", "status": "ok"},
                {"address": "10.0.5.2", "name": "idf-6", "status": "failed", "why": "no answer"}])
    append_jsonl(root / "2026-12-08" / "runs.jsonl", {"collection": "macs", "error": "RuntimeError: disk"})

    # today's status runs: the switch answered at 09:00, missed 09:05, answered 09:10 with more errors
    today = datetime.now().replace(hour=9, minute=0, second=0, microsecond=0)
    for i, (status, errs) in enumerate((("ok", 1), ("failed", None), ("ok", 6))):
        when = today + timedelta(minutes=5 * i)
        record_run(root, "status", when, when + timedelta(seconds=12),
                   [{"address": "10.0.5.1", "name": "idf-5", "status": status, "why": "" if status == "ok" else "x"}])
        if errs is not None:
            append_jsonl(day_dir(root, when) / "status" / "status.jsonl",
                         {"time": when.isoformat(timespec="seconds"), "address": "10.0.5.1", "name": "idf-5",
                          "uptime": 5, "cpu": 3, "ports": {"Gi1/0/1": {"oper": "up", "in_err": errs, "out_err": 0}}})
    record_run(root, "status", today, today, [], note="skipped: previous run still going")
    (day_dir(root, today) / "macs" / "0900").mkdir(parents=True, exist_ok=True)
    (day_dir(root, today) / "macs" / "0900" / "10.0.5.1.json").write_text("x" * 2048, encoding="utf-8")

    task_calls = []
    query_csv = ('"HostName","TaskName","Next Run Time","Status","Last Run Time","Last Result","Scheduled Task State"\r\n'
                 '"VM","\\Port Analyzer server - macs","N/A","Ready","12/8/2026 9:00:00 AM","0","Enabled"\r\n')

    def fake_run(args):
        task_calls.append(list(args))
        if args[0] == "/Query":
            return (0, query_csv) if args[args.index("/TN") + 1].endswith("macs") else (1, "ERROR: cannot find")
        return 0, "SUCCESS"

    app = web.create_app(st, run_tasks=fake_run, user_fn=lambda req: "DOMAIN\\tester")
    c = app.test_client()
    plain_client = web.create_app(st, run_tasks=fake_run).test_client()

    ok &= check("no Windows token -> 403", plain_client.get("/").status_code == 403)
    ok &= check("a token that can't be read -> 403",
                plain_client.get("/", headers={"X-IIS-WindowsAuthToken": "not-a-handle"}).status_code == 403)
    home = c.get("/")
    ok &= check("days list shows the day and its change count", b"2026-12-08" in c.get("/").data)
    text = home.get_data(as_text=True)
    ok &= check("days list: newest first, change count in words, run summary, signed-in user",
                (today.strftime("%Y-%m-%d") <= "2026-12-08"
                 or text.index(today.strftime("%Y-%m-%d")) < text.index("2026-12-08"))
                and "2 switches changed" in text and "DOMAIN\\tester" in text and "1 failed" in text, text[:3000])
    ok &= check("days list links each switch", 'href="/switch/10.0.5.1"' in text)
    for bad in ("/day/..%5C..%5Cdata", "/day/2026-12-08%2F..%2F..", "/switch/..%5Csecrets", "/compare/10.0.5.1?from=../x&to=2026-12-08"):
        ok &= check(f"safe paths: {bad} -> 404", c.get(bad).status_code == 404)
    for bad in ("/switch/..", "/switch/10.9.9.9", "/day/2026-01-01", "/day/2026-13-45",
                "/compare/10.0.5.1?from=2026-12-01&to=2026-12-08", "/compare/10.9.9.9?from=2026-12-07&to=2026-12-08"):
        ok &= check(f"not on the list / no such day or snapshot: {bad} -> 404", c.get(bad).status_code == 404)

    day = c.get("/day/2026-12-08").get_data(as_text=True)
    ok &= check("day page: changes.md as escaped text, the runs, an error line tolerated",
                "&lt;script&gt;" in day and "<script>alert" not in day and "unreachable since 2026-12-08" in day
                and "no answer" in day and "RuntimeError: disk" in day, day[:3000])

    sw_page = c.get("/switch/10.0.5.1")
    page = sw_page.get_data(as_text=True)
    ok &= check("switch page: snapshots, changes over time, a compare link",
                sw_page.status_code == 200 and "2026-12-07" in page and "2026-12-08" in page
                and "VLAN 20 -&gt; 30" in page and "/compare/10.0.5.1?from=2026-12-07&amp;to=2026-12-08" in page,
                page[:3000])
    ok &= check("switch page: today's status timeline with answered, missed and errors in words",
                "2 of 3 checks answered" in page and "errors rose by 5" in page, page)

    cmp_page = c.get("/compare/10.0.5.1?from=2026-12-07&to=2026-12-08").get_data(as_text=True)
    ok &= check("compare: config diff and port changes between the two snapshots",
                "vlan 30" in cmp_page and "Gi1/0/1" in cmp_page and "&lt;script&gt;" in cmp_page
                and "<script>alert" not in cmp_page, cmp_page[:3000])
    ok &= check("compare without dates: a form with the snapshot days",
                c.get("/compare/10.0.5.1").status_code == 200 and b"2026-12-07" in c.get("/compare/10.0.5.1").data)

    col = c.get("/collections").get_data(as_text=True)
    ok &= check("collections page: the config row says it needs the switch login, in words",
                "Needs the switch login: run <span class=\"mono\">python -m server set-logins --cli</span> on the VM "
                "before turning this on." in col, col[:200])
    ok &= check("collections page: each collection, on/off in words, task state, last run, seconds, disk, skips",
                all(n in col for n in COLLECTIONS) and "not set up" in col and "12/8/2026 9:00:00 AM" in col
                and "12.0 s" in col and "1 overlap skip" in col and "2.0 KB" in col and "Off" in col, col[:4000])

    r = c.post("/api/collections", json={"name": "macs", "on": False})
    ok &= check("turning off: saved, logged with the user, task disabled",
                not st.settings()["collections"]["macs"]["on"]
                and any(json.loads(l)["user"] == "DOMAIN\\tester"     # JSON escapes the backslash: parse it
                        for l in (root / "settings-log.jsonl").read_text("utf-8").splitlines())
                and ["/Change", "/TN", "Port Analyzer server - macs", "/DISABLE"] in task_calls)
    ok &= check("turning off touches only that task, and answers with its new state",
                [a for a in task_calls if a[0] == "/Change"] == [["/Change", "/TN", "Port Analyzer server - macs",
                                                                  "/DISABLE"]]
                and r.get_json()["ok"] is True and r.get_json()["collection"]["on"] is False, str(task_calls))
    log = [json.loads(l) for l in (root / "settings-log.jsonl").read_text("utf-8").splitlines()]
    ok &= check("settings log says what changed, old and new", log[-1]["what"] == "macs.on"
                and log[-1]["old"] is True and log[-1]["new"] is False, str(log))
    del task_calls[:]
    r = c.post("/api/collections", json={"name": "status", "at": "10:00"})
    ok &= check("status time change -> /ST only", r.status_code == 200 and st.settings()["collections"]["status"]["at"] == "10:00"
                and [a for a in task_calls if a[0] == "/Change"] == [["/Change", "/TN", "Port Analyzer server - status",
                                                                      "/ST", "10:00"]], str(task_calls))
    r = c.post("/api/collections", json={"name": "nightly", "at": "13:30"})
    ok &= check("time change -> /ST", ["/Change", "/TN", "Port Analyzer server - nightly", "/ST", "13:30"] in task_calls
                and st.settings()["collections"]["nightly"]["at"] == "13:30")
    for bad in ({"name": "nope", "on": True}, {"name": "status", "every": 5}, {"name": "status", "at": "5; rm"},
                {"name": "nightly", "at": "25:00"}, {"name": "inactive", "day": "FUNDAY"}, {"name": "macs", "on": "yes"},
                {"name": "status", "at": "02:00"}, {"name": "status", "at": "08:59"}, {"name": "macs", "at": "17:00"},
                {"name": "nightly", "at": "23:30"}, {"name": "inactive", "day": "SAT"}, {"name": "inactive", "day": "SUN"},
                [1, 2]):
        ok &= check(f"bad collections change refused: {bad}", c.post("/api/collections", json=bad).status_code == 400)
    ok &= check("refused changes saved nothing", st.settings()["collections"]["status"]["at"] == "10:00"
                and st.settings()["collections"]["inactive"]["day"] == "MON")
    r = c.post("/api/collections", json={"name": "status", "at": "17:30"})
    ok &= check("a time outside business hours says why", "business hours" in (r.get_json() or {}).get("error", ""),
                str(r.get_json()))
    r = c.post("/api/collections", json={"name": "macs", "at": "16:59"})
    ok &= check("16:59 is the last allowed start", r.status_code == 200, str(r.get_json()))
    ok &= check("the per-switch limit can't be changed from the page", c.post(
        "/api/collections", json={"name": "status", "limit": 5}).status_code == 400)

    # I4: Task Scheduler refuses the change -> the old settings come back, nothing is logged, the error is returned
    denied_calls = []

    def denied_run(args):
        denied_calls.append(list(args))
        if args[0] == "/Query":
            return fake_run(args)
        return 1, "ERROR: Access is denied."
    denied_client = web.create_app(st, run_tasks=denied_run, user_fn=lambda req: "DOMAIN\\tester").test_client()
    before_settings = st.settings()
    log_before = (root / "settings-log.jsonl").read_text("utf-8")
    r = denied_client.post("/api/collections", json={"name": "macs", "on": True})
    body = r.get_json() or {}
    ok &= check("task change refused: the settings are put back", st.settings() == before_settings,
                str(st.settings()["collections"]["macs"]))
    ok &= check("task change refused: no change logged", (root / "settings-log.jsonl").read_text("utf-8") == log_before)
    ok &= check("task change refused: the error is returned, not ok",
                r.status_code != 200 and body.get("ok") is False and "Access is denied" in body.get("error", "")
                and "macs" in body.get("error", ""), str(body))
    del denied_calls[:]
    r = denied_client.post("/api/collections", json={"name": "status", "on": True, "at": "15:00"})
    ok &= check("a refused first step: settings put back, and nothing to undo",
                st.settings() == before_settings and r.status_code != 200
                and [a for a in denied_calls if a[0] == "/Change"] == [["/Change", "/TN", "Port Analyzer server - status", "/ENABLE"]],
                str(denied_calls))
    applied_then_denied = []

    def half_run(args):
        applied_then_denied.append(list(args))
        if args[0] == "/Query":
            return fake_run(args)
        return (1, "ERROR: Access is denied.") if "/ST" in args else (0, "SUCCESS")
    half_client = web.create_app(st, run_tasks=half_run, user_fn=lambda req: "DOMAIN\\tester").test_client()
    r = half_client.post("/api/collections", json={"name": "status", "on": True, "at": "15:00"})
    changes_made = [a for a in applied_then_denied if a[0] == "/Change"]
    ok &= check("when the first step went through and the second didn't, the first is undone",
                st.settings() == before_settings and r.status_code != 200
                and changes_made[0] == ["/Change", "/TN", "Port Analyzer server - status", "/ENABLE"]
                and ["/Change", "/TN", "Port Analyzer server - status", "/DISABLE"] in changes_made[1:],
                str(changes_made))
    # a server set up before the config collection existed has no config task: say what to do, keep the old settings
    def no_config_task(args):
        if args[0] == "/Query":
            return fake_run(args)
        return 1, "ERROR: The system cannot find the file specified."
    nocfg_client = web.create_app(st, run_tasks=no_config_task, user_fn=lambda req: "DOMAIN\\tester").test_client()
    before_settings = st.settings()
    r = nocfg_client.post("/api/collections", json={"name": "config", "on": True})
    body = r.get_json() or {}
    msg = "The config backup task isn't set up on this server yet. Run server\\SetupServer.bat again (as administrator) to add it."
    ok &= check("turning on config when its task doesn't exist: clear message, settings put back",
                r.status_code != 200 and body.get("ok") is False and msg in body.get("error", "")
                and "Task Scheduler said" not in body.get("error", "") and ".." not in body.get("error", "")
                and st.settings() == before_settings, str(body))
    ok &= check("sync_report says it for config, and still says 'not set up' for the others",
                tasks.sync_report(st, run=no_config_task)[-1]["text"] == msg
                and "status: not set up" in tasks.sync_report(st, run=no_config_task)[0]["text"])
    ok &= check("setup.ps1 makes a task for every collection (from `tasks definitions`) and removes every one",
                re.findall(r"'(\w+)'", re.search(r"\$Collections = @\(([^)]*)\)",
                                                 (ROOT / "server" / "setup.ps1").read_text("utf-8")).group(1))
                == list(COLLECTIONS)
                and "-m server tasks definitions" in (ROOT / "server" / "setup.ps1").read_text("utf-8"))
    col = c.get("/collections").get_data(as_text=True)
    ok &= check("collections page: the config row says in words it logs in over telnet/SSH; inactive says SNMP",
                "Logs in to every switch (telnet/SSH) to copy its configuration." in col
                and "over the CLI" not in col and "inactive-ports check over SNMP" in col, col[:3000])
    ok &= check("collections page shows each collection's time limit per switch (read-only)",
                "Time limit per switch" in col and "120 s" in col and "600 s" in col and "900 s" in col
                and 'data-key="limit"' not in col, col[:3000])

    page = c.get("/settings").data.lower()
    ok &= check("settings page never shows a login",
                b'type="password"' not in page)  # names of saved logins may show, never a field or value
    settings_page = c.get("/settings").get_data(as_text=True)
    ok &= check("settings page: switch list, log root, which logins are saved (words, not values)",
                "10.0.5.1" in settings_page and str(root) in settings_page and "Saved" in settings_page
                and "Not saved" in settings_page and "SECRET-77" not in settings_page and "netops" not in settings_page)
    ok &= check("form POST refused", c.post("/api/collections", data={"name": "macs"}).status_code == 415)
    ok &= check("form POST to the switch list refused", c.post("/api/switches", data={"x": "1"}).status_code == 415)

    before = st.switches()
    for bad in ({"switches": []}, [], [{"address": ""}], "rows", [{"address": "10.0.9.1", "type": "toaster"}],
                [{"address": "10.0.9.1", "type": "cisco_ios"}, {"address": "10.0.9.1", "type": "cisco_ios"}],
                [{"address": "..", "type": "cisco_ios"}], [{"address": "a\\b", "type": "cisco_ios"}], ["10.0.9.1"]):
        ok &= check(f"bad switch list refused, list kept: {str(bad)[:50]}",
                    c.post("/api/switches", json=bad).status_code == 400 and st.switches() == before)
    r = c.post("/api/switches", json=[{"address": " 10.0.9.1 ", "type": "cisco", "protocol": "", "name": "new"},
                                      {"address": "", "type": "cisco_ios"},
                                      {"address": "10.0.5.1", "type": "cisco_ios", "protocol": "ssh", "name": "idf-5"}])
    ok &= check("switch list saved: empty rows dropped, values cleaned",
                r.status_code == 200 and [(x["address"], x["type"], x["protocol"]) for x in st.switches()]
                == [("10.0.9.1", "cisco_ios", "telnet"), ("10.0.5.1", "cisco_ios", "ssh")], str(st.switches()))
    ok &= check("switch list change logged with the user",
                json.loads((root / "settings-log.jsonl").read_text("utf-8").splitlines()[-1])["what"] == "switches")
    ok &= check("a switch taken off the list has no page", c.get("/switch/10.0.5.2").status_code == 404)
    ok &= check("the shared stylesheet is served", c.get("/static/app.css").status_code == 200)

    ok &= check("web --dev: port from PA_PORT, default 5001",
                web.listen_port(True, {}) == 5001 and web.listen_port(True, {"PA_PORT": "5077"}) == 5077)
    ok &= check("web under IIS: port from HTTP_PLATFORM_PORT", web.listen_port(False, {"HTTP_PLATFORM_PORT": "8123"}) == 8123)
    try:
        web.listen_port(False, {})
        ok &= check("web under IIS without HTTP_PLATFORM_PORT refuses to start", False)
    except SystemExit:
        ok &= check("web under IIS without HTTP_PLATFORM_PORT refuses to start", True)
    served = {}
    old_serve = web.serve
    web.serve = lambda store, dev: served.update(dev=dev)
    try:
        code = cli_main.main(["web", "--dev"])
    finally:
        web.serve = old_serve
    ok &= check("python -m server web --dev runs the pages in dev mode", code == 0 and served == {"dev": True})
    ok &= check("the dev user is fixed", web.dev_user(None) == "DEV\\tester")
    forget_all()


def _function_body(src, name):
    """The text of one PowerShell function: from `function <name> {` to the first `}` alone at the line start."""
    start = src.find("function " + name + " {")
    if start < 0:
        return ""
    end = src.find("\n}", start)
    return src[start:end if end > 0 else len(src)]


UPDATE_START = "3a6f7a01c7d1605b158b1f25712d0461671a46334445c35e1e8c43b9974a2048"


def install_files():
    """SetupServer.bat, server/setup.ps1, server/web.config.template and update.bat: static checks (IIS, Task
    Scheduler and administrator steps can't run in a test)."""
    global ok
    print("install files")
    missing = [p for p in ("server/SetupServer.bat", "server/setup.ps1", "server/web.config.template") if not (ROOT / p).exists()]
    if missing:
        ok &= check("setup files exist", False, ", ".join(missing))
        return
    raw = (ROOT / "server" / "SetupServer.bat").read_bytes()
    bat = raw.decode("ascii")
    wc = (ROOT / "server" / "web.config.template").read_text(encoding="utf-8")
    upd_raw = (ROOT / "update.bat").read_bytes()
    upd = upd_raw.decode("ascii")
    ps1 = (ROOT / "server" / "setup.ps1").read_text(encoding="utf-8")
    ok &= check("SetupServer.bat has CRLF line endings", b"\r\n" in raw and b"\n" not in raw.replace(b"\r\n", b""))
    ok &= check("update.bat still has CRLF line endings",
                b"\r\n" in upd_raw and b"\n" not in upd_raw.replace(b"\r\n", b""))
    ok &= check("SetupServer.bat checks for administrator and runs setup.ps1 with its arguments",
                "net session" in bat and "administrator" in bat
                and "powershell -ExecutionPolicy Bypass -File server\\setup.ps1 %*" in bat)
    # IIS URL Authorization weighs every Deny rule before any Allow rule, so `Deny users="*"` would shut out the
    # group too. Removing the inherited allow-everyone rule and allowing only the group denies everyone else.
    ok &= check("web.config: Windows auth on, anonymous off, token forwarded, only the group allowed",
                all(s in wc for s in ('windowsAuthentication enabled="true"', 'anonymousAuthentication enabled="false"',
                                      'forwardWindowsAuthToken="true"', '<add accessType="Allow" roles="{{GROUP}}"',
                                      '<remove users="*" roles="" verbs="" />'))
                and 'accessType="Deny"' not in wc and wc.count('accessType="Allow"') == 1)
    ok &= check("web.config: every request goes to the app's Python running the server pages",
                'path="*"' in wc and 'processPath="{{PYTHON}}"' in wc and 'arguments="-m server web"' in wc
                and "{{APP}}" in wc)
    ok &= check("update.bat updates the server only when installed", "data\\server\\installed.json" in upd
                and "recycle apppool" in upd and "-m server tasks sync" in upd)
    ok &= check("update.bat: the server part needs administrator, and says so",
                "net session" in upd and "run as administrator to update the server too" in upd
                and upd.find("git pull") < upd.find("installed.json"))
    ok &= check("the main folder has only the run and update batch files",
                sorted(p.name for p in ROOT.glob("*.bat") if p.name != "ServerTask.bat") == ["RunAnalyzer.bat", "update.bat"]
                and not list(ROOT.glob("*.sh")))
    ok &= check("and no Python or page files: those are in src", not list(ROOT.glob("*.py")) and (ROOT / "src/app.py").is_file()
                and not (ROOT / "templates").exists() and not (ROOT / "static").exists())
    # Started as the batch files do: only src on the path, so nothing is found by luck
    code = ("import sys; sys.path[0] = sys.argv[1]; import app, topology, tracker; import server.__main__ as s; "
            "print(app.DATA_DIR, topology.DEFAULT_DIR.parent, tracker.APP_DIR / 'data', s.APP_DIR / 'data', sep='|')")
    env = {k: v for k, v in os.environ.items() if k != "PA_DATA_DIR"}
    out = subprocess.run([sys.executable, "-c", code, str(ROOT / "src")], cwd=tempfile.gettempdir(), env=env, capture_output=True, text=True)
    ok &= check("the app starts from src, and everything looks for your data in the main folder's data",
                out.stdout.strip().split("|") == [str(ROOT / "data")] * 4, out.stdout + out.stderr[-300:])
    ok &= check("the batch files run the app and the scan from src",
                b'python.exe" src\\app.py' in (ROOT / "RunAnalyzer.bat").read_bytes()
                and b'python.exe" src\\tracker.py' in (ROOT / "tools/TrackDevices.bat").read_bytes())
    ok &= check("update.bat clears only Python's leftovers", re.findall(r"(?m)^.*\b(?:rd|rmdir|del|erase)\b.*$", upd.replace("\r", ""))
                == ['if exist "__pycache__" rd /s /q "__pycache__"'])
    moved = [ROOT / "server/SetupServer.bat", ROOT / "server/ServerTask.bat", ROOT / "tools/TrackDevices.bat"]
    ok &= check("the ones that moved go up to the app folder before anything else",
                all(b'cd /d "%~dp0.."\r\n' in p.read_bytes() for p in moved))
    # git replaces update.bat while it runs and Windows carries on at the same byte, so the start may never change
    start = upd_raw[:upd_raw.find(b"if errorlevel 1 goto :fail\r\n")]
    ok &= check("update.bat is the same as ever up to the git pull", hashlib.sha256(start).hexdigest() == UPDATE_START)
    ok &= check("update.bat keeps scheduled tasks from before the move working", "src\\tracker.py --fix-schedule" in upd
                and '(echo @"%%~dp0server\\ServerTask.bat" %%*)>ServerTask.bat' in upd and upd.find("git pull") < upd.find("--fix-schedule"))
    ok &= check("update.bat: the PC messages are unchanged",
                all(s in upd for s in ("Up to date. Start the app with RunAnalyzer.bat.",
                                       "New libraries, if any, install the next time it starts.",
                                       "Git isn't installed.", "This copy was downloaded as a ZIP",
                                       "The update didn't apply.")))
    ok &= check("update.bat reinstalls requirements.txt and pywin32 into .venv",
                '".venv\\Scripts\\python.exe" -m pip install' in upd and "-r requirements.txt pywin32" in upd)
    ok &= check("setup never writes a password to disk or the screen", "Read-Host -AsSecureString" in ps1
                and "ConvertFrom-SecureString" not in ps1)
    remove = _function_body(ps1, "Remove-Server")
    remove_items = [ln for ln in remove.splitlines() if "Remove-Item" in ln]
    ok &= check("/remove keeps the logs", "/remove" in ps1 and remove != ""
                and not any(v in ln for ln in remove_items
                            for v in ("$LogRoot", "$logs", "log_root", "$DataServer", "$DataDir", "$SettingsFile",
                                      "$SiteDir", "$WebLogs"))
                and all("$InstalledFile" in ln for ln in remove_items))
    removals = [ln for ln in remove.splitlines() if "Remove-Item" in ln or re.search(r"\b(rmdir|rd|del|erase)\b", ln)]
    ok &= check("/remove deletes only installed.json from the disk (never the log root or data\\server)",
                remove != "" and removals != [] and all("$InstalledFile" in ln and "Remove-Item" in ln for ln in removals))
    ok &= check("/remove takes away the tasks, the website, its app pool and the share",
                all(s in remove for s in ("/Delete", "Sites.Remove", "ApplicationPools.Remove", "Remove-SmbShare")))
    ok &= check("setup.ps1 never deletes a folder", "-Recurse" not in ps1 and "rmdir" not in ps1.lower())
    secret_lines = [ln for ln in ps1.splitlines() if "$plainPassword" in ln]
    ok &= check("the password: one secure prompt, BSTR zeroed, never printed, saved or put in a transcript",
                ps1.count("Read-Host -AsSecureString") == 1 and "ZeroFreeBSTR" in ps1 and "Start-Transcript" not in ps1
                and secret_lines != []
                and not any(re.search(r"Write-|Out-File|Set-Content|Add-Content|Export-|ConvertTo-Json|echo", ln)
                            for ln in secret_lines))
    ok &= check("the password goes to the tasks (in-process, never /RP on a command line) and the app pool",
                "/RP" not in ps1 and "Register-ScheduledTask" in ps1
                and any("Register-ScheduledTask" in ln and "-Password $plainPassword" in ln for ln in secret_lines)
                and "ProcessModel.Password = $plainPassword" in ps1
                and not any(re.search(r"Invoke-Exe|Start-Process|&\s*\$", ln) for ln in secret_lines))
    ok &= check("tasks: same names, weekly on the listed weekdays only (no minute repeats), local clock times",
                "-MultipleInstances Parallel" in ps1 and "IgnoreNew" not in ps1 and "-RepetitionInterval" not in ps1
                and "MINUTE" not in ps1 and "-Weekly" in ps1 and "-split ','" in ps1 and "-DaysOfWeek $days" in ps1
                and "StartBoundary" in ps1
                and "-TaskName $task.Name" in ps1 and "-TaskPath '\\'" in ps1)
    at = ps1.find("function Grant-TaskAccess(")
    grant = ps1[at:ps1.find("\n}", at)] if at >= 0 else ""
    ok &= check("setup gives the service account full access to each task (so the website can /Change it)",
                grant != "" and "Schedule.Service" in grant and "GetFolder('\\')" in grant and "GetTask(" in grant
                and "GetSecurityDescriptor(4)" in grant and "0xF" not in grant and "(A;;FA;;;" in grant
                and "SetSecurityDescriptor($sd, 0)" in grant and "NTAccount" in grant and "Translate(" in grant
                and "SecurityIdentifier" in grant
                and re.search(r"Register-ScheduledTask[^\n]*\n(?:.*\n){0,6}?.*Grant-TaskAccess", ps1) is not None)
    ok &= check("setup makes the log folder absolute and stops if its drive doesn't exist",
                "[IO.Path]::GetFullPath" in ps1 and "GetPathRoot" in ps1 and "doesn't exist" in ps1)
    ok &= check("setup saves the service account as run_as, and the log root, through Store",
                "run_as" in ps1 and "log_root" in ps1 and "save_settings" in ps1 and "PortAnalyzerLogs" in ps1)
    ok &= check("setup re-creates the tasks from `tasks definitions`, then syncs on/off, and says re-running is safe",
                "-m server tasks definitions" in ps1 and "'tasks', 'sync'" in ps1 and "re-run" in ps1.lower())
    ok &= check("setup: set-logins and check-access run as the service account in their own window",
                "runas" in ps1 and "/user:" in ps1 and "-m server set-logins" in ps1 and "-m server check-access" in ps1)
    ok &= check("setup: HttpPlatformHandler missing -> the download link, no download",
                "https://www.iis.net/downloads/microsoft/httpplatformhandler" in ps1
                and "Invoke-WebRequest" not in ps1 and "DownloadFile" not in ps1 and "Start-BitsTransfer" not in ps1)
    ok &= check("setup: IIS features incl. URL authorization, the share read-only for the group, folder rights",
                all(s in ps1 for s in ("Web-Server", "Web-Windows-Auth", "Web-Url-Auth", "PortAnalyzerLogs",
                                       "-ReadAccess", "icacls", "(OI)(CI)M", "(OI)(CI)RX")))
    ok &= check("setup writes installed.json with installed, account, group and site",
                all(s in ps1 for s in ("installed.json", "installed =", "account =", "group =", "site =")))
    for name, src in (("SetupServer.bat", bat), ("update.bat", upd)):
        ok &= check(f"{name} never contains a password switch", "/RP" not in src and "password" not in src.lower())


def main():
    storage()
    logins()
    changes()
    collections()
    config_in_changes()
    config_needs_login()
    daily_prune()
    commands()
    pages()
    install_files()
    print("\nALL PASSED" if ok else "\nSOME CHECKS FAILED")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
