"""
Server collector: storage, logins, changes, collections, commands and pages.

    python tests/test_server.py

No switch is asked anything, and everything is written to temp folders.
"""

import json
import os
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ["PA_DATA_DIR"] = tempfile.mkdtemp(prefix="pa-server-test-")

from server.store import (Store, COLLECTIONS, SWITCH_FIELDS, append_jsonl, day_dir, log_setting_change,  # noqa: E402
                          mask_secrets, prune, record_run, run_lock, switch_dir_name)

import keyring  # noqa: E402
import keyring.backend  # noqa: E402
import keyring.errors  # noqa: E402
from server.logins import (NAMES, cli_login, forget_all, prompt_and_save, save, saved,  # noqa: E402
                           snmp_creds)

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
    ok &= check("defaults: every collection off, intervals from the design",
                st.settings()["collections"]["status"] == {"on": False, "every": 5}
                and st.settings()["collections"]["nightly"]["at"] == "02:00"
                and set(st.settings()["collections"]) == set(COLLECTIONS))
    s = st.settings()
    s["collections"]["status"]["on"] = True
    st.save_settings(s)
    ok &= check("a saved setting sticks and the rest stay default",
                st.settings()["collections"]["status"] == {"on": True, "every": 5}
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
    ]
    ok &= check("every line in the must-be-masked list loses its secret",
                all(secret not in mask_secrets(line) and "<removed>" in mask_secrets(line) for line, secret in must_mask),
                str([l for l, sec in must_mask if sec in mask_secrets(l)]))
    must_stay = ["crypto key generate rsa modulus 2048", "key chain OSPF", " key 1", "crypto key zeroize rsa",
                 "crypto key pubkey-chain rsa", "key config-key password-encrypt", " description uplink to core",
                 "interface Gi1/0/1", "no service password-encryption"]
    ok &= check("every line in the must-stay list is unchanged", all(mask_secrets(l) == l for l in must_stay),
                str([l for l in must_stay if mask_secrets(l) != l]))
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

    forget_all()
    ok &= check("forget_all clears everything", not any(saved().values()))
    forget_all()
    ok &= check("forget_all with nothing saved is fine", True)


def main():
    storage()
    logins()
    print("\nALL PASSED" if ok else "\nSOME CHECKS FAILED")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
