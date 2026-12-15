"""
Fakes for the PC tabs' "Read with: SNMP" runs, shared by the test scripts.

- A pretend Windows Credential Manager (so a test never reads or writes the real one).
- Switches that answer SNMP from the made-up tables in tests/snmp_samples.py (snmpread.read is swapped out).
- A telnet/SSH connect that records the attempt and fails, to prove an SNMP run never logs in.
"""

import snmp_samples as SS
import snmpread
import switches
import tracker

COMMUNITY = "SNMP-TEST-COMMUNITY"


class FakeKeyring:
    def __init__(self):
        self.store = {}

    def get_password(self, service, name):
        return self.store.get((service, name))

    def set_password(self, service, name, value):
        self.store[(service, name)] = value

    def delete_password(self, service, name):
        if (service, name) not in self.store:
            raise KeyError(name)
        del self.store[(service, name)]


KEYRING = FakeKeyring()


def install_keyring():
    """Use the pretend Credential Manager from now on. It starts empty: no SNMP login saved."""
    tracker._keyring = lambda: KEYRING


def save_login(community=COMMUNITY):
    KEYRING.set_password(tracker.KEYRING_SERVICE, "community", community)


def forget_login():
    KEYRING.store.clear()


SAMPLES = {"cisco_ios": SS.catalyst_stack, "cisco_nxos": SS.nexus, "dell_powerconnect": SS.dell,
           "aruba_mas": SS.aruba}


class SnmpSwitches:
    """with SnmpSwitches(dead={address}) as fake: snmpread.read answers from the sample of each switch's type
    (or "No answer." for an address in `dead`), and any telnet/SSH connect fails and is recorded in fake.logins."""

    def __init__(self, dead=()):
        self.dead = set(dead)
        self.asked = []
        self.logins = []

    def read(self, switch, creds, snmp_settings):
        self.asked.append((switch["address"], dict(creds), dict(snmp_settings)))
        if switch["address"] in self.dead or switch["type"] not in SAMPLES:
            return snmpread._empty(switch, f"No answer from {switch['address']} over SNMP.")
        return snmpread.read_facts(SS.walker(SAMPLES[switch["type"]]()), switch)

    def connect(self, *args, **kwargs):
        self.logins.append(args[0] if args else "?")
        raise OSError("a telnet/SSH session was opened during an SNMP run")

    def __enter__(self):
        self._real = (snmpread.read, switches.connect)
        snmpread.read, switches.connect = self.read, self.connect
        return self

    def __exit__(self, *exc):
        snmpread.read, switches.connect = self._real
        return False
