# Network monitor: notes so far

**Status:** this is an idea, not an approved design, and nothing has been built. Discussed with Jackie from
2026-12-03 to 2026-12-08. Before building, settle the open questions at the end with Jackie.

## The goal

A system that runs 24/7. It collects data from every switch, both on a schedule and as things happen, recognizes
possible issues, and produces a report. When the team needs help finding a cause, a person gives the report, or
parts of it, to an AI.

## Decided so far

- **It collects everything itself.** There's no access to LibreNMS's database to build on.
- **No built-in AI.** The pipeline is collect → store → rules → report. This is simpler, needs no GPU server, and
  sends nothing to an AI unless a person chooses to. That matters because management raised privacy and security
  concerns.
- **A report that's easy to hand to an AI:**
  - Each issue stands on its own:
    - what happened, where, when and how often
    - the evidence: the log lines and counter numbers
    - the context: the port description, what's plugged in (Device tracker), recent config changes
  - Same headings every time, plus a CSV alongside.
  - A **Copy for AI** button:
    - It copies the issues the person picks, with IPs, MACs and names replaced by placeholders (SWITCH-1, MAC-3).
    - It puts a short question on top ("What's the likely cause, and what should I check?").
    - The key to translate the placeholders back stays on the server.
    - The person pastes it into CUNY's Copilot, signed in with a CUNY login. Only data that CUNY's Data
      Classification Standard allows may go there.
- **On the phone: no native app**, so no Mac needed.
  - A phone-friendly report page that can be added to the Home Screen. Web push works on iOS 16.4 and later for
    Home Screen web apps.
  - Teams alerts through a **Workflows webhook**. The old Teams Incoming Webhook connectors stopped working in May
    2026.
  - Alert text goes through Microsoft 365, so keep it short ("C449 Gi1/0/14 flapping, see report"). The details stay
    on the internal page.
  - Off campus, the page needs the VPN. Don't put the server on the internet.

## Proposed shape (to confirm)

**Collect**
- **Syslog:** switches push events to the server (`logging host <server>`): link up/down, err-disabled, spanning
  tree, PoE, failed logins.
- **SNMP polling, every 5 minutes:** read-only SNMPv3, reusing `snmpwalk.py`. Port status, error counters (CRC,
  input errors), traffic, CPU, temperature, PoE.
  - Counters are running totals, so store how much each one grew since the last poll.
  - A counter that suddenly resets means the switch rebooted.
- **Daily:** MAC/LLDP tables (the Device tracker's scan), and a config backup with a diff.

**Store:** one database, with an events table and a counter table. Keep 90 days.

**Rules (starter list)**
- A port flapping: more than 5 up/down events in an hour.
- An err-disabled port.
- CRC errors still rising.
- An uplink above 80% for 15 minutes.
- PoE close to its budget, or a device denied power.
- High CPU, or temperature, fan or power-supply alarms.
- A switch unreachable or rebooted.
- A burst of spanning-tree changes.
- A config change.
- A device moved, or an unknown MAC.
- "Unusual for this port": several times its usual level at the same hour last week.

Repeats are grouped: one finding per port per problem.

**Report**
- A findings page, a daily report and a CSV.
- Urgent alerts (a switch or a core uplink down) go out immediately.
- Each finding gets marked real, false alarm or fixed, and the rules are adjusted from that.

**Pilot:** one building (10–20 switches) first, then the whole campus. Build in this order:
1. The syslog receiver and the poller.
2. About 10 rules and the findings page.
3. The report and alerts.
4. Expand to the rest of campus.

## Open questions (ask Jackie)

1. **Where does it run:** a Windows server/VM or a Linux VM, with a fixed IP address every switch can reach? That
   decides:
   - a Windows service or a Linux service
   - how it receives syslog (UDP 514)
   - whether it's part of Port Analyzer or its own app
2. **The saved login on the server:** it needs a read-only SNMPv3 login saved there. That's an exception to "no
   stored passwords", like the Device tracker's. So: how is the server locked down, and who can open the page? The
   page needs a login.
3. **Switch changes:** each switch's SNMP access list must allow the server, and `logging host` must point at it.
   Who makes those changes?
4. **How network logs are classified** (Sensitive or Confidential) by CUNY's security office. That decides whether
   pasting into Copilot is allowed at all.

## Considered and set aside

- **A built-in local AI** (for example gpt-oss-20b on a GPU server, via Ollama). Kept as a possible later step; not
  needed now.
- **The Microsoft 365 Copilot Chat API.** It needs the paid Microsoft 365 Copilot add-on license, and it's built to
  answer questions about Microsoft 365 content, not to read logs.
- **Azure OpenAI in CUNY's tenant.** Possible only with approval and a budget, and the data leaves campus.
- **Building on LibreNMS's database.** No access.
- **A native iPhone app.** It needs a Mac, plus the Apple Developer Program to give it to the team. A web page plus
  Teams alerts covers what's needed.
