# Cisco Port Analyzer

This application connects to a Cisco switch via Telnet or SSH, analyzes the interface counters, and generates an Excel spreadsheet of all physical ports based on their activity (or inactivity) within a specified timeframe (e.g., 6 months). It also correlates interface status to document the **VLAN** each port is assigned to.

It provides both a **Command Line Interface (CLI)** and a **Web Interface**.

It also includes a **Stack Topology View** that draws each member of a switch stack with ports 1-48, the VLAN on each port, and whether the port was active in the timeframe. See [Stack Topology View](#stack-topology-view) below.

## Requirements

Ensure you have Python 3.8+ installed.

## Installation

1. Clone or download this project to your computer.
2. Open a command prompt and navigate to the project directory:
   ```bash
   cd cisco-port-analyzer
   ```
3. Create a virtual environment (Windows):
   ```bash
   python -m venv venv
   ```
4. Activate the virtual environment (Windows):
   ```bash
   .\venv\Scripts\activate
   ```
5. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage: Web Interface (Recommended)

**For Windows Users (The Easy Way):**
Simply double-click the `RunAnalyzer.bat` file in the project folder. It will automatically start the server and open your web browser for you!

**Manual Startup:**
1. Start the Flask server:
   ```bash
   python app.py
   ```
2. Open your web browser and navigate to: [http://localhost:5000](http://localhost:5000)
3. Fill in your switch IP, credentials, select your protocol, and enter the timeframe in months.
4. Select the **Query Type**: whether you want to find "Inactive Ports" (no activity) or "Active Ports" (has activity).
5. Click "Analyze & Download Excel". The spreadsheet will be generated and downloaded directly to your computer.

## Usage: Command Line Interface (CLI)

You can also run the script directly from your terminal:

```bash
python analyzer.py <hostname_or_ip> -u <username> -m <months> -q <query_type>
```

### Options:
- `-u, --username`: (Required) Your login username.
- `-p, --protocol`: The connection protocol. Choices are `telnet` or `ssh`. Default is `telnet`.
- `-o, --output`: The output Excel filename. Default is auto-generated based on the query.
- `-m, --months`: The timeframe to check against, in months. Default is `6`.
- `-q, --query`: The type of query to run. Choices are `inactive` or `active`. Default is `inactive`.

### Example:
```bash
# Find ports with NO activity in the last 3 months
python analyzer.py 192.168.1.10 -u admin -m 3 -q inactive

# Find ports that HAVE had activity in the last 12 months
python analyzer.py 192.168.1.10 -u admin -m 12 -q active
```

When you run the script, it will securely prompt you for your connection password, and optionally an enable secret.

## How It Works
The script runs the `show interfaces` command on the switch to parse the "Last input" and "Last output" counters, as well as `show interfaces status` to document the VLAN configuration. It looks for counters indicating "never" or exceeding the specified time duration (e.g. 26 weeks for 6 months). Unused logic interfaces like VLANs or Loopbacks are ignored.

## Stack Topology View

Draws every member of a Cisco switch stack as a front panel with **ports 1-48**. Each port shows its **VLAN** and is colored by **activity** (active / inactive / unknown) or by **VLAN**. It also shows the stack cables between members and flags a broken stack ring.

### Usage: Web Interface
1. Start the app (`RunAnalyzer.bat` or `python app.py`).
2. Click **Stack topology view** on the home page, or go to [http://localhost:5000/topology](http://localhost:5000/topology).
3. Enter the stack's IP, credentials and timeframe, then click **Build Topology**.

Want to see it first? Open [http://localhost:5000/topology/demo](http://localhost:5000/topology/demo) for a made-up sample stack.

### Usage: CLI
```bash
# One stack
python topology.py 192.168.1.10 -u admin

# Several stacks in one go, over SSH, 12-month window
python topology.py 192.168.1.10 192.168.1.11 -u admin -p ssh -m 12

# Sample page, no switch needed
python topology.py --demo
```
Each run saves a self-contained page to `output/<hostname>_topology_<date>.html` and opens it in your browser (`--no-open` to skip). The page also has a **Table** view and a **Download CSV** button.

### How "active" is decided
A port is **active** if any of these happened within the timeframe:
1. Its link is up right now.
2. `show interfaces link` says the link went down recently (a port that has been down since the switch booted doesn't count).
3. `show interfaces` shows a recent "Last input" or "Last output".
4. An earlier run of this tool saw it up (saved in `history/`).

If none of those are true, the port is **inactive** only when there is enough evidence to cover the whole timeframe. A switch forgets its counters when it reboots, so a member that rebooted 3 weeks ago can't prove a port was idle for 6 months. Those ports show as **unknown** instead of being wrongly marked inactive.

### Building up history (optional)
Every run saves what it saw to `history/<host>.json`. If the tool runs at least every few days, it remembers port activity across reboots, so **unknown** ports turn into real answers over time. To run it on a schedule (e.g. Windows Task Scheduler), set the `CPA_PASSWORD` (and `CPA_SECRET` if needed) environment variables so it doesn't prompt, and use `--no-open`.

History is stored on the computer that runs the tool, so pick one machine for scheduled runs.

### Commands used
`show switch`, `show switch neighbors`, `show switch stack-ports`, `show version`, `show interfaces status`, `show interfaces link`, `show interfaces`. Any command a switch doesn't support is skipped and noted on the page.

### Limits
- Cisco IOS / IOS-XE stacks (StackWise, FlexStack) and standalone switches for now. Dell and Aruba aren't supported yet.
- Only front-panel ports 1-48 are drawn. Uplink module ports (e.g. `Gi1/1/1`) and app-hosting ports are left out.
- `output/` and `history/` hold switch names, port descriptions and VLANs. They are in `.gitignore`, so keep them out of the repo.
