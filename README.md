# Switch Multitool

One app to check, document and change your network switches: find ports that haven't been used in months, see what's plugged in where, draw and print the switches, track devices, and send config changes. (It used to be called Port Analyzer. That's now the name of just the unused-ports tool.)

It works with every type of switch on our network: Cisco Catalyst, Cisco Nexus, Dell PowerConnect 5548P and Aruba S3500. It runs on your own computer in your web browser. Nothing is hosted anywhere, and nobody else on the network can reach it.

![Every switch drawn as a small chassis: green lights are ports in use, empty sockets are ports unused for 6+ months](docs/results.png)

---

## Install (Windows)

You only do this once.

1. **Install Python 3.12 or newer** from <https://www.python.org/downloads/>.
   On the first installer screen, tick **"Add python.exe to PATH"**.
2. **Get the app**, either way works:
   - With Git, in a Command Prompt:
     ```
     cd %USERPROFILE%\Documents
     git clone https://github.com/JWu-Online/cisco-port-analyzer.git
     ```
   - Without Git: on the [GitHub page](https://github.com/JWu-Online/cisco-port-analyzer), click **Code → Download ZIP** and unzip it.
3. **Double-click `RunAnalyzer.bat`.**
   The first time, it spends a minute or two installing what it needs (it has to reach pypi.org). After that it starts in a few seconds.

Your browser opens to `http://127.0.0.1:5000`. Keep the black window open while you use the app; closing it stops the app.

**Mac or Linux:** run `tools/start.sh` instead.

If you used the old version, you no longer need to set up the `venv` folder yourself. `RunAnalyzer.bat` makes its own, so you can delete the old `venv` folder.

## The home page

The app opens on its home page. Every tool has a card, in three groups: **Look something up**, **Draw and document** and **Change switches**.

**Settings** (the gear in the top right corner, on the home page and on every tool) has the **Switch list**, the **SNMP login** and the **Colors**. The search box finds them too.

**Don't know which tool you need?** Type what you want to do in the search box, like `unused ports`, `copy a port`, `print` or `acl`. It lists the matching features and which tool each one is in. Press **Enter** to open the first one, or use the arrow keys to pick another; **Esc** clears it. It opens the right part of the tool for you, like **Copy ports** inside Config change.

If the switch list is empty or no SNMP login is saved yet, the home page says so and links to where you set it up. Every tool has a **Home** link at the top.

**Change the colors:** click **Settings** (the gear), then **Colors**, and pick one. It changes right away, on every page and on drawings you saved before.

| Theme | What it looks like |
|---|---|
| **Match Windows** | light or dark, whichever this PC is set to (how the app starts) |
| **Light**, **Dark** | always that one |
| **LaGuardia**, **LaGuardia dark** | LaGuardia Community College's colors, from its website |
| **Console** | an old green terminal |
| **Neon** | pink and purple |

It's kept in your browser on this PC, so it doesn't change anyone else's. Colors that mean something, like green for a port in use, mean the same in every theme. Printed pages and PDFs stay on white. The server's website doesn't have themes.

## Port Analyzer: find unused ports

### 1. Add your switches (first time only)
Click **Settings** (the gear), then **Switch list** (or, on the Port Analyzer page, **Switch list → Edit switches**) and click **Import a file**. Pick a CSV with a header row like this (columns in any order):
```
address,type,protocol,building,location,name
10.99.0.1,cisco_nxos,ssh,M Building,Main MDF,CORE-1
10.99.4.11,cisco_ios,telnet,C Building,C3 IDF,C3-IDF
10.99.4.12,aruba_mas,telnet,M Building,M2 IDF,M2-IDF
10.99.4.13,dell_powerconnect,telnet,B Building,B2 IDF,B2-IDF
```
This is the same format as Switch Port Finder, so the list you already use there works here too (the `name` column is optional; a column called `hostname` or `device name` works as well). Click **Save switches**.

You can also **Paste a list** (`address, type, ssh or telnet, location, building, name`) or **Add a switch** by hand.

**Names:** the **Name** column is yours, to keep a big list organized; type whatever you call the switch (usually its hostname). Reports still use the name the switch itself gives when it's logged into; your name is used when a switch can't be read, and the Network map also uses it to recognise a switch by name. **Find by name, address, building…** above the list narrows it to the rows that match every word you type.

**Picking a switch fast:** everywhere you choose switches (Port Analyzer, Stack topology, Port documentation, Network map, and the Switch filter on the results), click the **Switches** box and start typing part of a name, an address, a building or a location, like `b3`, `10.0.2` or `c bldg 9300`. The list shrinks as you type; pick with the mouse, or the arrow keys and **Enter**. **Esc** puts it back the way it was. For the type you can write the model, like `2960x`, `N7k`, `5548P` or `S3500`. Use **Test** on a row to check its type and that it can be read (with the **Read with** choice above the run button): it reads the switch's ports and tells you how many look unused.

| Type | Use it for |
|---|---|
| `cisco_ios` | Cisco Catalyst: 2960S/X, 3560, 3650, 3750, 4506/4507, 4948, 9200L |
| `cisco_nxos` | Cisco Nexus 7000 and 9000 |
| `dell_powerconnect` | Dell PowerConnect 5500 series: 5524, 5548, 5548P |
| `aruba_mas` | Aruba Mobility Access Switches (ArubaOS): S1500, S2500, S3500 |

### 2. Pick what to check
- **Switches:** every switch, one building, or one switch. Type part of its name or address to find it.
- **Unused for at least:** how many months counts as unused (6 by default).

### 3. Pick how to read the switches, and run
**Read with: SNMP (no login)** is the default: nothing to type, it uses the Device tracker's saved SNMP login (see [Read with](#read-with-snmp-no-login-or-log-in-cli) below). For **Log in (CLI)**, enter your username and password, plus the enable password if your switches ask for one. If the SSH switches (the Nexus cores) use a different login than the telnet switches, tick **SSH switches use a different login**. Click **Check ports**. You can watch each switch being read in the log.

Passwords are only kept in memory for the run. They are never written to disk.

### Read with: SNMP (no login) or Log in (CLI)
Port Analyzer, Stack topology, Port documentation, LLDP neighbors and Network map each have a **Read with** choice above their run button:
- **SNMP (no login)**, the default. Reads each switch over read-only SNMP and **logs in to nothing**, so there's nothing to type. It uses the SNMP login saved on the **Device tracker** tab (and that tab's timeout and retries). Set it up there first: until it's saved, these tabs say "Set up the SNMP login on the Device tracker tab first." and nothing starts. The SNMP login is never typed on these tabs.
- **Log in (CLI)**. Logs in to each switch over telnet or SSH with the username and password you type, the way the app always has. The login fields only show when this is picked.

Each tab remembers the choice of its last run (in `data\settings.json`).

**When to pick Log in (CLI):**
- **Stack topology, to copy port configs** (and use the move list). Only a login can read a port's config. Dell stack cables aren't shared over SNMP either.
- **A switch that doesn't share something over SNMP.** Its log line and its result end with "Not shared over SNMP: ..." (for example VLANs on some Aruba or Dell switches). Run that switch again with Log in to get it.
- **A switch that doesn't answer SNMP** (its SNMP access list doesn't let your PC in, say). Over SNMP it's listed with that problem; the app never logs in instead by itself.

The **cable test** on a Stack topology drawing always logs in (its button says **Log in and run cable test**): it's an action on the switch, not a read.

### Reading the results

Every switch is drawn as a small chassis with one light per port:
- **Green**: in use.
- **Empty socket**: unused for at least the months you picked.
- **Amber**: the switch can't tell (see below).

Click a switch to see only its ports. The table below starts on **Inactive** ports. Click **Unsure** or **Active** too, pick a switch or building, or search for a port, description, VLAN or reason.

**Download Excel** saves exactly the ports you're looking at, plus a Summary sheet with one row per switch: ports checked, how many are inactive, how long the switch has been up, and any problems.

| Result | What it means |
|---|---|
| **Inactive** | No use for at least the months you picked. |
| **Unsure** | The switch can't prove it either way. The **Why** column says why. |
| **Active** | The link is up, or the port was used within the months you picked. |

## Stack topology

Click **Stack topology** on the home page to draw one **Cisco Catalyst** or **Dell PowerConnect 5500** (5524, 5548, 5548P) stack. A chassis such as a Catalyst 4506/4507 is drawn slot by slot, each line card as its own panel. Every member is drawn as its own front panel with ports 1–48, and each port shows its VLAN. Color the ports by **Use** (green in use, empty socket unused, amber can't tell) or by **VLAN**. The stack cables between members are drawn on the left, and you get a warning if the stack ring is broken.

1. Pick a Cisco or Dell switch from your switch list (type part of its name or address to find it), or choose **Another address…** and type one (and pick its type). Typing an address that isn't on the list and pressing **Enter** picks **Another address…** with it filled in.
2. Pick **Read with** (SNMP, or Log in to also get each port's config; see [Read with](#read-with-snmp-no-login-or-log-in-cli)) and click **Draw stack**.

Hover over a port for its description, VLAN number and name (from `show vlan brief`), status and why it got its result. Switch to **Table** for a sortable list, or click **Download CSV**.

**Copying between a Cisco and a Dell:** in the port panel and the move list, **New switch is** picks the brand you're pasting onto. Same brand as the old switch: the port's lines are copied exactly. Other brand: the settings both understand are rewritten the new switch's way (description, access or trunk, VLANs, voice VLAN, portfast, BPDU guard, shutdown), and anything else is listed as "not carried over" so you can add it by hand. Dell scripts use `configure`, an `exit` after each port, and no `!` comments; `default interface` is Cisco-only.

**Copying a port's config:** click any port (or a row in the Table) to open its panel. It shows the port's config from the switch with a **Copy config** button. Under **Paste onto another port**, type the new port (like `Gi2/0/14`) or click **Pick on the page**, and it rewrites the config for that port, ready to paste into the new switch. You can add `configure terminal` / `end` around it, and `default interface` to wipe the new port first. Reading configs needs privileged access: if the login doesn't land at the `#` prompt, fill in the enable password. Only the port sections are kept; a port line with a key or password is left out and marked with `!`.

**Move list (for replacing or consolidating switches):** click **Move list**. A panel opens at the bottom; now clicking a port adds it to the list (click again to take it off), or use **Add active ports from…** for the whole stack, one switch, or whatever matches your filter. Set **New ports start at** (like `Gi1/0/1`) and **Ports per new switch**, and every row gets its new port automatically, rolling on to the next switch after the last port (Gi1/0/48 → Gi2/0/1). Type over any row to change it. **Sort by old port** or **Group by VLAN** to reorder. Then:
- **Copy config for the new switch** (or **Download .txt**) gives one script with every port, ready to paste.
- **Print move sheet** gives a black-and-white checklist for moving cables: old port → new port, VLAN, description, a box to tick and room for notes.
- **Download CSV** for a spreadsheet.

It won't let you copy or print while two rows share a new port or a name isn't a real port. Ports without a config in the drawing (no enable access) only get their description and VLAN, and are marked **basic**. The list is kept in your browser for each stack, so it's still there if you reload or redraw the stack. Moving two old stacks onto one new switch? Make the first list, then on the second stack start where the first ended (like `Gi1/0/31`).

**Problem ports (power and slow connections):** each drawing also reads `show power inline` and the error counters, Click **Show issues** (next to Color by) to put a **triangle** next to the port number of any port with a problem (red = act on it, amber = worth a look); they're off until you turn them on. With them on, the **Issues** chip above the panels shows only those ports. The Table's **Issues** column and each port's panel (at the bottom, under **Health**) always show them. They show on screen only; printed sheets leave them out. It flags:
- **Power:** PoE fault (often a damaged cable or jack, or a bad device), power denied (the switch is out of PoE budget), PoE shut off. A switch with less than 10% of its PoE power left gets a warning at the top, and every member shows how much it's using. The port panel says what each port powers (like `IP Phone 8845 · 5.9 W`).
- **Slow connection:** lots of damaged (CRC) packets received, late collisions (a duplex mismatch), lots of output drops, half duplex, or a link stuck at 10 Mb. A gigabit port linked at only 100 Mb is mentioned in its panel but not flagged, since old phones and printers do that normally. Small error counts are ignored: it takes at least 100 errors and 0.01% of traffic. Dell drawings don't include error counters, so on a Dell only power, duplex and speed are checked.

**Cable test:** at the bottom of a port's panel (below its config), **Log in and run cable test** logs in to the switch (telnet or SSH, even on a drawing read over SNMP) and runs the switch's own cable test (TDR, `test cable-diagnostics tdr`) on that port and tells you in plain words what it found: cable good and about how long, or which pair is open, shorted or damaged and how far away. It also reads that port's error counters and power again. Things to know:
- It **interrupts the port**: the link drops for about 6 seconds (about a minute on a 4500 line card) and PoE is cut, so a phone or access point restarts. The panel says who is plugged in, and makes you tick a box first.
- It only works on copper gigabit ports. Fiber and most 10G ports can't be tested, and some switches won't test a shut-down port. When the switch refuses, you see what it said.
- "All pairs open" at the same distance on a port with no link usually just means nothing is plugged in at the far end; the distance is how long the run is.
- It needs your password again (it isn't saved anywhere), and only works when the drawing is opened from the app, not from a saved file. On the made-up example it shows a made-up result.

**Printing for the field:** click **Print / Save PDF**. It makes a black-and-white, landscape sheet that reads the same on any printer: a **solid black box** is a port in use, an **empty box** is free, a box with a **black corner** is unsure, and a **dashed box** is shut down. The VLAN is printed big in every box, with a key of VLAN names at the top. You can add a checklist of the Inactive and Unsure ports (or all ports) with a box to tick and a Notes column to write in. To get a PDF instead of paper, pick **Save as PDF** as the printer. Every drawing is saved in `data\topology\pages`, and **Earlier drawings** opens them again. To see what it looks like first, click **See a made-up example**.

**Color PDF for vendors:** to send a stack's layout to a vendor (a cabling contractor, a support company), click **Print / Save PDF**, set **Style** to **Color for sharing**, click **Print…** and pick **Save as PDF** as the printer. It's a landscape page made to be read on screen: the switch name, location and date at the top, a key of the VLANs by color (number, name and how many ports), then each switch with every port colored by its VLAN. A **filled** box is in use, an **outline** is not used in the timeframe, a **striped** box is unsure, a **diagonal line** means shut down, and the VLAN number is in every box. The 8 most-used VLANs get their own colors; the rest share grey **Other**, and trunk ports are light grey. It leaves out the switch's IP address, the tick boxes, the notes and the problem flags. Port descriptions are left out too, unless you tick **Include port descriptions** (they come as a table on the next page). Check the PDF before you send it.

**Every switch in one PDF:** to download or print the whole network at once, click **Every switch in one PDF** on the Stack topology page. Pick the switches (all of them, one building or one switch) and click **Draw every switch**. When it's done, the set is listed under **Saved sets** with:
- **Black and white PDF**: for paper. The first page lists every switch (sheet number, building, name, address, ports in use and unused). Then each switch starts on its own landscape sheet, drawn like the single-switch printout. The sheets go by building, then location, then name. Click a switch in the list, or use the PDF's bookmarks, to jump to it.
- **Color PDF**: the same set colored by VLAN, for sharing. It leaves out the switches' addresses and the reasons a switch wasn't drawn. Check it before you send it.
- **Open to print**: the same pages in the browser. Press **Ctrl+P**.

Things to know:
- It draws Cisco Catalyst, Dell PowerConnect, Cisco Nexus (with its fabric extenders) and Aruba switches, front-panel ports 1–48 of each. Uplink ports on a separate module and ports above 48 aren't drawn.
- It reads over **SNMP** with the Device tracker's saved login. If some switches don't have SNMP, pick **SNMP, then log in where SNMP can't**: after SNMP, it logs in (telnet or SSH, `show` commands only) to **only** the Cisco Catalyst and Dell switches SNMP couldn't draw. A Nexus or Aruba needs SNMP. The password is only kept in memory for the run.
- A switch that couldn't be drawn is listed on the first page with the reason, so nothing goes missing quietly.
- The PDFs are made by Microsoft Edge (or Chrome), which is already on the PC; no window opens. If the PC doesn't allow that, the set is still saved: use **Open to print** and pick **Save as PDF** as the printer.
- The sets are saved in `data\topology\all`. Port configs aren't in them. To see what one looks like first, open the made-up examples on the page.

It decides Active, Inactive and Unsure a bit more carefully than the main check, because a stack can tell it more:
- **Active** if the link is up now, or went down in the months you picked (`show interfaces link`), or Last input/output is recent, or an earlier drawing saw it up.
- **Inactive** only if the switch can see back that far: its uptime plus earlier drawings.
- **Unsure** otherwise. A member that restarted 3 weeks ago can't prove a port was unused for 6 months.

Each drawing remembers what it saw in `data\topology\history`. If you draw the same stack at least every few days, it remembers ports that were in use before a restart, so fewer show as Unsure.

**Dell PowerConnect is different:** it doesn't record when a port was last used, only how many packets each port has moved since the switch started. So a port is Active if its link is up, or it had traffic and the switch started less than the months you picked ago, or its count went up since an earlier drawing. It's Inactive if it has had no traffic at all since a start longer ago than that, or its count hasn't moved across drawings that cover that long. On the first drawing, ports that had traffic at some point but are down now show as **Unsure**. Draw the stack again every week or two and they sort themselves out. The Dell's stack cables aren't drawn.

**Dell VLAN labels:** a Dell port shows its **PVID** (the VLAN its untagged traffic goes into), so a desk port with the voice VLAN tagged on it, whether set up in general mode or with `voice vlan enable`, shows as its data VLAN, not as a trunk. Hover over it to see the VLANs it also carries tagged (like `40 VOICE-PHONES`). Only a port with two or more tagged VLANs besides the voice VLAN (an uplink or an access point trunk) shows as **TRK**. When you copy a general-mode desk port (PVID untagged, at most the voice VLAN tagged) to a Cisco, it becomes an access port with that voice VLAN instead of a trunk.

From the command line:
```
.venv\Scripts\python src\topology.py 10.99.4.11 -u admin -p telnet -m 6
.venv\Scripts\python src\topology.py 10.99.8.20 -u admin -t dell
.venv\Scripts\python src\topology.py --demo
.venv\Scripts\python src\topology.py --demo -t dell
```

## Port documentation

Click **Port documentation** on the home page to make CSVs of every port on every switch in your list (or one building, or one switch), for documentation. Pick **Read with** like on the Port Analyzer page (SNMP by default, or Log in) and click **Make CSVs**. Each switch is read once, several at a time, and the log shows how each one went. When it's done you get two downloads:
- **One CSV, every switch**: every port of every switch in one file.
- **One CSV per switch (.zip)**: a file per switch, named after it.

Each row has: Switch (its name), Address, Building, Location, **SNMP location** (what the switch's own `snmp-server location` says), Member/slot, Port, Interface, Description, VLAN, VLAN name, Tagged VLANs (the voice VLAN, or what a trunk carries; on a Cisco port that gets its voice VLAN from a `network-policy` profile instead of `switchport voice vlan`, that profile's voice VLAN number, e.g. `40` from `voice vlan 40 cos 5`), **Status** (in the switch's own words, as `show interfaces status` prints them: `connected`, `notconnect`, `disabled`, `err-disabled`, or another word the switch uses such as `sfpAbsent`; Dell and Aruba switches, which only say up or down, get the same words), Speed, Duplex, Result (Active, Inactive or Unsure for the months you picked), Last active, Why, Issues, Power (what the port powers), **MAC addresses** (every MAC the switch has learned on that port, as `0011.2233.4455`) and **MAC count** (how many). Trunk ports just say **Trunk port**, with no count.

- **Cisco Catalyst and Dell** switches, with **Log in (CLI)**, get everything the Stack topology page shows, for ports 1–48 of every stack member (uplink ports aren't included). Over **SNMP** they get every port, with VLAN and its name, tagged VLANs, status, speed, duplex, result, last active, whether it's powering something (Power: Yes) and MACs; Issues stays empty. Either way, a run uses and updates the same history the Stack topology page keeps, so either one helps the other with Unsure ports.
- **Cisco Nexus and Aruba** switches get every port, with the columns those switches can fill: description, VLAN and its name, status, result, last active and MACs.
- A switch that couldn't be read is listed under the run as **Not included**, with the reason; the others are still saved.

The CSVs are saved in `data\docs\<date-time>\`, and earlier runs stay listed on the page. They open straight in Excel. A description starting with `=`, `+`, `-` or `@` gets a `'` in front so Excel shows it as text instead of running it.

## LLDP neighbors

Click **LLDP neighbors** on the home page to see **what's plugged into each port**: every phone, access point, switch, router, computer and other device that tells the switch who it is over LLDP (and CDP, on Cisco). Pick the switches (all of them, one building or one switch), pick **Read with** like on the Port Analyzer page (SNMP by default, or Log in) and click **Read neighbors**. Each switch is read once, several at a time. **See a made-up building** shows the page without logging in anywhere.

Each run is saved in `data\lldp\` and listed on the page. **Open** shows it:
- **Totals** by type: phones, access points, switches or routers, computers, other devices (printers, cameras...), and ports with a link where nothing said who it is. Click a total to show only that type.
- **Every switch drawn like its front**: odd ports on top, even below, one square per port. A colored square with a letter is a device (**P** phone, **A** access point, **S** switch or router, **O** other); light grey with a **C** is a computer; plain light grey is a link with nothing that said who it is; an empty square is no link; striped is shut down; a red **!** is err-disabled. Hover a port to see what's on it; click it to jump to its row.
- **Under each switch, the list**: port, description, status, device, type, IP, model, its port and whether LLDP or CDP (or both) found it. **List every port** adds the ports with nothing on them.
- **Building** and **Find** (a switch, port, description, device name, IP, model or MAC) narrow it down. **Print / Save PDF** prints what's showing.

Three CSVs come with each run:
- **Devices CSV**: a row for every device found, every switch.
- **Every port CSV**: a row for every port (two rows for a port with two devices), with the device columns empty where nothing said who it is.
- **One CSV per switch (.zip)**: every port, a file per switch.

Columns: Switch, Address, Building, Location, Port, Port description, Status (the switch's own words: connected, notconnect, disabled, err-disabled...), VLAN, Connected device, Device type, Device IP, Model / platform, Its port, Capabilities, Device MAC, Found by.

Good to know: Windows 10 and 11 have a built-in LLDP driver (the "Microsoft LLDP Protocol Driver" on each network adapter) that announces the PC, but it sends only an id (its computer name or its MAC address) and its MAC, no IP or description. A device that sends only that is listed as a **Computer**, named by the id it sent. A PC with that driver turned off, a Mac or a Linux PC without an LLDP agent, and most printers send nothing, so their ports are plain grey; the MAC addresses on them are in Port documentation. A Cisco phone or access point usually answers both CDP and LLDP; it's listed once, as "CDP + LLDP". If a switch gives nothing at all, LLDP may be off on it (`lldp run` on a Catalyst). Dell and Aruba switches only give a short LLDP table, so their devices have no IP or model.

## Access points

Click **Access points** on the home page to find **where every access point is plugged in** (the switch and the port), with what you need to plan replacing them. Pick the switches (all of them, one building or one switch), pick **Read with**, and click **Find access points**.

**Read with** has two choices. Both read over SNMP first, with the Device tracker's saved SNMP login:
- **SNMP (no login)**, the default: it never logs in to a switch.
- **SNMP, then log in where SNMP can't**: after SNMP, it logs in (telnet or SSH, `show` commands only) with the login you type, **only to the switches SNMP couldn't read**: the ones that didn't answer SNMP, and the ones that answered but gave no MAC address table (so their silent access points couldn't be found). Every other switch is never logged into. The log says which switches it logged into, and the **Read by** column says how each access point's switch was read. If the login fails too, the switch is listed with both reasons. The password is only kept in memory for the run. **See a made-up building** shows the page without reading anything.

An access point is found two ways, and every row says which:
- **Announced itself**: the switch heard it over LLDP (or CDP) and it said it's an access point. Its name, model (an Aruba AP that says `MODEL: 515` is shown as **AP-515**) and IP come with it.
- **MAC maker**: the switch's MAC address table has an address that starts with an access point maker's prefix (the first half of a MAC address says who made the device) on a port that doesn't lead to another switch. That finds the access points a switch didn't hear, for example on a Catalyst where LLDP is off (`lldp run` turns it on). These have only their MAC address (and their IP when a switch knows it), so confirm them on site.

A MAC address shows up on every switch between the access point and the core, so the app picks the right port: a port that leads to another switch (it said so, or it's on your switch list) is skipped, a port with more MAC addresses than the Device tracker's busy limit (40 to start with) is taken as an uplink, and of the ports left, the one with the fewest MAC addresses wins.

**The MAC prefixes** are on the tab: Aruba's to start with. The list may not be complete, so check it against a few real access points (the MAC address on the label, or the controller's AP list) and add any prefix that's missing, one per line (like `00:0B:86`). **Back to the default list** undoes your changes. The prefix of an access point that announced itself is added for that run on its own, so if one access point of a kind announces itself, the silent ones of the same kind are found too. Aruba switches and controllers share some of these prefixes; that's why uplinks and ports to other switches are never counted.

Each run is saved in `data\aps\` and listed on the page. **Open** shows it:
- **Totals**: access points found, how many announced themselves, how many were found by MAC maker, and how many to **check before replacing** (marked with a red **!** and the words of what to check).
- **By building** and **By model**.
- **The table**: switch, port, port description, AP name, model, found by, speed, PoE, PoE class, what to check, status, VLAN, MAC, IP and read by. Click a column name to sort by it. **Building**, **Found by**, **Find** and **Only ones to check** narrow it down. **Print / Save PDF** prints what's showing.

**Check before replacing** flags a port slower than 1 Gb (new access points want 1 Gb or faster) and a port the switch doesn't power (the access point may use a power injector). **PoE class** is the power the current access point asked for (class 4 is PoE+, up to 30 W); it doesn't say how much the port could give.

**Access points CSV**: a row per access point. Columns: Building, Switch, Switch address, Location, Port, Port description, Port status, VLAN, Port speed, PoE, PoE class, AP name, Model, AP MAC, AP IP, Found by, MACs on the port, Check before replacing, Read by (SNMP or Login).

## Device tracker

Click **Device tracker** on the home page to keep track of **where every device is plugged in, day by day**. It reads every switch on your list over **SNMP** (read-only: it can't change anything) and writes down two things:
- **LLDP/CDP neighbors**: phones, access points, switches and PCs that say who they are.
- **The MAC tables**: every MAC address each switch has learned on each port, so the quiet devices (printers, cameras, most PCs) are counted too.

Each scan is compared with what it knew before and saved as a page and two CSVs. **See a made-up network** shows the page without asking any switch anything.

**Set it up once:**
1. Get a **read-only SNMP login** for the switches that lets your PC's address in. Ask whoever manages them. SNMPv3 is better because it's encrypted (a username, an authentication password and a privacy password). v2c is a community string. LibreNMS and Observium already use one, but the switches' SNMP access list probably only lets their servers in.
2. Enter it under **SNMP login** and click **Test** on one switch. It says what came back: how many ports, LLDP and CDP neighbors and MAC addresses.
3. Click **Save login**. It goes in **Windows Credential Manager**, under your Windows account. It's encrypted by Windows and is never saved in the data folder or on GitHub. The daily scan needs it saved because nobody is there to type it. **Forget saved login** removes it.
4. Under **Daily scan**, pick a time and **Every day** or **Monday to Friday**, then click **Turn on**. That makes a Windows Task Scheduler task called "Port Analyzer device tracker". It runs `tools\TrackDevices.bat` as you, in a minimized window, while you're logged on. The PC can be locked. If the PC is off or you're logged out at that time, that day is skipped. Pick a time when people are in, so their PCs are on.

**Scan now** runs the same scan right away. You can also double-click `tools\TrackDevices.bat`. The app doesn't have to be open for the daily scan.

**Names from DHCP** (optional): devices found only in a MAC table (printers, cameras, most PCs) have no name. Add your Windows DHCP servers under **Names from DHCP** (separated by commas; it starts empty) and click **Test**. Each scan then looks up every scope's leases on those servers (`Get-DhcpServerv4Scope | Get-DhcpServerv4Lease`) and gives each of those devices its lease's host name, shortened (`pc123.example.edu` becomes `pc123`). Devices that said their own name over LLDP or CDP keep it. Only active leases and reservations count, and a device with no IP from the switches gets the lease's IP. It runs as your Windows account, so the PC needs the DHCP PowerShell tools (RSAT: DHCP Server Tools) and your account needs to be allowed to read DHCP; nothing extra is saved. If the lookup fails, the scan is still saved and says why. Devices with a static IP have no lease, so they stay without a name.

**Reading a scan** (**Open** in the list):
- **What changed**: Moved, New, Missing, Back and VLAN changed, with where each device was and where it is now. Click a box to show only that kind.
- **Every device this scan found**: device, where its name came from (LLDP, CDP or DHCP), type, MAC, IP, switch, port, port description, VLAN, how it was found (LLDP, CDP, MAC table) and when it was first seen. Filter by building and type, or find by name, MAC (any format), IP, switch, port or VLAN.
- **Changes CSV**: Change, MAC, IP, Name, Type, From switch / port / VLAN, To switch / port / VLAN, Note.
- **Devices CSV**: MAC, IP, Name, Name from, Type, Model, Switch, Switch address, Building, Port, Port description, VLAN, Found by, Also seen on, First seen.

**How it decides:**
- **Where a device is**: the port where it said who it is, otherwise the port where its MAC was learned. MACs on a port that leads to another switch or an access point are only passing through, so they're skipped. So is a port with more MACs than the busy port limit (40), which is most likely an uplink that didn't say so. A device is known by its MAC address, or by its name when it only sent a name (a Cisco access point over CDP).
- **Moved**: on a different switch or port than the last place it was seen. **New**: never seen before. **VLAN changed**: same port, different VLAN.
- **Missing**: not seen for 3 scans in a row. A device only counts as not seen when its switch was read fine, so a switch that didn't answer doesn't make its devices look missing. **Back**: seen again after it went missing. A phone unplugged for a day and plugged back into the same port is neither.
- **The first scan** is the starting point, so it shows no changes.

What it remembers is kept in `data\tracker\history.json`. Scans are in `data\tracker\scans\` and are deleted after 90 days. Deleting a scan doesn't change what it remembers. **Options** changes the numbers above. **Start over** forgets everything it remembers, so the next scan becomes the new starting point.

How each switch is read: LLDP-MIB for LLDP, CISCO-CDP-MIB for CDP, Q-BRIDGE-MIB for the MAC table (Dell, Aruba, Nexus), or on a Cisco Catalyst, one MAC table per VLAN. With v2c that's `community@vlan`. With SNMPv3, the switch's SNMP group needs `context vlan- match prefix` (for example `snmp-server group TRACKER v3 priv context vlan- match prefix`). Without it, the scan says the MAC table couldn't be read for that switch, and only LLDP/CDP devices are counted there. IP addresses come from LLDP/CDP and the switches' ARP tables.

## Config change

Click **Config change** on the home page to **run commands on the switches you tick**, to **find a config line and remove it**, to **compare switches with a reference switch**, or to **copy one port's settings to other ports**. **This is the only tab that can change a switch.** It always logs in (telnet or SSH) with the login you type for the run, which is never saved.

**Which switches:** tick them in the list, use the filter and **Tick all shown**, tick a whole building, or paste names or addresses under **Or type or paste a list**. Only switches on your switch list can be ticked.

**Run commands** has two choices:
- **Look only**: `show`, `ping` and `traceroute` commands. Each switch's answer is listed. Changes nothing.
- **Change the config**: the lines you'd type after `configure terminal`, one per line, with the section first. For example:
  ```
  ip access-list standard SNMP-Access
  permit 100.110.12.0 0.0.0.255
  ```
  Leave out `configure terminal`, `end` and `write memory`: the app does those. Click **Review and run** to see exactly what will be sent, and to which switches, before anything is.

**Find and remove:**
1. Type the whole line the way `show running-config` prints it. If it should only count inside one section, type that too (`ip access-list standard SNMP-Access`, or `interface *` for every port).
2. **Find it** logs in and looks. It changes nothing, and lists which switches have the line.
3. Untick any switch that should keep it, then click **Remove it from ... switches**. You see what will be sent before it is.

**Compare** answers "are these switches running the same config, and if not, what's different?" It changes nothing.
1. Pick the **reference switch**: the one you know is right.
2. Tick the switches to check against it. To check only one part, type its section (`ip access-list standard SNMP-Access`).
3. Click **Compare**. Each switch says **Same** or **Different**, and what's different on it: `-` lines are only on the reference (this switch is missing them), `+` lines are only on this switch.

How to read the differences:
- **Settings** (VLANs, access lists, SNMP, logins, VLAN interfaces...) are shown first.
- **Ports** are folded with a count, because ports nearly always differ. Ports with the same difference are listed together.
- **Always different** is folded too: name, location, the switch's own address, certificates, and passwords the switch stores scrambled. Two switches scramble the same password differently, so the app can't tell whether those match. These don't count: a switch with only these differences is **Same**.
- The numbers in front of access list lines don't count, but their **order** does, because the first line that matches wins.
- Only switches of the same type as the reference are compared. Another type is listed as **Another type** and not read. If the reference can't be read, the run stops there.

**Copy ports** makes ports look like one port you pick, on the same switch or on others.
1. Pick the switch to copy from and type the port (`Gi1/0/5`).
2. Type the ports to copy to (`Gi1/0/6-12, Gi1/0/20`), and tick the switches they're on. To copy within one switch, tick that same switch.
3. **Look at the ports** changes nothing. It shows, for every port, its settings before and after and what would be sent.
4. Untick any switch you want to leave alone, click **Copy to ...**, and confirm.

- **The ports end up like the source.** Settings the source doesn't have are taken off, not just added to.
- **Not copied:** IP addresses, MAC addresses that port security learned, and the description (tick **Copy the description too** if you want it).
- **Left alone:** ports with another switch or router on them, ports in a port-channel, and routed ports. The list says why. The app knows what's on a port from CDP and LLDP; if a switch gives neither, it says so and you have to check for uplinks yourself.
- **It warns you** about ports in use (they may drop for a moment), ports it would turn on or off, and a VLAN, access list or policy that the other switch doesn't have.
- **Same type of switch only.** A 2960 to a 9300 counts as the same type: the old QoS lines a 9300 doesn't have (`mls qos`, `srr-queue`...) are left out and listed.
- If a port's settings changed after you looked, that switch is left alone and you look again.

**What happens on each switch when it changes something:**
1. It reads the config first. A switch that already has the lines (or no longer has the line you're removing) is left alone.
2. It sends one line at a time and reads the answer. At the first line the switch refuses, it stops there. If the switch asks a yes/no question, the app answers no and stops.
3. It reads the config again and shows what's gone and what's new.
4. It saves on the switch (`write memory`, or that switch type's own command) only if every line was taken. If a removal took other lines with it, it doesn't save and tells you. Untick **Save it on the switch** to never save: then a reboot undoes the change.

Switches go **one at a time until it has worked on one**, then 5 at a time. By default the first problem stops the run and the switches after it aren't touched. A switch that just doesn't answer is skipped, but a refused login stops the run, so a mistyped password can't lock your account.

**Good to know:**
- A new access list line goes at the **bottom** of the list. If the list has its own `deny any`, the line would do nothing there, so the app won't send it: put a lower number in front (`15 permit ...`).
- Every ticked switch gets the same lines. Catalyst, Nexus, Dell and Aruba don't type everything the same way, so do one kind at a time.
- `reload`, `erase`, `delete`, `copy`, `hostname`, `banner` and similar are refused. Lines that can cut you off (`shutdown`, `line vty`, `aaa`, deleting a whole access list) get a warning in the review, but you can still send them. Try a change on one switch first.
- **To undo a change**, use the tab again with the opposite lines. What changed on each switch is listed in the run.

Each run is saved in `data\config\` and listed under **Earlier runs**: who ran it, what was sent, what changed, and each switch's config from before the change (`before\<address>.txt`). Passwords and SNMP communities are taken out, so that copy is for reading, not for loading back into a switch.

## Port descriptions

Click **Port descriptions** on the home page to find **mislabeled ports** and fix the ones you pick. Checking only looks. Nothing changes until you tick ports, look over the exact lines, and click **Update**.

**1. Pick what to check:**

- **Trunk ports**, on every switch, one building or one switch. Every trunk should name **the switch on the other end and its port there**, like `C4-DIST-1 Te1/1/4`. A port with another switch on it is checked even if it isn't a trunk. Phone ports with one tagged VLAN are left out.
- **One switch's ports**. Every port should name **what's plugged into it**, all of it, computers first and phones last, like `LIB-PC-014, SEP0011AABBCCDD`.

**Where the names come from:** the device itself (CDP or LLDP), else your Windows DHCP servers (set them on the [Device tracker](#device-tracker) tab), else the Device tracker's last scans. A device with no name anywhere is written as its MAC address.

**Read with:** SNMP (no login), or SNMP and then a login only to the switches SNMP couldn't read.

**2. Open the report.** Each port shows its description now, what it should be, what's on the port, and a result:

| Result | What it means |
|---|---|
| **Doesn't match** | The description leaves out something that's on the port, or names something else |
| **No description** | It's empty |
| **Close** | It names everything on the port, but it's written another way, or the other switch's port is missing |
| **Right** | It already says that |
| **Can't tell** | Nothing was seen there, or nothing said who it is. You can still type a description yourself |

**3. Tick the ports to update.** The new description is in a box you can edit. **Keep the old text in front** keeps what's there now, like a jack number, and adds the new text after it. **Tick all shown** ticks everything in the list you're looking at, except ports that are right or have nothing to send.

**4. Log in and update.** You see every line first. It does one switch, and when that worked, five at a time. Each switch is read again afterwards, and it's saved only when the new descriptions are there and nothing else changed. If a description isn't what the report showed any more, nothing is sent to that switch. Check again.

Good to know:

- **A computer that's off or asleep can't be seen**, so check while people are working. A port is never emptied, and a description that names more than what's there now is **Close**, not wrong.
- A trunk needs CDP or LLDP on at **both ends** to say who's there. On a Catalyst, LLDP is off until `lldp run`.
- **Port-channels** (`Po1`) aren't checked, only the ports in them.
- A Dell takes 64 characters. A longer list is cut and says how many more there are.
- Reports are saved in `data\descriptions`, with a CSV. Updates are also on the Config change page under **Earlier runs**, with each switch's config from before.

## Voice VLAN check

Click **Voice VLAN check** on the home page to find **Avaya phones on ports with no voice VLAN**, and add it to the ones you pick. Checking only looks. Nothing changes until you tick ports, look over the exact lines, and click **Add it**.

**1. Pick the switches:** all of them, one building or one switch. Then **Read with** SNMP (no login), or SNMP and then a login only to the switches SNMP couldn't read.

**How a phone is found:** it says so itself (LLDP or CDP), or the port has a MAC address that starts with one of Avaya's prefixes. The list is at the bottom of the page and you can change it. A phone that doesn't say who made it is kept and marked **maker not known**. Phones of another make, like Cisco, are left out and counted.

**2. Open the report.** Each port with a phone gets a result:

| Result | What it means |
|---|---|
| **No voice VLAN** | The phone shares the computers' VLAN. This is the one to fix |
| **Phone isn't using it** | The port has a voice VLAN, but the phone was only seen in another VLAN. Restart the phone, and check that LLDP is on |
| **Port is in the phone VLAN** | There's no voice VLAN, but the port's own VLAN is the phone one. The phone works |
| **Can't tell** | It's a trunk port, or the switch didn't give its voice VLANs |
| **Has a voice VLAN** | Nothing to do |

**3. Tick the ports to fix.** The number in the box is the voice VLAN the switch's other ports use. If none has one, it's the one the building's other switches use, when this switch has that VLAN. Check it, and change it if it's wrong.

**4. Log in and add it.** You see every line first (`switchport voice vlan 120`). Tick **Restart the phones after adding the voice VLAN** if yours don't change by themselves (see below). It does one switch, and when that worked, five at a time. Each switch is read again afterwards, and it's saved only when the line is there and nothing else changed.

Good to know:

- **The phone drops off for a few minutes** while it changes VLANs. An Avaya phone normally restarts by itself when LLDP tells it the voice VLAN changed.
- **Restarting phones from here** turns the port's power off for about 8 seconds, then on (`power inline never`, then `power inline auto`), up to 8 ports at a time. It's the same as unplugging the phone: calls are cut off, and a computer plugged into the phone is offline until the phone is back. Tick a port that says **Phone isn't using it** to only restart its phone.
  - The voice VLAN is checked and saved first, and "power off" is never saved on the switch.
  - **If the connection drops while ports are off**, the app logs in again and turns them back on. If it can't, it says which ports, and what to type.
  - It leaves out **the port this computer is plugged into** (behind a phone, say), because the app would cut itself off. It also leaves out phones with their own power brick, trunks and bundles. The result says which phones weren't restarted and why.
  - A restart can't help when nothing tells the phone its voice VLAN: LLDP has to be on, or DHCP has to say it.
- **An Avaya phone learns its voice VLAN over LLDP** (or from DHCP). On a Catalyst, LLDP is off until `lldp run`. The report says so when a switch with phones heard nothing over LLDP.
- **The voice VLAN has to be allowed on the uplink too.** The app doesn't check that. If other phones on the switch work, it's fine.
- **Only Catalysts can be fixed from here.** Dell, Aruba and Nexus switches are checked, and you set those ports by hand or with **Copy ports** on [Config change](#config-change). With a login, an Aruba's voice VLANs can't be read, so it says **Can't tell**.
- **Some ports are never changed:** trunks, bundles, routed ports, ports that get their voice VLAN from a network-policy profile, and ports with port security for fewer than 3 devices (the phone counts in both VLANs, so the port could shut down). If one of those is ticked, nothing is sent to that switch, and it says which port to untick.
- A phone that's unplugged can't be seen. Reports are saved in `data\voice`, with a CSV.

## Move a switch

Click **Move a switch** on the home page to give a **Cisco Catalyst** the address and VLANs it needs in another building **while you can still reach it**.

**How it works:** a switch has two configs, the **running** one it's using and the **startup** one it loads when it's powered on. This tool changes only the startup one. The switch keeps working and you stay connected. Unplug it, move it, plug it in, and it starts with the new one.

**1. Read the switch.** Pick it, and if you can, a Catalyst that already works in the new building as an example: its mask, gateway, location and VLANs are filled in or shown to help. This only looks.

**2. Fill in the new building:** the new IP address, mask, gateway, name and location, which port will be the uplink, and the number each VLAN has there. A VLAN's ports, trunks and other settings change with its number.

**3. Review and prepare.** You see every line that changes. Red notes have to be fixed first. Yellow ones are things to check yourself. **Prepare the switch** then:

1. Reads the config again. If it changed since step 1, nothing is sent.
2. Writes the new config in a file on the switch, reads the file back, and compares it.
3. Copies it over the startup config, reads that back too, and deletes the file. If it isn't right, the app saves the running config again, which puts things back, and shows which lines came out wrong.

**4. Move it.** Under **Prepared moves**:

- **Still ready?** Press it right before you unplug the switch. It says so if somebody saved the config (`write memory`) since, which erases the prepared one.
- **Report of the changes** lists every line the app changed in the config: what it is, where, before and after. **Print / Save PDF** prints it with the warning label on top, so you can tape it on the switch. Below the changes it lists:
  - **Not copied, or left for you**: what a config never shows (SNMPv3 users, SSH keys), what the app left out (port security's learned addresses), and what it didn't change (old building addresses, other interfaces' addresses, ports in VLAN 1, descriptions that name an old VLAN number), each with what to do.
  - **Lines the switch didn't take**: a switch can refuse a line when it starts. **Check after the move** compares its config with the prepared one, and the missing lines are listed here to type by hand. A wrong password isn't noticed, because passwords are hidden in what's saved.
- **Undo** saves the running config again, so the switch restarts as it is now.
- **Check after the move** logs in at the new address and checks the name, address, VLANs, uplink and gateway. Then you can update your switch list with one click.

**Don't save the config on a prepared switch.** `write memory` or `copy running-config startup-config` erases the new config, and the switch starts with its old address and VLANs in the new building. A warning label says so, with the switch's name, on this page, on the report, and on Config change, Port descriptions and Voice VLAN check (they save too: leave that switch out, or untick the Save box). The label goes away when you undo the move, when **Check after the move** finds everything right, when you update your switch list, or when you delete the move's record. The app can't stop somebody from saving in PuTTY, so press **Still ready?** before you unplug it.

**What stops it:**

- **VTP isn't transparent.** In any other mode the switch takes its VLANs from another file and ignores the new ones, and in server mode it could overwrite the VLANs of other switches. Send `vtp mode transparent` with [Config change](#config-change) first. If other switches get their VLANs from this one, they stop getting new ones.
- The gateway isn't in the new subnet, or something already uses the new address.
- The management VLAN isn't on the switch, or isn't allowed on the uplink.
- The switch has no `tclsh`, which is how the app writes the file.

Good to know:

- **Prepare it shortly before the move.** If the power blips before you unplug it, it starts with the new config in the old building and drops off.
- **Bring a console cable**, and know a local login. A TACACS or RADIUS server has to know the new address.
- **The other end of the uplink** has to allow the new management VLAN. The app can't check that for you.
- Ports in VLAN 1 stay in VLAN 1. Access lists that name old addresses are listed, not changed.
- The full config has passwords in it, so it stays in memory and is never saved on the PC. `data\moves` keeps what you filled in, the changed lines and the new config, all with passwords hidden.
- It's been tested only on pretend switches. Try it on a spare one of each model first: prepare it, unplug it, and see that it comes back right.

## Replace a switch

Click **Replace a switch** on the home page to put an old switch's settings on a new one:

| Old switch | New switch |
|---|---|
| Cisco Catalyst (2960, 3560, 3750) | Catalyst 9300 |
| Dell PowerConnect 5500 series (5524, 5548) | Catalyst 2960 or 9300 |

The steps are the same for both. They say "9300" below, but it's whichever new switch you use. What's different with a Dell is in [From a Dell PowerConnect](#from-a-dell-powerconnect).

**What's copied:** the name, location, IP address and gateway, the VLANs, and each port's settings (with its port-channel, if it's in one). Nothing else. The 9300 keeps its own logins, SNMP, access lists and time servers, so give it your standard setup first. Whatever else the old switch has is listed for you to check.

**There are two ways to get it on the 9300:**

| | The 9300 is on the network | The 9300 is blank |
|---|---|---|
| What you do first | Give it a temporary address and your standard setup, and add it to the switch list | Nothing |
| What the app does | Puts the new config in the 9300's startup config and checks it | Gives you `config.txt` |
| How it gets the config | By itself, the next time it starts | You paste it over the console, or load it from USB |

**1. Read the switches.** Pick the old one, and the 9300 if it's on the network. Without one, say what kind of 9300 it is, so the ports get the right names. This only looks.

**2. Check the address and the ports.** The old switch's address is filled in, and you can type another. Ports 1 to 48 keep their number. Uplinks are listed first, because they get new names: `Gi1/0/49` becomes `Te1/1/1`, for example. Check those against the uplink module you have.

**3. Review.** Red notes have to be fixed first, yellow ones are to check. You see every line the 9300 gets, what it replaces there, and what isn't copied. Then press **Prepare the new switch** or **Save as a text file**.

**4. Swap.** Under **Replacements**:

- **Still ready?** Press it right before the swap. It says so if somebody saved the config on the 9300, which erases the prepared one.
- **Report and port list** says which cable goes in which port, and what's left to do by hand. Print it and take it with you.
- Unplug the old switch, put the 9300 in its place, plug the cables in and power it on.
- **Check after the swap** logs in and checks the name, address, VLANs, uplink and gateway. It also names the ports that were in use on the old switch and aren't now, so you find a cable in the wrong port. Then you can update your switch list with one click.
- **Undo** (before the swap) gives the 9300 its own startup config back.

**With the text file:** unplug the old switch first, because the 9300 takes over its address right away. From a USB stick, type `copy usbflash0:config.txt running-config`. USB is safer than pasting, because a console can lose letters in a long paste. Look it over, then `write memory`. The file has no passwords in it.

**What's left out on purpose:**

- **Settings a 9300 doesn't have:** the old QoS (`mls qos`, `srr-queue`, `auto qos`) and `switchport trunk encapsulation`.
- **Speed and duplex on uplinks**, because the new ones work at another speed.
- **The device addresses port security learned.** The 9300 learns them again. Untick the box to copy them.

**What stops it:** the 9300's VTP mode isn't transparent, the new switch isn't a 9300 or has more than 4 ports in use, the uplink doesn't carry the management VLAN, or something else uses the address.

Good to know:

- **Don't save the config on a prepared 9300** until the swap is done. The same warning label as for [Move a switch](#move-a-switch) says so.
- **The old switch isn't changed.** If something goes wrong, plug it back in.
- A stack is copied member by member, so the 9300s have to be a stack of the same size.
- For a text file with a C9300-48UXM, 48UN or 24UX, compare the port names with `show interfaces status` on the 9300 first. The app's list for those models isn't confirmed.
- It's been tested only on pretend switches. Try it on one spare 9300 first.

### From a Dell PowerConnect

A Dell writes its config in other words than a Cisco, so the app translates each port:

| On the Dell | On the Cisco |
|---|---|
| `switchport access vlan 20` | `switchport mode access` and `switchport access vlan 20` |
| `voice vlan enable` on the port, `voice vlan id 120` for the switch | `switchport voice vlan 120` on the port |
| `general` mode with one VLAN, and maybe the voice VLAN | an access port, with that voice VLAN |
| `general` mode with more VLANs | a trunk (yellow note: check it) |
| a trunk | a trunk. Its VLANs come from the Dell's `show vlan`, which says what it really carries |
| `channel-group 1 mode auto` | `channel-group 1 mode active` (both are LACP) |
| a VLAN name with spaces | the same name with dashes |

Descriptions, port shutdown, `power inline never`, speed and duplex come along too. Everything else is listed for you to do by hand, like `port security` and 802.1X.

**Check these:**

- **Phones.** A Dell can put a phone in the voice VLAN by itself. A Cisco can't: the port has to have the voice VLAN. The review lists the ports without one. After the swap, run [Voice VLAN check](#voice-vlan-check).
- **Portfast.** The review lists desk ports without it. On a Cisco those wait about 30 seconds each time something is plugged in. `spanning-tree portfast default` on the new switch skips that.
- **The uplink on a 2960 with 10 Gb uplinks.** `Te1/0/1` and `Gi1/0/49` are the same hole. It's called Te with a 10 Gb SFP+ in it and Gi with a 1 Gb SFP. Match the uplink to the one yours will be.
- **A 2960 that was used before** keeps its other VLANs and addresses. The review warns about the addresses. Erasing it and giving it your standard setup first is cleaner.
- Other PowerConnect models call their ports something else (`1/g5`), so the app says it can't read them.
- The Dell translation has been tested only on a made-up config. Compare a few ports with the Dell, the uplink above all, before the first swap.

## Names and locations filled in from the switches

The first time a switch is read (Check ports, Port documentation, LLDP neighbors, Network map, or **Test** in the switch list, over SNMP or with a login), its **Name** and **Location** on your switch list are filled in from the switch itself, **if they're empty**:
- **Name**: the switch's hostname, the same name the Switch column shows.
- **Location**: its SNMP location, the `snmp-server location` line in its config (`show running-config | include snmp-server location`; `show snmp location` if the login can't see the config; `syslocation` on an Aruba).

Anything you've typed is never changed. The log says how many it filled in. To have a switch's location read again, empty its Location and run again. A switch with no SNMP location set keeps an empty Location.

## Network map

Click **Network map** on the home page to see **which of your switches connect to which**. Each switch on your switch list is logged into once (several at a time) and asked who it's plugged into, using CDP and LLDP. **Only switches are drawn**: the ones on your list, plus any other switch they see whose address is in **Also draw switches found in** (`10.0.0.0/16` to start with; `10.0.x.x` works too, and several ranges can be separated with commas). Those extra switches are drawn with a **dashed outline** and say "not on your list": they aren't logged into, so you only see their links to your switches. Routers, phones, access points, wireless controllers and switches outside the range are left out. Empty the range to draw only your list.

**Drawing one:** pick which switches (all of them, or one building), pick **Read with** like on the Port Analyzer page (SNMP by default, or Log in), and click **Draw the map**. The map opens in a new tab and is saved in `data\network\pages\`, so earlier maps stay listed. Passwords are used for that run only and never saved. **See a made-up network** shows what a map looks like without logging in anywhere.

**How it's laid out:** the **Nexus switches are the core** at the top (they do distribution too, so it's labelled **Core / distribution**), and every other switch is **access**, grouped by building underneath. A closet plugged into another closet (a daisy chain) hangs under that one; if it has no uplink of its own, it's drawn with the closet it's plugged into, even when that one is in another building. If a switch is in the wrong layer, click it and pick the right one; that's saved (in `data\network\layers.json`) and every map uses it from then on. **Automatic** puts it back.

**Finding your way around a big map:**
- **Building**: one building, with the core switches it's plugged into.
- **Find**: type a name, address or model to highlight it; press **Enter** (or pick a name from the list) to show only that switch and what it's plugged into. **Show everything** goes back.
- **Show Core / Access**: hide a whole layer, for example access, to see just the core. **Not on your list** hides or shows the dashed switches.
- **Collapse closets**: each building's closets become one box ("10 closet switches"); click a box to open it and **▴ Collapse** to close it again. It starts on when there are more than 30 closet switches.
- **Hover** a switch to light up its links and see its ports; hover a line for the ports at each end. Hovering a closet lights only its own way up (its line, its building's shared line, and the switch above), not every closet in the building. A line between two closets runs through the gaps between switches, never across one. **Click** a switch for its details, every link (port here, the switch it goes to, their port), **Show only this and its links** and **Draw this stack** (Cisco Catalyst and Dell switches).
- **Fit**, **+** and **-** zoom; **Print / Save PDF** prints what's on screen on one landscape page.

**How the links are found:** each link is usually reported by both ends and is drawn once; a thick line with ×2 means two or more links between the same switches. Dell and Aruba switches only speak LLDP, and a Cisco only sees them if it runs LLDP (`lldp run`). A switch on your list that nothing reports is looked for by its MAC address in the other switches' MAC tables (and, on Cisco, the ARP table) and drawn with a **dashed line** to the port it was found on.

**Notes at the top of the map** tell you about anything to check: a switch that refused the login (still drawn where its neighbours say it is, with a red **!**), a switch on your list that isn't linked to anything, the switches drawn dashed, and any neighbour that **calls itself a switch but is outside the range**. That last one is named so you can add it to the switch list if it's really yours; it isn't drawn. A dashed switch is put in the building of the closet it's plugged into; one plugged straight into the core goes in a "Not on your list" group at the end.

**Update your switch list from the map.** After a map is drawn, the Network map page shows **Update your switch list** with what the map found:
- **Switches that aren't on your list** (the dashed ones, in your address range): name, address, model, a type worked out from the model, and the building of the closet it hangs off. Tick the ones to add (change the type or building if you need to) and click **Add**. They get the same connection (SSH or telnet) as your other switches of that type, and their Location fills in from the switch the first time it's read.
- **Switches on your list whose neighbors see them at another address**: the map couldn't read the address on your list, but the switch next to it reports it somewhere else (it was probably moved or re-addressed). Tick one to change its address on your list.
- **Switches on your list that nothing answers and no switch sees**: listed so you can check them and delete the ones that are gone.

Nothing on your list is ever replaced by this, and nothing is added twice: an address that's already on the list, or a name that's already on it at another address, is skipped and it says why. The map only logs into switches on your list, so draw it again after adding some: it reads them and may find more switches behind them.

Mapping just one building still draws the core switches it's plugged into, as yours, from the switch list.

## How it knows when a port was last used

Each type of switch keeps track differently:

| Switch | What the app reads |
|---|---|
| Cisco Catalyst | `show interfaces`: Last input / Last output. A port that's down stops sending, so the newer of the two is when it was last in use. |
| Cisco Nexus | `show interface`: Last link flapped (when a down port went down). |
| Aruba S3500 | `show interface`: link status last changed. |
| Dell 5548P | No timestamp at all. A down port with 0 packets since the switch started hasn't been used since then. A down port that did have traffic is **Unsure**, because the switch doesn't record when. |

**Over SNMP** (Read with: SNMP) every type is read the same way: a port that's up is Active; a down port went down when its `ifLastChange` says (since the switch started); a Dell down port with no traffic since the switch started hasn't been used since then, and one with traffic is Unsure. The Why column ends with "(SNMP)".

"Never used" only reaches back to when the switch last restarted (or its counters were cleared). So a never-used port is only **Inactive** if the switch has been up longer than the months you picked. Otherwise it's **Unsure**, and the reason says how long the switch has been up. The old version called these inactive no matter what.

## Server (background documentation)

This is for a Windows Server VM, not for your work PC. The **server** reads every switch on a schedule, once a day on weekdays during business hours, and keeps a dated record of what each one looked like and what changed. Later you can look back when something breaks. It collects and keeps; it has no alerts yet. **The PC app stays as it is**: you still use `RunAnalyzer.bat` for reports and troubleshooting. It reads over SNMP with the Device tracker's saved login, or logs in with a login you type when you pick Log in (CLI). The server is read-only too: it reads the switches over SNMP (GETBULK). Only the optional **config backup** logs in to a switch (telnet/SSH), and it runs `show` commands only.

Both live in this same folder. A work PC just never runs `server\SetupServer.bat`.

**The rule: once a day, weekdays, business hours.** Each collection runs **at most once a day**, only **Monday to Friday**, and only between **09:00 and 17:00**. The scheduled tasks are set up that way, and the website refuses a start time outside those hours or a weekend day. The server itself also refuses any other run, however it was started (by hand, or a second time the same day). It reads nothing and writes the reason in the run log, for example "skipped: outside business hours" or "skipped: already ran today". A run that crashed or was skipped doesn't use up the day.

**What it collects** (each one can be turned on or off, and its start time changed, on the website):

| Collection | When (to start with) | How | What it saves for each switch |
|---|---|---|---|
| `status` | Monday to Friday, 09:30 | SNMP | port up/down and admin state, speed, errors and discards, the switch's uptime, and its CPU (Cisco only) |
| `macs` | Monday to Friday, 10:30 | SNMP | the MAC table per port and VLAN, ARP, LLDP and CDP neighbors |
| `nightly` (the daily snapshot) | Monday to Friday, 11:30 | SNMP | stack topology, VLANs, port documentation data, neighbors, version, and (Cisco) how long ago the running config last changed |
| `inactive` | every Monday, 14:00 | SNMP | the same result as Check ports (inactive ports) |
| `config` (config backup) | Monday to Friday, 12:30 | telnet/SSH | the running config of every switch, secrets masked. **Off by default, and the only collection that logs in** |

The times are spread out so two collections don't read the switches at once; keep them apart when you change them. `nightly` keeps its name in the folders and settings, but it now runs during the day.

**Config backup is the one that logs in.** The other four never open a telnet or SSH session; if a switch doesn't answer SNMP, that switch is recorded as failed and nothing falls back to a login. Turn `config` on only if you want the configuration text saved and compared day to day. When the config backup finishes (12:30, after `nightly`), it writes the day's changes again, so they list the configuration lines added and removed since the newest earlier day that has a config. Before it runs, or for a switch whose backup failed that day, a Cisco switch that reports a changed running config gets *The configuration changed (the config backup didn't run or failed today).* With config backup off, the daily changes still say *The configuration changed (turn on config backup to see what).*, but not what changed.

**Config backup needs the switch login saved first** (`set-logins --cli`, below). If config backup is on but no switch login is saved, each run is skipped and noted as *skipped: no switch login saved (run set-logins --cli on the VM)*, and no switch is contacted. The Collections page says this on the `config` row.

**Changing the business hours.** If the rule changes, edit `data\server\settings.json` on the VM: `"hours": {"start": "09:00", "end": "17:00", "days": ["MON", "TUE", "WED", "THU", "FRI"]}`. A start time must be at or after `start` and before `end`. Then run `SetupServer.bat` again so the scheduled tasks use the new days.

All five start **off**. Turn them on once the access check passes. A run never overlaps itself: if the last run of that collection is still going, the new one stops at once and writes "skipped: previous run still going" in the run log (the Collections page counts these). A switch that can't be reached is skipped and noted; it never stops the whole run.

**Time limit per switch.** Each collection gives one switch a set time before it's recorded as "timed out after N s" and the run moves on: `status` 120 s, `macs` 600 s, `nightly` 900 s, `inactive` 900 s, `config` 900 s. A big stack's SNMP walk, or its config over telnet, can need minutes. To change one, edit `data\server\settings.json` on the VM: `collections.<name>.limit`, in seconds (for example `"nightly": {"on": true, "at": "11:30", "limit": 1200}`). The Collections page shows each limit but doesn't change it.

### Set it up (once, on the VM)

1. Install Python 3.9 or newer **for all users** (not just you), and Git. Clone the repo on the VM like on a work PC.
2. In the `server` folder, right-click `SetupServer.bat` and choose **Run as administrator**. It asks:
   - the **service account** the collections and the website run as (`DOMAIN\name`),
   - the **domain group** allowed to open the website and the share (`DOMAIN\group`),
   - the **folder for the logs** (`D:\PortAnalyzerLogs` to start with; a relative answer is taken from the app folder and saved as a full path, and setup stops if that drive doesn't exist),
   - the service account's **password** (hidden; used for the scheduled tasks and the website, and not saved by setup).
3. It then installs the libraries, makes the scheduled tasks, the website in IIS (port 80, Windows sign-in, only the group), and the read-only share `\\<vm-name>\PortAnalyzerLogs`. IIS needs the HttpPlatformHandler module; if it's missing, setup gives the download link. If this PC's `data\switches.csv` exists, the server's switch list starts as a copy of it. An import that finds no switches (wrong column names) or a bad address is refused and the list is left as it was. Setup also lets the service account change its own scheduled tasks, so the Collections page can turn them on and off.
4. Last, Windows asks for the service account's password again (`runas`) and a new window opens **as that account**. It runs `python -m server set-logins`, then the **access check**. `set-logins` asks, in this order:
   - the **SNMP version**, `2c` or `3` (Enter keeps the current one; it starts as `2c`). For **3** it also asks the **username**, the **authentication protocol** (`SHA`, `SHA-256`, `SHA-384`, `SHA-512`, `MD5` or `none`) and the **privacy protocol** (`AES`, `AES-192`, `AES-256`, `DES` or `none`). None of these is secret, so they're saved in `data\server\settings.json` (under `snmp`).
   - only the **SNMP secrets that version needs**: the community string for 2c; for 3, the authentication password and the privacy password (none when that protocol is `none`).
   - the **switch login** (username, password, enable secret), **only when config backup is on**, or when you run `set-logins --cli`. With config backup off the server never logs in, so it isn't asked.

   Enter keeps anything already saved. To change the SNMP version or the logins later, run `set-logins` again the same way (the setup prints the `runas` command). To turn config backup on later, run `set-logins --cli` once to save the switch login, then turn `config` on in the Collections page.

**The access check** (`check-access`) reads each switch over SNMP and prints one line each: SNMP ok or failed, and why. The CLI column tries the switch login (ok or failed, and why) only when config backup is on and a switch login is saved; when config backup is off the line says `CLI not used (config backup is off)`, and when no switch login is saved it says `CLI skipped: no switch login saved (run set-logins --cli on the VM)`. Either way no telnet or SSH session is opened. Run it before you turn the collections on, and any time later. The setup prints the `runas` command to use for that, or to type the logins again.

Where the logins live: **only in the service account's Windows Credential Manager** on the VM. They are never in a file, a folder, a log or a web page, and the website never asks for or shows one. The website only says which logins are saved.

**Good to know:**
- **The account must be allowed to log on interactively** for the `runas` window to open. Group Policy often forbids that for service accounts. If the window won't open, ask whoever manages Group Policy to allow it for that account (the "Allow log on locally" right on the VM) while you type the logins. You can take the right away afterward; the scheduled tasks don't need it.
- **A server set up before config backup existed has no `config` task.** `update.bat` can switch an existing task on or off but can't create one (creating a task needs the service account's password, which only `SetupServer.bat` asks for). Until then, turning `config` on in the Collections page (or `update.bat`'s task step) says "The config backup task isn't set up on this server yet. Run SetupServer.bat again (as administrator) to add it." and the setting stays off. Run `SetupServer.bat` again as administrator once.
- **Re-running `server\SetupServer.bat` is safe.** It keeps the logs, the settings and the switch list, and makes the scheduled tasks again from the settings. That is how a changed **weekly day** for the `inactive` collection reaches Task Scheduler. (Changing an on/off or a start time on the Collections page updates Task Scheduler right away.)
- **If you change the group** on a re-run, the new group gets the rights, but the old group keeps its rights on the share and the folders. Take those away by hand (the share's permissions and the folders' Security tab).
- **Update the same way as a PC**, but see below: `update.bat` must be run as administrator on the server.

### Running it

- **The server has no start button.** Windows runs it: Task Scheduler collects, and IIS serves the website, even after a reboot or sign-out. To pause, turn collections off on the website.
- **The PC app** still starts with `RunAnalyzer.bat`, on a work PC or on the VM itself. On the VM both run side by side from the same folder: the PC app on `127.0.0.1:5000` with its own `data` files and its own logins, the server with its saved logins and `data\server`. Neither touches the other's settings or saved runs.
- To run one collection by hand, start its task: `schtasks /Run /TN "Port Analyzer server - status"` (or `macs`, `nightly`, `inactive`, `config`). That runs it as the service account, with its saved logins. It only reads the switches on a weekday during business hours, and only if that collection hasn't already run today; otherwise it writes why in the run log. Don't run `ServerTask.bat status` as yourself: it would read *your* Credential Manager, which has no switch logins, so every switch would fail at the login.

### The folders

Under the log folder, one folder per day:

```
2026-12-08\
  nightly\<switch address>\   topology.json, vlans.json, portdocs.json, neighbors.json, version.txt, meta.json
  config\<switch address>\    config.txt, secrets masked (only when config backup is on)
  nightly\changes.md          what changed since the last snapshot, switch by switch, in plain words (config lines from the newest earlier day that has a config; written by nightly, then again by config backup)
  nightly\changes.json        the same, for a program
  macs\1030\<address>.json    one file per switch, in a folder named for the run's start time
  status\status.jsonl         one line per switch from that day's status run
  inactive\<address>.json     the weekly inactive-ports result
  runs.jsonl                  every run: what, when, switches ok / failed / skipped, and why
settings-log.jsonl            who turned what on or off, or changed what, and when
```

Everything is plain text or JSON (UTF-8), so it can be read without the app. Switches are named by their address; the switch list's Name is shown beside it. **Kept:** `status` and `macs` for 90 days (the day's first run of any collection deletes older ones, so this works with `nightly` off too); `nightly`, `config`, `inactive`, `runs.jsonl` and `settings-log.jsonl` are kept for good.

### Reading it

- **The share:** `\\<vm-name>\PortAnalyzerLogs`, read-only, for the domain group.
- **The website:** `http://<vm-name>/`. It signs you in with your Windows login, and only the group gets in. Pages:
  - **Days**: each day's changes and runs (ok, failed, skipped).
  - **Switch**: one switch's daily snapshots, its changes over time and its last 7 days of status (one check each business day: did it answer, and did its error counters go up since the check before). **Compare** a switch between two dates: the ports, stack members, neighbors and the config diff (days from before config backup existed kept `config.txt` in `nightly\<switch address>\`; both layouts compare).
  - **Collections**: each collection's on/off switch, its start time (and, for `inactive`, its weekday), its time limit per switch, its last run, how long a run takes, disk used per day and overlap skips in the last 7 days. It shows the business hours and refuses a time outside them or a weekend day. Every change is written to `settings-log.jsonl` with your name. If Task Scheduler refuses a change (the task isn't set up, or the service account isn't allowed to change it), the page says so and the setting stays as it was.
  - **Settings**: the server's switch list (same columns as the PC's), the log folder, and whether each login is saved. It never shows a login.

### Updating and removing

- **Update:** right-click `update.bat` and choose **Run as administrator**. On the server it pulls the new version, installs new libraries, restarts the website and brings the scheduled tasks in line. Collections use the new code on their next run. Without administrator rights it tells you so, and the server isn't updated.
- **Remove:** `server\SetupServer.bat /remove` (as administrator) deletes the scheduled tasks, the website and the share. It keeps the logs, `data\server` and the saved logins.

## Your data

Your switch list, settings, saved reports, Stack topology drawings, Port documentation CSVs, LLDP neighbor runs, Network maps, Config change runs, Port descriptions and Voice VLAN check reports, prepared moves, Device tracker scans and any debug output live in the `data` folder next to the app. Git ignores that folder, so none of it ends up on GitHub, and updating the app never touches it.

### Deleting saved runs

Every list of saved runs has a **Delete** button on each one, and **Delete all** above the list:
- **Saved reports** at the bottom of the Port Analyzer page (each check you've run; **Open** shows an earlier one in Results)
- **Earlier drawings** on Stack topology
- **CSVs** on Port documentation
- **Runs** on LLDP neighbors
- **Maps** on Network map
- **Scans** on Device tracker
- **Reports** on Port descriptions and Voice VLAN check
- **Prepared moves** on Move a switch, and **Replacements** on Replace a switch (only the record: use **Undo** to change the switch back)
- **Earlier runs** on Config change (deleting one also deletes its copy of each switch's config from before)

**Delete** removes that one right away. **Delete all** asks first ("Are you sure?"), and it deletes every saved run of that kind, including older ones the list doesn't show. Only what that tool saved is deleted: your switch list, settings, Network map layer choices and what Stack topology remembers about each switch stay. If a file can't be deleted because it's open (a CSV in Excel, say), it says so; close it and try again.

## Updating

- Cloned with Git: double-click `update.bat` (or run `git pull`).
- On the server VM, run `update.bat` as administrator (see **Server**).
- Downloaded as a ZIP: download the new ZIP and copy your old `data` folder into it.

## Troubleshooting

**"login failed"**
Wrong username or password, or the switch wants an enable password. If the Nexus cores use a different login, tick **SSH switches use a different login**.

**"no answer"**
Wrong address, the wrong SSH/Telnet choice, or a firewall in the way. Check that you can reach it from your PC with PuTTY using the same settings.

**"Read the switch, but no ports could be read. Is the type right?"**
The app logged in but didn't recognise what the switch printed. (The Stack topology page says "couldn't place any of them as front-panel ports" for the same kind of problem.) The type is usually wrong; try **Test** with another type. If the type is right, the switch printed something in a layout the app hasn't seen. What it printed is saved in `data\debug\` (Stack topology saves `<address>-topology-<type>.txt` there too, with the passwords already taken out of the config); send that file to whoever maintains this repo.

**A full run is slow**
Each switch takes a few seconds, and one that doesn't answer waits for the login timeout. Raise **Switches at once** under **More settings** (for example to 20), or check one building.

**Device tracker: "No answer"**
SNMP is off on that switch, the community string or SNMPv3 login is wrong, or the switch's SNMP access list doesn't let your PC in. Try **Test** on that switch. A wrong SNMPv3 privacy password often looks like "No answer" too, because the switch just ignores what it can't decrypt.

**Device tracker: the daily scan didn't run**
The Device tracker page shows the last scan's messages. The task only runs while you're logged on to Windows. In Task Scheduler (Start menu, "Task Scheduler") the task "Port Analyzer device tracker" shows its last run and result. Turn it off and on again on the page after moving the app folder.

**RunAnalyzer.bat fails while installing libraries**
It needs to reach pypi.org. If your network uses a proxy, open a Command Prompt in the app folder and run `set HTTPS_PROXY=http://your-proxy:port`, then `RunAnalyzer.bat`.

## Command line

The command line still works, for one switch or the whole list:
```
.venv\Scripts\python src\analyzer.py 10.99.4.11 -u admin -t cisco_ios -p telnet -m 6
.venv\Scripts\python src\analyzer.py --list data\switches.csv -u admin -m 6 -o unused.xlsx
```
`-q inactive` (default), `-q active` or `-q all` picks which ports go in the spreadsheet. It asks for the password and enable password.

---

## For maintainers

```
RunAnalyzer.bat     starts the app; update.bat gets the newest version. Only these two are for users
data/               your switch list, settings and saved runs (not in GitHub)

In src/:
features.py         the app's name, and the home page's tools and searchable features: add new features here
app.py              web app (Flask, served by waitress on 127.0.0.1 only)
analyzer.py         reading each switch type's ports, deciding Inactive/Unsure/Active, the command line
switches.py         logging in over SSH/telnet for each switch type
report.py           the Excel report
portdocs.py         Port documentation: every port of every switch, with MAC addresses, as CSVs
lldp.py             LLDP neighbors: what's plugged into each port (LLDP + CDP), the page data and the CSVs
lldp_demo.py        the made-up building (switch outputs) for the sample page and the tests
topobook.py         Every switch in one PDF: draws each switch, the combined page (templates/topology_all.html), the PDFs through Edge
aps.py              Access points: finding them (announced, or by MAC maker past the uplinks), the port checks, the CSV, the made-up building
configcompare.py    Config change's Compare: what's different between a reference switch's config and each other one (looks only)
portdesc.py         Port descriptions: what each should say, right or wrong, the report, and what to send for the ticked ports
voicevlan.py        Voice VLAN check: finding Avaya phones, whether their port has a voice VLAN, the report, and the line to send
moveswitch.py       Move a switch: the new config, what stops it, and the check after the move
replaceswitch.py    Replace a switch: matching the ports, the new switch's config, and the text file
dellread.py         Replace a switch: an old Dell PowerConnect, put in Cisco's words
portcopy.py         Config change's Copy ports: working out what each target port would be sent to look like the source port
configchange.py     Config change: checking what's typed, reading a running-config, sending lines one at a time, comparing and saving. The only file that changes switches
tracker.py          Device tracker: reading switches over SNMP (LLDP, CDP, MAC tables, ARP), where each device is, comparing scans, the CSVs, the daily task; run by tools/TrackDevices.bat
snmpwalk.py         SNMP v2c/v3 table reads (GETBULK) with pysnmp
snmpread.py         reading one switch over SNMP into plain facts, and each tab's data from them (Read with: SNMP)
tracker_demo.py     the made-up network (five daily scans) for the sample page
network.py          Network map: CDP/LLDP from the switches on the list, plus unlisted switches in an address range, Nexus = core
network_demo.py     the made-up network (switch outputs) for the sample map and the tests
topology.py         Stack topology: reading a Cisco or Dell stack, deciding each port, PoE and error checks, the cable test, Cisco/Dell config translation, the saved page
topology_demo.py    made-up Cisco and Dell stacks for the example pages and the tests
templates/, static/ the pages (static/saved.js: the Delete / Delete all buttons and the are-you-sure dialog;
                    static/moving.js: the don't-save label for a switch that's ready to move;
                    static/readwith.js: the Read with: SNMP / Log in (CLI) choice; static/theme.css and
                    static/theme.js: the color themes, added to every page by app.py)
Next to src/:
server/             Server (background documentation): collections, the folders, the changes, the saved logins, the scheduled tasks, the website (server/web.py, server/templates); run with `python -m server`
                    server/SetupServer.bat sets it up or removes it on the VM (server/setup.ps1); server/ServerTask.bat is what the scheduled tasks run
tools/              TrackDevices.bat (the daily scan) and start.sh (Mac/Linux).
examples/           a made-up switch list
tests/              pretend switches, sample output for each type, end-to-end tests
```

**Run the tests** (no real switches needed). The test starts one pretend switch of each type, plus one with a wrong password and one with the wrong type, and drives the whole app:
```
.venv\Scripts\python tests\test_end_to_end.py
.venv\Scripts\python tests\test_topology.py
.venv\Scripts\python tests\test_portdocs.py
.venv\Scripts\python tests\test_network.py
.venv\Scripts\python tests\test_lldp.py
.venv\Scripts\python tests\test_saved.py
.venv\Scripts\python tests\test_tracker.py
.venv\Scripts\python tests\test_server.py
.venv\Scripts\python tests\test_snmpread.py
.venv\Scripts\python tests\test_aps.py
.venv\Scripts\python tests\test_topobook.py
.venv\Scripts\python tests\test_configchange.py
.venv\Scripts\python tests\test_configcompare.py
.venv\Scripts\python tests\test_portcopy.py
.venv\Scripts\python tests\test_portdesc.py
.venv\Scripts\python tests\test_voicevlan.py
.venv\Scripts\python tests\test_moveswitch.py
.venv\Scripts\python tests\test_replaceswitch.py
.venv\Scripts\python tests\test_home.py
.venv\Scripts\python tests\test_themes.py
```

**Add a switch type:** (in `src/`) in `switches.py`, add it to `TYPES`, `MODELS` and `DRIVERS`. In `analyzer.py`, write a reader that returns each port's status, VLAN, description and when it was last used (or that it was never used, and how far back the switch can see), and add it to `READERS`. Put sample output in `tests/samples.py` and the expected answers next to it.
