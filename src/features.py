"""What the app can do, for the home page: the tools, in groups, and every feature the search box can find.

Adding a feature to the app? Add a line here, with the words a person might type for it in "words".
Links may end in #something: a section's id on that page, or a tool on Config change (#find) or the switch list (#switches).
"""

NAME = "Switch Multitool"


def _f(title, href, about, words=""):
    return {"title": title, "href": href, "about": about, "words": words}


GROUPS = [
    {"title": "Look something up", "tools": [
        {"title": "Port Analyzer", "href": "/port-analyzer", "about": "Find ports nobody has used in months.", "features": [
            _f("Find unused ports", "/port-analyzer", "Ports with no use for months, on one switch or all of them, as an Excel report.",
               "inactive free empty available open idle spare old last used reclaim xlsx spreadsheet"),
            _f("Open an earlier unused-ports report", "/port-analyzer#savedTitle", "Every check is saved.",
               "saved history previous excel xlsx download delete"),
        ]},
        {"title": "LLDP neighbors", "href": "/lldp", "about": "See what's plugged into each port.", "features": [
            _f("See what's plugged into each port", "/lldp", "Phones, access points, computers and switches that say who they are.",
               "lldp cdp neighbors connected device devices phone phones computer printer camera attached faceplate"),
        ]},
        {"title": "Access points", "href": "/aps", "about": "Find the switch and port of every access point.", "features": [
            _f("Find access points", "/aps", "The switch, port, speed and power of every Aruba access point.",
               "ap aps aruba wifi wi-fi wireless wlan locate replace model"),
            _f("Change the access point MAC prefixes", "/aps#prefixTitle", "The Aruba MAC prefixes it looks for.",
               "oui vendor maker prefix prefixes missing ap"),
        ]},
        {"title": "Device tracker", "href": "/tracker", "about": "Know where every device is, and what moved since yesterday.", "features": [
            _f("See which devices moved", "/tracker#runsTitle", "New, moved, missing and returned devices, scan by scan.",
               "track moves changes changed history locate mac address host hostname computer ip arp disappeared"),
            _f("Find a device by its MAC address", "/tracker#runsTitle", "Open the newest scan and search it for the device.",
               "mac address ip host hostname computer locate where lookup search"),
            _f("Scan every day by itself", "/tracker#dailyTitle", "Pick a time, and Windows runs the scan.",
               "schedule scheduled automatic daily task timer"),
            _f("Get device names from DHCP", "/tracker#dhcpTitle", "Add your Windows DHCP servers.",
               "dhcp lease leases hostname server names"),
        ]},
    ]},
    {"title": "Draw and document", "tools": [
        {"title": "Stack topology", "href": "/topology", "about": "Draw one stack: every port, its VLAN and whether it's used.", "features": [
            _f("Draw a stack", "/topology", "Every member's ports, the VLAN on each, and whether it's been used.",
               "diagram picture drawing topology vlan vlans members faceplate layout switch print"),
            _f("Plan moving ports to a new switch", "/topology", "Draw the old stack, then Move list: new port numbers, a config script and a checklist.",
               "move list migrate migration replace replacing replacement consolidate swap new switch cables copy config 2960 9300 script"),
            _f("Test a cable", "/topology", "Draw the stack, then click a port to test its cable.",
               "cable test tdr wire wiring bad broken length pair"),
            _f("Check port power and errors", "/topology", "Draw the stack to see power and slow-connection problems.",
               "poe power watts health errors crc speed duplex slow problem"),
            _f("Translate a config between Cisco and Dell", "/topology", "Draw the stack (Log in), then see each port's config both ways.",
               "convert translate config configuration dell powerconnect catalyst"),
        ]},
        {"title": "Every switch in one PDF", "href": "/topology/all", "about": "Draw all the switches at once, to print or share.", "features": [
            _f("Print every switch's topology", "/topology/all", "One PDF with a page for each switch, in black and white or color.",
               "pdf print printout download all topologies diagrams drawings paper bulk"),
        ]},
        {"title": "Network map", "href": "/network", "about": "See which switches connect to which.", "features": [
            _f("Map how the switches connect", "/network", "Core, distribution and access, drawn from what the switches announce.",
               "network map diagram uplink uplinks links core distribution access connections topology between"),
            _f("Find switches missing from your list", "/network", "Draw the map, and it suggests switches to add, fix or remove.",
               "unlisted discover unknown new gone update switch list suggestions"),
        ]},
        {"title": "Port documentation", "href": "/port-docs", "about": "Get spreadsheets of every port on every switch.", "features": [
            _f("Export every port to a spreadsheet", "/port-docs", "Description, VLANs, use, power and MAC addresses, as CSVs.",
               "csv excel document documentation inventory list port ports description vlan vlans mac addresses count download"),
        ]},
    ]},
    {"title": "Change switches", "tools": [
        {"title": "Config change", "href": "/config", "about": "Send commands, clean up configs, compare switches, copy ports.", "features": [
            _f("Run commands on many switches", "/config#run", "Type commands once and send them to the switches you tick.",
               "command push send bulk config configure configuration add acl access-list list subnet network permit deny snmp show cli vlan mass"),
            _f("Find a config line and remove it", "/config#find", "See which switches have a line, then take it off.",
               "search delete remove config configuration line check has command acl access-list list subnet"),
            _f("Compare switches with a reference", "/config#compare", "What's different between one switch's config and the others.",
               "compare diff difference differences same standard template consistent audit check config configuration"),
            _f("Copy a port's settings to other ports", "/config#ports", "On the same switch or on others.",
               "copy paste clone duplicate port ports interface range settings config configuration vlan 2960 9300"),
        ]},
        {"title": "Port descriptions", "href": "/descriptions", "about": "Find mislabeled ports and fix the ones you pick.", "features": [
            _f("Check the descriptions of trunk ports", "/descriptions#trunks", "Does each uplink's description name the switch on the other end?",
               "label labels mislabeled wrong rename name names description descriptions trunk trunks uplink uplinks connected switch interface"),
            _f("Check the descriptions on one switch", "/descriptions#ports", "What's on each port now, next to what its description says.",
               "label labels mislabeled wrong rename name names description descriptions device devices computer phone host dhcp interface port ports"),
            _f("Rename ports", "/descriptions", "Tick the ports in a report, and their descriptions are updated.",
               "rename relabel label fix update change set description descriptions bulk interface port ports"),
        ]},
        {"title": "Voice VLAN check", "href": "/voice", "about": "Find Avaya phones on ports with no voice VLAN, and add it.", "features": [
            _f("Find phones on ports with no voice VLAN", "/voice", "Every port with an Avaya phone, on the whole network, one building or one switch.",
               "avaya phone phones voip ip telephone telephones voice vlan vlans missing without wrong check audit port ports call calls"),
            _f("Add a voice VLAN to ports", "/voice#runsTitle", "Open a report, tick the ports, and look over the lines before they're sent.",
               "avaya phone phones voip voice vlan add set fix configure missing port ports bulk"),
            _f("Restart phones", "/voice#runsTitle", "Open a report and tick the ports: their power goes off, then on.",
               "reboot restart reset power cycle inline poe bounce avaya phone phones telephone voip port ports"),
            _f("Change the phone MAC prefixes", "/voice#prefixTitle", "The Avaya MAC prefixes it looks for.",
               "oui vendor maker prefix prefixes missing avaya phone"),
        ]},
        {"title": "Move a switch", "href": "/move", "about": "Get a switch ready for another building before you unplug it.", "features": [
            _f("Change a switch's IP address and VLANs for a move", "/move", "It keeps working now, and starts with the new settings after you move it.",
               "move building relocate ip address management gateway mask vlan vlans hostname rename startup config remote readdress renumber"),
            _f("See what the app changed on a moved switch", "/move#movesTitle", "A printable report: before and after, what didn't get copied, and what to do by hand.",
               "missing not copied manual by hand report differences difference diff config changes print pdf label warning don't save write memory move moved"),
            _f("Check a switch after moving it", "/move#movesTitle", "Did it come up with the new address, VLANs and uplink?",
               "move moved building verify check ip address vlan uplink undo cancel"),
        ]},
        {"title": "Replace a switch", "href": "/replace", "about": "Put an old switch's name, IP, VLANs and ports on a new one: a 2960 to a 9300, or a Dell to a 2960.", "features": [
            _f("Copy an old switch's settings to a new one", "/replace", "Matches the ports, leaves out what the new switch doesn't have, and gets it ready to swap in. Puts a Dell PowerConnect's ports in Cisco's words.",
               "replace replacement swap upgrade migrate migration convert translate dell powerconnect 5524 5548 2960 3560 3750 9300 c9300 catalyst new old switch config configuration refresh port mapping"),
            _f("Get the new switch's config as a text file", "/replace", "To paste over the console or load from a USB stick.",
               "text txt file paste console usb config configuration download 9300 2960 blank new switch"),
            _f("Check a new switch after the swap", "/replace#runsTitle", "Its name, address, VLANs and uplink, and the ports that were in use before and aren't now.",
               "check verify after swap replace replacement cable cables wrong port report ports print undo cancel"),
        ]},
    ]},
]

# Behind the gear in the top right corner of every tool's page. The home page's search finds these too.
SETTINGS = {"title": "Settings", "tools": [
    {"title": "Switch list", "href": "/port-analyzer#switches", "about": "Add, import or edit the switches every tool uses.", "features": [
        _f("Edit the switch list", "/port-analyzer#switches", "The list of switches every tool uses.",
           "settings import paste csv add switches remove delete rename name building location address type"),
        _f("Test that a switch can be read", "/port-analyzer#switches", "The Test button on each row of the switch list.",
           "check test connection reach reachable telnet ssh snmp type"),
    ]},
    {"title": "SNMP login", "href": "/tracker#loginTitle", "about": "The read-only login that lets the tools read switches without a password.", "features": [
        _f("Set up the SNMP login", "/tracker#loginTitle", "Saved once in Windows Credential Manager, used by every tool that reads over SNMP.",
           "settings snmp community v2c v3 credentials password username login save setup"),
    ]},
    {"title": "Colors", "href": "/colors", "about": "Light, dark, LaGuardia and a few more.", "features": [
        _f("Change the app's colors", "/colors", "Light, dark, LaGuardia colors and a few more, just for you.",
           "settings theme themes dark light mode night color colors colour colours scheme palette look appearance skin lagcc laguardia red green pink"),
    ]},
]}
