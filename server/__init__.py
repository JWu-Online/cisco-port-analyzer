"""The server collector: scheduled collections of the network's switches, saved to a log folder on the VM."""

import sys
from pathlib import Path

# The server shares the app's own files (the SNMP reader, the switch types ...), which are in src/
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
