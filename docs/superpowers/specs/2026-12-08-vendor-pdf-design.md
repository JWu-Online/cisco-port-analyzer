# Stack topology: color PDF for vendors

**Status:** short design, approved by Jackie on 2026-12-08. Size: a small change (one page, plus README and tests).

## Why

The team sends switch layouts to vendors (cabling contractors, hardware and support companies). Today the only
printout of a stack is the black-and-white sheet, which is made to be carried into a closet and written on: solid box
= active, empty box = inactive, tick boxes and a Notes column. A vendor needs to see at a glance **which ports are on
which VLAN**, on screen, in a PDF they can open anywhere.

## Goals

- From the Stack topology page, make a **color PDF** of the stack: every member's front panel (ports 1-48) with each
  port **colored by its VLAN**, and a key that groups the VLANs by color.
- Made to be read on a screen, not written on.

## Non-goals

- The LLDP neighbors, Network map and Device tracker pages, and the Move sheet. They stay as they are.
- Generating the PDF on the server (no new install on the work PCs).
- Changing the black-and-white sheet. It stays the default and looks exactly as it does now.

## Anti-goals

- Sending internal details outside the college that the vendor doesn't need.
- A PDF that only makes sense in color (the CLAUDE.md "never color alone" rule).

## Approaches

- **A. A choice in the existing Print panel (picked by Jackie).** The panel gets *Black and white for paper* (the
  default, today's sheet) or *Color for sharing*. Color switches the page to a second print layout, and the user saves
  it with the browser's "Save as PDF", like every other page in the app. Nothing to install.
- **B. A "Download color PDF" button**, with the PDF made by the app. One click and an automatic file name, but it
  needs headless Chrome (about 150 MB) or a PDF library that's awkward on Windows on every work PC. Not picked: more
  to install and more that can break on `update.bat`.

## Design

**The Print panel** (`templates/topology.html`, `#print-opts`):
- A new **Style** choice: *Black and white for paper* / *Color for sharing*.
- With *Color for sharing* picked:
  - The black-and-white options (Port list, Notes column) are hidden.
  - A **Include port descriptions** checkbox appears (off by default).
  - The hint text changes to say it's a color layout for sending, and to pick "Save as PDF" as the printer.
- Ctrl+P keeps printing the black-and-white sheet unless *Color for sharing* is picked in the panel.

**The color PDF** (a `body.print-color` class with its own `@media print` rules, US Letter landscape):
- **Title block:** switch name, location (if known), date checked. **Not** the management IP.
- **VLAN key:** one entry per color, the same grouping the screen's VLAN mode already uses (`D.vlans` slots):
  - the 8 most-used VLANs each get their own color, with VLAN number, name (if known) and port count;
  - the rest share the grey **Other**, listing their numbers;
  - trunk/routed ports are light grey.
  - Plus a line: "Filled = in use · Outline = not in use in the last N months · Number in each box = VLAN".
- **Front panels:** the screen's VLAN coloring, printed with exact colors (`print-color-adjust: exact`), light
  background. The VLAN number stays on every port, so it still reads in black and white. Stack cables drawn as on
  screen.
- **Left out:** tick boxes, Notes column, problem flags, the port config drawer.
- **With "Include port descriptions":** a table after the panels: port, VLAN (with its color swatch), description.
  Only ports that have a description.
- Each member stays whole on a page (`break-inside: avoid`), as now.

**README:** a short "Color PDF for vendors" paragraph in the Stack topology section, including the reminder that the
PDF leaves the college, so check it before sending.

**Tests:** extend `tests/test_topology.py` to check the demo page has the Style choice, the `print-color` rules and
the description checkbox; screenshot the color print preview in light and dark mode by hand.

## Left to the builder

- Exact sizes and spacing in the color layout.
- Whether the description table goes on its own page.
- Wording of the labels and hint.

## Calls I made (check these)

- Management IP left out of the color PDF; port descriptions off unless ticked.
- More than 8 VLANs: the extra ones share grey "Other", as on screen, rather than inventing more colors.
- Inactive ports shown as an outline in their VLAN color, so the vendor also sees which ports are free.
