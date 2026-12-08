# Stack topology color PDF Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a *Color for sharing* style to the Stack topology Print panel that prints the stack's front panels colored by VLAN, with a VLAN key, for saving as a PDF to send to vendors.

**Architecture:** All in `templates/topology.html`. A `body.print-color` class switches the `@media print` rules from today's black-and-white sheet to a color layout. JS sets that class (and forces the VLAN color mode) just before printing and restores the screen afterwards. The existing black-and-white port rules get scoped to `body:not(.print-color)` so they don't fight the color ones.

**Tech Stack:** Flask/Jinja template, ES5 JavaScript, CSS `@media print`; tests are plain scripts (`tests/test_topology.py`, `check(label, condition)`).

**Spec:** `docs/superpowers/specs/2026-12-08-vendor-pdf-design.md`

## Global Constraints

- ES5 JavaScript only, no build step; the template stays self-contained (CLAUDE.md).
- Black and white stays the default; the black-and-white sheet must print exactly as it does today.
- The color PDF never shows the management IP (`data.host`); port descriptions only when "Include port descriptions" is ticked (off by default).
- Never color alone: every port keeps its VLAN number; the key names each color.
- VLAN grouping = the screen's VLAN mode: `D.vlans[i].slot` is `1`-`8`, `"other"`, `"trunk"` or `"routed"`; colors `var(--v<slot>)`, `var(--v-other)`, `var(--v-trunk)`.
- US Letter landscape; `print-color-adjust: exact` on anything colored.
- Every user-visible change goes in the README; run every test script before pushing (CLAUDE.md "Running and testing").

## Review Focus

- **A filter or search is active on screen when printing** → the color PDF still shows every port at full strength (no dimmed ports). Test: Task 2 checks the color print rules set `opacity: 1` on `.port`.
- **The screen is in "Use" color mode** → the PDF is still colored by VLAN, and the screen is back in "Use" mode after printing. Test: Task 1 manual check step.
- **Ctrl+P after picking Color, then Black and white** → each print follows the panel's current choice. Test: Task 1 manual check step.
- **Dark mode on the PC** → the PDF page is white with dark text. Test: Task 2 checks `body.print-color` print rules set a white background.
- **No port has a description, box ticked** → no empty table, just nothing. Test: Task 1 manual check on a stack with descriptions removed is not practical; the builder skips the section when `rows.length === 0` (stated in Task 1 Step 3).

---

### Task 1: Style choice in the Print panel, and the JS that prepares the color print

**Files:**
- Modify: `templates/topology.html` (`#print-opts` markup ~line 470; printing JS ~lines 1791-1834)
- Test: `tests/test_topology.py` (section "The page", ~line 204)

**Interfaces:**
- Produces (used by Task 2's CSS):
  - `#po-style` `<select>`: options `bw` ("Black and white for paper", selected) and `color` ("Color for sharing").
  - `.po-bw` wraps the Port list + Notes controls; `.po-color` wraps the `#po-desc` checkbox ("Include port descriptions", unchecked). Each hidden when the other style is picked. The hint `<p class="po-hint">` text swaps too.
  - `body.print-color` while a color print is being prepared; `body.print-desc` when descriptions are included.
  - `<div class="print-only print-color-head">` with `.pc-title` (hostname, `· where` if any, `· checked <generated>`; **no** `data.host`), `.pc-line` ("Filled = in use · Outline = not in use in the last N months · Striped = unsure · Number in each box = VLAN"), and `#pc-key` (filled by JS).
  - `<section id="print-desc-list" class="print-only">`.

- [ ] **Step 1: Write the failing test** — in `tests/test_topology.py` after the "move list" check:

```python
    ok &= check("color PDF: style choice, description option, color header without the IP, description list",
                all(f'id="{i}"' in html for i in ("po-style", "po-desc", "pc-key", "print-desc-list"))
                and 'value="color"' in html and "print-color-head" in html)
    ip_html = T.render_html(T.build_stack(demo_outputs(), "10.0.99.7", 6)[0])
    head = ip_html.split('class="print-only print-color-head"', 1)[1].split("</div>\n  </div>", 1)[0]
    ok &= check("color PDF header leaves out the management IP", "10.0.99.7" not in head)
```

(The header block's closing must match what Step 3 writes; adjust the split marker to the real markup.)

- [ ] **Step 2: Run it to make sure it fails**

Run: `python tests/test_topology.py`
Expected: the two new lines print `FAIL`.

- [ ] **Step 3: Implement**
  - Markup above. The panel's `po-go` button label stays "Print…".
  - `function preparePrint()` replaces `buildPrintList` as the `po-go` and `beforeprint` handler:
    - reads `#po-style`; toggles `print-color` and `print-desc` on `body`;
    - black and white: calls the existing `buildPrintList()` unchanged;
    - color: saves `root.dataset.color` to `savedColor`, sets `root.dataset.color = "vlan"`, fills `#pc-key` from `D.vlans` with the same grouping as `renderLegend()` (swatch span with inline `background`, `vlanFull(v.vlan)`, port count; "Other (…)" chip; trunk/routed light grey), and fills `#print-desc-list` when `print-desc`: heading "Port descriptions · <hostname>", table `.pdesc` with columns `UNIT`, Port, VLAN (swatch + number + `vlanName`), Description — only ports in `all` with a non-empty `i.p.desc`; nothing at all when there are none.
  - `afterprint`: remove `print-color`/`print-desc`; if `savedColor` is set, restore `root.dataset.color` and clear it. (Keep the existing move-sheet `afterprint` handler.)
  - `#po-style` `change`: toggle `.po-bw` / `.po-color` hidden and swap the hint text: color → "Color layout for sending, landscape. To get a PDF, choose “Save as PDF” as the printer. Check it before it leaves the college."
  - The Print button's `title` becomes "Print or save as a PDF: black and white for paper, or color for sharing".

- [ ] **Step 4: Run the tests and make sure they pass**

Run: `python tests/test_topology.py`
Expected: new checks `PASS`, ends with `ALL PASSED`.

- [ ] **Step 5: Check by hand** in the browser pane at `/topology/demo` (app running with `PA_NO_BROWSER=1`): open Print, pick Color, tick descriptions; in the console run the `beforeprint` path (`window.dispatchEvent(new Event("beforeprint"))`) and confirm `body.print-color`, `#root[data-color=vlan]`, `#pc-key` has chips, `#print-desc-list` has rows; dispatch `afterprint` and confirm the screen's color mode is back to "Use". Switch the panel to Black and white, dispatch `beforeprint` again: no `print-color` class.

- [ ] **Step 6: Commit**

```bash
git add templates/topology.html tests/test_topology.py
git commit -m "Stack topology: Color for sharing choice in the Print panel"
```

### Task 2: The color print layout

**Files:**
- Modify: `templates/topology.html` (`@media print` block, ~lines 321-424)
- Test: `tests/test_topology.py`

**Interfaces:**
- Consumes: Task 1's `body.print-color`, `body.print-desc`, `.print-color-head`, `#pc-key`, `#print-desc-list`, `.pdesc`.

- [ ] **Step 1: Write the failing test**

```python
    css = html.split("@media print", 1)[1]
    ok &= check("color PDF: its own print rules, white page, full-strength ports, exact colors",
                "body.print-color" in css and "body:not(.print-color) .port" in css
                and "opacity: 1" in css and "print-color-adjust: exact" in css)
```

- [ ] **Step 2: Run it to make sure it fails**

Run: `python tests/test_topology.py` → the new line prints `FAIL`.

- [ ] **Step 3: Implement**, inside the existing `@media print`:
  - Scope today's black-and-white rules for `.port`, `.ph-legend .port`, `.port[data-act=…]`, `.port.shut…`, `.port.err`, `.port.absent`, `.led…`, `.member`, `.member-head…`, `.role`, `.plabel` under `body:not(.print-color)` so they look exactly as before in black and white.
  - Black and white hides `.print-color-head` and `#print-desc-list`; color hides `.print-head`, `#print-list`, `.flag`, the move sheet, and shows `#plate-view` always.
  - `body.print-color`: white page, dark text (also in dark mode); members keep the screen's chassis look; `.port { opacity: 1 !important; print-color-adjust: exact; }` (and the `-webkit-` form); `#pc-key` as a wrapping row of chips with 14×14 swatches; `.pc-title` 17px bold.
  - `body.print-color.print-desc #print-desc-list { break-before: page; }`; `.pdesc` bordered table like `.plist`, swatch beside the VLAN number, rows don't split across pages.
  - Each member stays whole on a page (existing `break-inside: avoid`).

- [ ] **Step 4: Run the tests and make sure they pass** → `ALL PASSED`.

- [ ] **Step 5: Check by hand**: Print → Color for sharing → Save as PDF from `/topology/demo` in light and dark mode, and once with "Use" mode and a search filter active. Expected: white page, title without the IP, key with colors/names/counts, colored panels with VLAN numbers, no flags or tick boxes. Then print Black and white and compare with today's sheet: unchanged.

- [ ] **Step 6: Commit**

```bash
git add templates/topology.html tests/test_topology.py
git commit -m "Stack topology: color print layout for vendors"
```

### Task 3: README, full test run, push

**Files:**
- Modify: `README.md` (Stack topology section, near the "Print / Save PDF" description)

- [ ] **Step 1:** Add a short "Color PDF for vendors" paragraph: Print → Style → *Color for sharing* → Save as PDF; what's in it (title, VLAN key, panels by VLAN; filled = in use, outline = not in use); leaves out the IP; descriptions only when ticked; check it before it leaves the college.
- [ ] **Step 2:** Run every test script: `python tests/test_end_to_end.py`, `tests/test_topology.py`, `tests/test_portdocs.py`, `tests/test_network.py`, `tests/test_lldp.py`, `tests/test_saved.py`, `tests/test_tracker.py`. Expected: each ends with `ALL PASSED`.
- [ ] **Step 3:** Add a line to CLAUDE.md's History once merged is Jackie's call; skip here. Commit the README, the spec and this plan:

```bash
git add README.md docs/superpowers/specs/2026-12-08-vendor-pdf-design.md docs/superpowers/plans/2026-12-08-vendor-pdf.md
git commit -m "README: color PDF for vendors; design and plan"
git push -u origin vendor-pdf
```

- [ ] **Step 4:** Give the PR link: `https://github.com/JWu-Online/cisco-port-analyzer/pull/new/vendor-pdf`.
