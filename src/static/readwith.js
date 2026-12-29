/* "Read with: SNMP (no login) / Log in (CLI)" on the Port Analyzer, Stack topology, Port documentation,
   LLDP neighbors, Network map, Access points, Port descriptions, Voice VLAN check and Every switch in one PDF pages. Plain ES5, shared by those pages.

   The page has (see any of those templates):
     <fieldset class="read-with" id="readWith"> ... two radios named "readWith" (values "snmp" and "cli") ...
       <p class="notice error snmp-missing" hidden>Set up the SNMP login on the <a href="/tracker">Device tracker tab</a> first.</p>
     </fieldset>
     and the login fields in elements that show only for "Log in (CLI)".

   ReadWith.setup(box, { tab: "docs", saved: settings.read_with, snmpLogin: true|false, cli: [elements],
                         onChange: function (choice) {} })  -> { value: function () { return "snmp" or "cli"; } }
   The choice is saved by the app when a run starts (settings.json "read_with"), so it comes back next time. */
var ReadWith = (function () {
  "use strict";

  function value(box) {
    var picked = box.querySelector('input[name="readWith"]:checked');
    return picked && picked.value === "cli" ? "cli" : "snmp";
  }

  function setup(box, opts) {
    opts = opts || {};
    var saved = (opts.saved && opts.saved[opts.tab] === "cli") ? "cli" : "snmp";
    var radios = box.querySelectorAll('input[name="readWith"]');
    var missing = box.querySelector(".snmp-missing");
    var i;
    for (i = 0; i < radios.length; i++) {
      radios[i].checked = radios[i].value === saved;
      radios[i].addEventListener("change", sync);
    }
    function sync() {
      var choice = value(box), j;
      for (j = 0; j < (opts.cli || []).length; j++) {
        if (opts.cli[j]) opts.cli[j].hidden = choice !== "cli";
      }
      if (missing) missing.hidden = !(choice === "snmp" && opts.snmpLogin === false);
      box.setAttribute("data-choice", choice);
      if (opts.onChange) opts.onChange(choice);
    }
    sync();
    return { value: function () { return value(box); } };
  }

  return { setup: setup, value: value };
})();
