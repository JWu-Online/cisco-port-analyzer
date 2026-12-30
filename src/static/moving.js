/* The don't-save label. A switch that's prepared to move (Move a switch) has its new config in the startup config, and
   saving the config on it erases that. Moving.label(name) is the label; Moving.warn(box) fills box on a page that can
   save, naming the switches that are waiting to move. */
var Moving = (function () {
  "use strict";
  function box(title, lines) {
    var d = document.createElement("div");
    d.className = "dont-save";
    d.setAttribute("role", "note");
    [["strong", "\u26A0 " + title]].concat(lines.map(function (t) { return ["p", t]; })).forEach(function (x) {
      var e = document.createElement(x[0]);
      e.textContent = x[1];
      d.appendChild(e);
    });
    return d;
  }
  function label(name, kind) {
    if (kind === "replace") {
      return box("DON'T SAVE THE CONFIG on " + name + " before the swap",
        ["No \"write memory\" and no \"copy running-config startup-config\". Saving erases the config copied from the old switch, and it starts as an empty switch."]);
    }
    return box("DON'T SAVE THE CONFIG on " + name + " before you move it",
      ["No \"write memory\" and no \"copy running-config startup-config\". Saving erases the new config, and the switch starts with its old address and VLANs in the new building."]);
  }
  function warn(where) {
    if (!where) return;
    fetch("/api/move/runs").then(function (r) { return r.json(); }).then(function (data) {
      var list = data.waiting || [];
      where.textContent = "";
      where.hidden = !list.length;
      if (!list.length) return;
      where.appendChild(box("DON'T SAVE THE CONFIG on " + list.map(function (m) { return m.old_name + " (" + m.old_address + ")"; }).join(", "),
        [(list.length === 1 ? "It's" : "They're") + " ready to move or to replace another switch, and saving erases the new config. Leave " +
         (list.length === 1 ? "it" : "them") + " out here, or untick the Save box."]));
    }).catch(function () { /* the page says so itself when the app is closed */ });
  }
  return { label: label, warn: warn };
})();
