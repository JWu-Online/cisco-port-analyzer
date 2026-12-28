/* The color themes (static/theme.css). app.py adds this to every page's <head>, so the colors are right before anything
   shows. The choice is kept in this browser only. "" is "Match Windows": no theme, each page's own light and dark. */
var Themes = (function () {
  "use strict";
  var KEY = "pa.theme", root = document.documentElement;
  var list = [
    { id: "", name: "Match Windows", about: "Light or dark, whichever this PC is set to." },
    { id: "light", name: "Light", mode: "light", about: "Always light." },
    { id: "dark", name: "Dark", mode: "dark", about: "Always dark." },
    { id: "laguardia", name: "LaGuardia", mode: "light", about: "LaGuardia Community College's red, blue and grey." },
    { id: "laguardia-dark", name: "LaGuardia dark", mode: "dark", about: "LaGuardia Community College's red and yellow on black." },
    { id: "console", name: "Console", mode: "dark", about: "An old green terminal." },
    { id: "neon", name: "Neon", mode: "dark", about: "Pink and purple, for the night shift." }
  ];

  function find(id) {
    for (var i = 0; i < list.length; i++) if (list[i].id === id) return list[i];
    return list[0];                                    // nothing picked, or a theme that's gone
  }
  function current() {
    try { return find(localStorage.getItem(KEY) || "").id; } catch (e) { return root.getAttribute("data-theme") || ""; }
  }
  function paint(el, id) {
    var t = find(id);
    if (!t.id) { el.removeAttribute("data-theme"); el.removeAttribute("data-mode"); return; }
    el.setAttribute("data-theme", t.id);
    el.setAttribute("data-mode", t.mode);
  }
  function pick(id) {
    paint(root, id);
    try { localStorage.setItem(KEY, find(id).id); return true; } catch (e) { return false; }   // storage turned off
  }

  function refresh() { paint(root, current()); }
  refresh();
  window.addEventListener("storage", function (e) { if (e.key === KEY || e.key === null) refresh(); });   // picked in another tab
  window.addEventListener("pageshow", function (e) { if (e.persisted) refresh(); });                      // the Back button
  return { list: list, current: current, paint: paint, pick: pick };
})();
