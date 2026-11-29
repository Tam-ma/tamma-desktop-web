// Tamma Desktop Web — progressive enhancement only. Every page works without JS.
(function () {
  "use strict";
  var root = document.documentElement;

  function setTheme(theme) {
    root.setAttribute("data-theme", theme);
    document.cookie = "tdw_theme=" + theme + "; Path=/; Max-Age=31536000; SameSite=Lax; Secure";
  }

  document.addEventListener("click", function (e) {
    var target = e.target instanceof Element ? e.target.closest("[data-theme-toggle]") : null;
    if (!target) return;
    var current = root.getAttribute("data-theme");
    if (current !== "light" && current !== "dark") {
      current = window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    }
    setTheme(current === "dark" ? "light" : "dark");
  });

  document.addEventListener("submit", function (e) {
    var form = e.target;
    if (form instanceof HTMLFormElement && form.hasAttribute("data-confirm")) {
      var msg = root.lang === "ar" ? "هل أنت متأكد؟" : "Are you sure?";
      if (!window.confirm(msg)) e.preventDefault();
    }
  });
})();
