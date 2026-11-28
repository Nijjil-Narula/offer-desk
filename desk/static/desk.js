/* Offer Desk page behaviour. No inline script is allowed by the Content-Security-Policy, so it lives here.
   Every page still works without JavaScript (the server enforces every rule); this only makes it nicer. */
(function () {
  "use strict";

  /* The status filter on the case list applies as soon as it changes. */
  document.addEventListener("change", function (event) {
    var el = event.target;
    if (el && el.matches && el.matches("select[data-autosubmit]") && el.form) {
      el.form.submit();
    }
  });

  /* New case: grey out the pay fields that do not apply to the chosen letter type. */
  var GREY = {
    annual_ctc: function (type) { return type === "INTERNSHIP"; },
    stipend_monthly: function (type) { return type !== "INTERNSHIP"; },
    duration_months: function (type) { return type === "FULL_TIME"; }
  };

  function syncPay(select) {
    var type = (select.value || "").split("|")[1] || "";
    Object.keys(GREY).forEach(function (name) {
      var input = document.getElementById(name);
      if (!input) { return; }
      var off = GREY[name](type);
      input.disabled = off;
      if (off) { input.value = ""; }
    });
  }

  /* New case: the Upload resume button opens the file chooser; a chosen PDF is sent to be read. */
  var MAX_BYTES = 5 * 1024 * 1024;

  function showResumeError(form, message) {
    var box = form.querySelector("[data-resume-error]");
    if (box) { box.textContent = message; box.hidden = !message; }
  }

  document.addEventListener("click", function (event) {
    var btn = event.target && event.target.closest ? event.target.closest("[data-resume-pick]") : null;
    if (!btn || !btn.form) { return; }
    var input = btn.form.querySelector("[data-resume-input]");
    if (input) { showResumeError(btn.form, ""); input.click(); }
  });

  document.addEventListener("change", function (event) {
    var el = event.target;
    if (!el || !el.matches) { return; }
    if (el.matches("select[data-pay-sync]")) { syncPay(el); return; }
    if (el.matches("input[data-resume-input]") && el.form) {
      var file = el.files && el.files[0];
      if (!file) { return; }
      if (!/\.pdf$/i.test(file.name) || (file.type && file.type !== "application/pdf")) {
        el.value = "";
        showResumeError(el.form, "Only PDF files can be uploaded.");
        return;
      }
      if (file.size > MAX_BYTES) {
        el.value = "";
        showResumeError(el.form, "That file is too large (5 MB at most).");
        return;
      }
      el.form.action = el.form.getAttribute("data-resume-action") || "/cases/new/resume";
      el.form.submit();
    }
  });

  function init() {
    var sel = document.querySelector("select[data-pay-sync]");
    if (sel) { syncPay(sel); }
    var pick = document.querySelector("[data-resume-pick]");
    var fallback = document.querySelector("[data-resume-fallback]");
    if (pick) { pick.hidden = false; }                  /* with JavaScript: one Upload resume button ...        */
    if (fallback) { fallback.hidden = true; }           /* ... without it: the plain file input + Read resume   */
  }
  if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", init); } else { init(); }
})();
