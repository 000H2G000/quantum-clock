(function () {
  "use strict";
  var S = window.QC_STRINGS, C = window.QC_CONFIG || {};
  var lang = localStorage.getItem("qc_lang") ||
    ((navigator.language || "en").slice(0, 2) in S ? navigator.language.slice(0, 2) : "en");

  function s(key) { return (S[lang] && S[lang][key]) || S.en[key] || key; }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function setLang(l) {
    lang = l in S ? l : "en";
    localStorage.setItem("qc_lang", lang);
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
    document.querySelectorAll("[data-i18n]").forEach(function (n) { n.textContent = s(n.dataset.i18n); });
    document.querySelectorAll("[data-lang]").forEach(function (b) {
      b.setAttribute("aria-pressed", b.dataset.lang === lang ? "true" : "false");
    });
    var contact = document.getElementById("contact-link");
    if (C.CONTACT_EMAIL) {
      contact.href = "mailto:" + C.CONTACT_EMAIL;
      contact.textContent = s("contact_email");
    } else {
      contact.href = (C.REPO || "") + "/issues/new";
      contact.textContent = s("contact_issue");
    }
    document.getElementById("repo-link").href = C.REPO || "#";
    if (last) render(last);
  }

  var last = null, form = document.getElementById("check-form"), out = document.getElementById("result");

  function row(dl, label, value) {
    dl.appendChild(el("dt", null, label));
    dl.appendChild(el("dd", null, value));
  }

  function render(state) {
    out.textContent = "";
    if (state.loading) { out.appendChild(el("p", "muted", s("checking"))); return; }
    if (state.error) { out.appendChild(el("p", "error", s("e_" + state.error))); return; }
    var r = state.data, box = el("div", "result");
    var head = el("div", "result-head");
    head.appendChild(el("span", "g g" + r.grade, r.grade));
    var ht = el("div");
    ht.appendChild(el("strong", "host", r.host));
    ht.appendChild(el("p", null, r.meaning));
    head.appendChild(ht);
    box.appendChild(head);

    var dl = el("dl");
    row(dl, s("r_tls"), r.tls_version || "–");
    row(dl, s("r_kx"), r.key_exchange || "–");
    row(dl, s("r_pq"), r.post_quantum ? s("r_yes") : s("r_no"));
    var c = r.certificate || {};
    if (c.key) {
      row(dl, s("r_cert"), c.key + (c.bits ? " " + c.bits : "") + (c.issuer ? " · " + c.issuer : "") +
        (c.expires ? " · " + s("r_expires") + " " + c.expires : ""));
    }
    if (r.hosting) row(dl, s("r_host"), r.hosting.label + (r.hosting.provider ? " (" + r.hosting.provider + ")" : ""));
    box.appendChild(dl);

    box.appendChild(el("h3", null, s("r_issues")));
    if (!r.issues.length) box.appendChild(el("p", null, s("r_none")));
    var ul = el("ul");
    r.issues.forEach(function (i) { ul.appendChild(el("li", null, i.text)); });
    box.appendChild(ul);

    if (r.fixes.length) {
      box.appendChild(el("h3", null, s("r_fixes")));
      var ol = el("ol");
      r.fixes.forEach(function (f) {
        var li = el("li", null, f.text);
        if (f.snippet) { var pre = el("pre", null, f.snippet); pre.dir = "ltr"; li.appendChild(pre); }
        ol.appendChild(li);
      });
      box.appendChild(ol);
    }
    out.appendChild(box);
  }

  function check(host) {
    last = { loading: true }; render(last);
    fetch("/api/check?host=" + encodeURIComponent(host) + "&lang=" + lang)
      .then(function (res) { return res.json().catch(function () { return { error: "internal" }; }); })
      .then(function (body) { last = body.error ? { error: body.error } : { data: body }; render(last); })
      .catch(function () { last = { error: "network" }; render(last); });
  }

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    var host = document.getElementById("host").value.trim();
    if (!host) { last = { error: "empty" }; render(last); return; }
    check(host);
  });

  document.querySelectorAll("[data-lang]").forEach(function (b) {
    b.addEventListener("click", function () { setLang(b.dataset.lang); });
  });
  setLang(lang);
})();
