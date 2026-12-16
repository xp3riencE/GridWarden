/* JyuneslyMer security operations dashboard.
 *
 * Plain JavaScript, no build step, no external resources (strict CSP).
 * Every value from the API is rendered with textContent / setAttribute only:
 * innerHTML is never used with data.
 */
(function () {
  "use strict";

  var TOKEN_KEY = "jym_admin_token";
  var POLL_MS = 3000;
  var SVG_NS = "http://www.w3.org/2000/svg";

  var ATTACK_LABELS = {
    brute_force: ["Kaba kuvvet", "Brute force"],
    data_exfiltration: ["Veri sızdırma", "Data exfiltration"],
    enumeration: ["Keşif / listeleme", "Enumeration"],
    ransomware: ["Fidye yazılımı", "Ransomware"],
    mass_deletion: ["Toplu silme", "Mass deletion"],
    credential_misuse: ["Kimlik kötüye kullanımı", "Credential misuse"],
    normal: ["Normal", "Normal"]
  };
  var SEVERITY_LABELS = { critical: "Kritik", high: "Yüksek", medium: "Orta", low: "Düşük" };
  var VERDICT_LABELS = { block: "Engel", alert: "Uyarı", allow: "İzin" };

  var state = { token: null, timer: null, paused: false, inflight: false, onlyOpen: false };

  // ------------------------------------------------------------------ helpers
  function $(id) { return document.getElementById(id); }

  function el(tag, opts, children) {
    var node = document.createElement(tag);
    opts = opts || {};
    if (opts.cls) node.className = opts.cls;
    if (opts.text !== undefined && opts.text !== null) node.textContent = String(opts.text);
    if (opts.title) node.title = String(opts.title);
    if (opts.attrs) {
      Object.keys(opts.attrs).forEach(function (k) { node.setAttribute(k, String(opts.attrs[k])); });
    }
    (children || []).forEach(function (c) { if (c) node.appendChild(c); });
    return node;
  }

  function svg(tag, attrs, text) {
    var node = document.createElementNS(SVG_NS, tag);
    Object.keys(attrs || {}).forEach(function (k) { node.setAttribute(k, String(attrs[k])); });
    if (text !== undefined) node.textContent = String(text);
    return node;
  }

  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

  function fmtNum(n) {
    if (typeof n !== "number" || !isFinite(n)) return "–";
    return n.toLocaleString("tr-TR");
  }

  function fmtPct(x) {
    if (typeof x !== "number" || !isFinite(x)) return "–";
    return (x * 100).toLocaleString("tr-TR", { maximumFractionDigits: 2 }) + "%";
  }

  function fmtTime(iso) {
    if (!iso) return "–";
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    return d.toLocaleString("tr-TR", { year: "2-digit", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function attackLabel(type) {
    var l = ATTACK_LABELS[type];
    return l ? l : [String(type), String(type)];
  }

  function toast(message, isError) {
    var t = $("toast");
    t.textContent = message;
    t.className = "toast" + (isError ? " toast-error" : "");
    t.hidden = false;
    clearTimeout(toast._timer);
    toast._timer = setTimeout(function () { t.hidden = true; }, 3500);
  }

  function setConn(kind, text) {
    var c = $("conn");
    c.className = "conn conn-" + kind;
    c.textContent = text;
  }

  // ------------------------------------------------------------------ API
  function ApiError(status, message) { this.status = status; this.message = message; }

  function api(method, path, body) {
    var headers = { "X-Admin-Token": state.token || "" };
    var init = { method: method, headers: headers, cache: "no-store", credentials: "omit" };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }
    return fetch(path, init).then(function (res) {
      return res.text().then(function (text) {
        var data = null;
        try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
        if (!res.ok) {
          var msg = data && typeof data.error === "string" ? data.error : ("HTTP " + res.status);
          throw new ApiError(res.status, msg);
        }
        return data;
      });
    });
  }

  function handleAuthError(err) {
    if (err instanceof ApiError && (err.status === 401 || err.status === 503 || err.status === 429)) {
      var msg = err.status === 503
        ? "Yönetici API'si devre dışı: sunucuda JYM_ADMIN_TOKEN ayarlı değil."
        : err.status === 429
          ? "Çok fazla başarısız deneme. Lütfen biraz bekleyin."
          : "Geçersiz yönetici anahtarı.";
      logout(msg);
      return true;
    }
    return false;
  }

  // ------------------------------------------------------------------ auth
  function showLogin(message) {
    $("login").hidden = false;
    var e = $("login-error");
    if (message) { e.textContent = message; e.hidden = false; } else { e.hidden = true; }
    $("token-input").value = "";
    $("token-input").focus();
  }

  function logout(message) {
    state.token = null;
    try { sessionStorage.removeItem(TOKEN_KEY); } catch (e) { /* storage unavailable */ }
    stopPolling();
    setConn("wait", "Oturum kapalı");
    showLogin(message);
  }

  function login(token) {
    state.token = token;
    try { sessionStorage.setItem(TOKEN_KEY, token); } catch (e) { /* storage unavailable */ }
    $("login").hidden = true;
    startPolling();
  }

  // ------------------------------------------------------------------ polling
  function startPolling() {
    stopPolling();
    refresh();
    state.timer = setInterval(function () {
      if (!state.paused && !document.hidden) refresh();
    }, POLL_MS);
  }

  function stopPolling() {
    if (state.timer) clearInterval(state.timer);
    state.timer = null;
  }

  function refresh() {
    if (!state.token || state.inflight) return;
    state.inflight = true;
    var alertsPath = "/admin/alerts?limit=100" + (state.onlyOpen ? "&unacknowledged_only=true" : "");
    Promise.all([
      api("GET", "/admin/stats?hours=24"),
      api("GET", alertsPath),
      api("GET", "/admin/bans"),
      api("GET", "/admin/lockdowns"),
      api("GET", "/admin/keys"),
      api("GET", "/admin/model")
    ]).then(function (r) {
      renderStats(r[0]);
      renderAlerts(r[1].alerts || []);
      renderBans(r[2].bans || []);
      renderLocks(r[3].lockdowns || []);
      renderKeys(r[4].keys || []);
      renderModel(r[5]);
      setConn("ok", "Canlı");
      $("updated").textContent = "Güncellendi: " + new Date().toLocaleTimeString("tr-TR");
    }).catch(function (err) {
      if (!handleAuthError(err)) setConn("err", "Bağlantı hatası");
    }).then(function () { state.inflight = false; });
  }

  function action(method, path, okMessage) {
    return api(method, path).then(function () {
      toast(okMessage);
      refresh();
    }).catch(function (err) {
      if (!handleAuthError(err)) toast("İşlem başarısız: " + err.message, true);
    });
  }

  // ------------------------------------------------------------------ renderers
  function renderStats(s) {
    var v = s.by_verdict || {};
    $("kpi-total").textContent = fmtNum(s.total_events);
    $("kpi-allow").textContent = fmtNum(v.allow || 0) + " izin verildi";
    $("kpi-blocked").textContent = fmtNum(v.block || 0);
    $("kpi-alerted").textContent = fmtNum(v.alert || 0) + " uyarı";
    $("kpi-alerts").textContent = fmtNum(s.alerts_open);
    $("kpi-bans").textContent = fmtNum(s.active_bans);
    $("kpi-revoked").textContent = fmtNum(s.revoked_keys || 0) + " iptal edilmiş anahtar";
    $("kpi-locked").textContent = fmtNum(s.locked_buckets);
    renderTimeline(s.timeline || []);
    renderAttackTypes(s.by_attack_type || {});
  }

  function niceMax(v) {
    if (v <= 0) return 1;
    var p = Math.pow(10, Math.floor(Math.log10(v)));
    var steps = [1, 2, 2.5, 5, 10];
    for (var i = 0; i < steps.length; i++) if (steps[i] * p >= v) return steps[i] * p;
    return 10 * p;
  }

  function renderTimeline(rows) {
    var host = $("timeline");
    clear(host);
    var W = 760, H = 260, padL = 46, padR = 10, top1 = 18, h1 = 130, gap = 34, h2 = 50;
    var top2 = top1 + h1 + gap;
    var root = svg("svg", { viewBox: "0 0 " + W + " " + H, preserveAspectRatio: "none" });
    if (!rows.length) {
      root.appendChild(svg("text", { x: W / 2, y: H / 2, "text-anchor": "middle", "class": "axis-label" },
        "Henüz veri yok"));
      host.appendChild(root);
      return;
    }
    var n = rows.length, slot = (W - padL - padR) / n, bw = Math.max(1, slot * 0.72);
    var maxAllow = niceMax(Math.max.apply(null, rows.map(function (r) { return r.allow || 0; })));
    var maxThreat = niceMax(Math.max.apply(null, rows.map(function (r) {
      return (r.alert || 0) + (r.block || 0);
    })));

    function gridPane(top, h, max, label) {
      root.appendChild(svg("text", { x: padL, y: top - 6, "class": "pane-label" }, label));
      [0, 0.5, 1].forEach(function (f) {
        var y = top + h - f * h;
        root.appendChild(svg("line", { x1: padL, x2: W - padR, y1: y, y2: y, "class": "grid" }));
        root.appendChild(svg("text", { x: padL - 6, y: y + 3, "text-anchor": "end", "class": "axis-label" },
          fmtNum(Math.round(max * f))));
      });
    }
    gridPane(top1, h1, maxAllow, "Trafik (izin verilen)");
    gridPane(top2, h2, maxThreat, "Tehditler (uyarı + engel)");

    rows.forEach(function (r, i) {
      var x = padL + i * slot + (slot - bw) / 2;
      var label = fmtTime(r.bucket_start);
      var allow = r.allow || 0, alert = r.alert || 0, block = r.block || 0;
      var ha = allow / maxAllow * h1;
      var ra = svg("rect", { x: x, y: top1 + h1 - ha, width: bw, height: Math.max(ha, 0), "class": "bar-allow" });
      ra.appendChild(svg("title", {}, label + " · izin: " + allow));
      root.appendChild(ra);
      var hb = block / maxThreat * h2, hl = alert / maxThreat * h2;
      var rb = svg("rect", { x: x, y: top2 + h2 - hb, width: bw, height: Math.max(hb, 0), "class": "bar-block" });
      rb.appendChild(svg("title", {}, label + " · engel: " + block));
      root.appendChild(rb);
      var rl = svg("rect", { x: x, y: top2 + h2 - hb - hl, width: bw, height: Math.max(hl, 0), "class": "bar-alert" });
      rl.appendChild(svg("title", {}, label + " · uyarı: " + alert));
      root.appendChild(rl);
    });
    // x axis labels: first, middle, last
    [0, Math.floor((n - 1) / 2), n - 1].forEach(function (i, k, arr) {
      if (k > 0 && i === arr[k - 1]) return;
      var d = new Date(rows[i].bucket_start);
      var txt = isNaN(d.getTime()) ? "" : d.toLocaleTimeString("tr-TR", { hour: "2-digit", minute: "2-digit" });
      var anchor = k === 0 ? "start" : (k === arr.length - 1 ? "end" : "middle");
      var x = k === 0 ? padL : (k === arr.length - 1 ? W - padR : padL + i * slot + slot / 2);
      root.appendChild(svg("text", { x: x, y: H - 4, "text-anchor": anchor, "class": "axis-label" }, txt));
    });
    host.appendChild(root);
  }

  function renderAttackTypes(counts) {
    var host = $("attack-types");
    clear(host);
    var types = Object.keys(ATTACK_LABELS).filter(function (t) { return t !== "normal"; });
    var max = Math.max(1, Math.max.apply(null, types.map(function (t) { return counts[t] || 0; })));
    types.forEach(function (t) {
      var c = counts[t] || 0, l = attackLabel(t);
      var fill = el("div", { cls: "bar-fill" });
      fill.style.width = (c / max * 100).toFixed(1) + "%";
      host.appendChild(el("div", { cls: "bar-row" }, [
        el("span", { text: l[0], title: l[1] }),
        el("div", { cls: "bar-track" }, [fill]),
        el("span", { cls: "bar-count", text: fmtNum(c) })
      ]));
    });
  }

  function list(items) {
    var ul = el("ul");
    (items || []).forEach(function (i) { ul.appendChild(el("li", { text: i })); });
    return ul;
  }

  function button(text, title, cls, onClick) {
    var b = el("button", { cls: "btn btn-sm " + (cls || ""), text: text, title: title, attrs: { type: "button" } });
    b.addEventListener("click", function () { b.disabled = true; onClick(); });
    return b;
  }

  function fillTable(bodyId, emptyId, rows) {
    var body = $(bodyId);
    clear(body);
    rows.forEach(function (r) { body.appendChild(r); });
    $(emptyId).hidden = rows.length > 0;
  }

  function renderAlerts(alerts) {
    fillTable("alerts-body", "alerts-empty", alerts.map(function (a) {
      var l = attackLabel(a.attack_type);
      var risk = typeof a.risk_score === "number" ? a.risk_score : 0;
      var riskCls = "risk" + (risk >= 80 ? " risk-hi" : risk >= 50 ? " risk-mid" : "");
      var sev = String(a.severity);
      var verdict = String(a.verdict);
      var ack = a.acknowledged
        ? el("span", { cls: "muted", text: "Onaylandı", title: "Acknowledged" })
        : button("Onayla", "Acknowledge", "", function () {
          action("POST", "/admin/alerts/" + encodeURIComponent(a.alert_id) + "/ack", "Uyarı onaylandı");
        });
      return el("tr", { cls: a.acknowledged ? "acked" : "" }, [
        el("td", { cls: "nowrap", text: fmtTime(a.created_at) }),
        el("td", {}, [el("span", { cls: "badge sev-" + sev, text: SEVERITY_LABELS[sev] || sev, title: sev })]),
        el("td", {}, [el("span", { cls: "badge verdict-" + verdict, text: VERDICT_LABELS[verdict] || verdict, title: verdict })]),
        el("td", { text: l[0], title: l[1] }),
        el("td", { cls: "mono", text: a.principal }),
        el("td", { cls: "mono", text: a.source_ip }),
        el("td", { cls: "mono", text: a.bucket || "–" }),
        el("td", { cls: riskCls, text: risk.toFixed(0) }),
        el("td", {}, [list(a.reasons)]),
        el("td", {}, [list(a.actions_taken)]),
        el("td", {}, [ack])
      ]);
    }));
  }

  function renderBans(bans) {
    fillTable("bans-body", "bans-empty", bans.map(function (b) {
      return el("tr", {}, [
        el("td", { text: b.kind === "ip" ? "IP" : "Kimlik", title: b.kind }),
        el("td", { cls: "mono", text: b.value }),
        el("td", { text: b.reason }),
        el("td", { cls: "nowrap", text: fmtTime(b.created_at) }),
        el("td", { cls: "nowrap", text: b.expires_at ? fmtTime(b.expires_at) : "Kalıcı" }),
        el("td", {}, [button("Kaldır", "Lift ban", "btn-danger", function () {
          if (!window.confirm("Yasak kaldırılsın mı? " + b.value)) { refresh(); return; }
          action("DELETE", "/admin/bans/" + encodeURIComponent(b.ban_id), "Yasak kaldırıldı");
        })])
      ]);
    }));
  }

  function renderLocks(locks) {
    fillTable("locks-body", "locks-empty", locks.map(function (l) {
      return el("tr", {}, [
        el("td", { cls: "mono", text: l.bucket }),
        el("td", { text: l.reason }),
        el("td", { cls: "nowrap", text: fmtTime(l.locked_at) }),
        el("td", {}, [button("Kilidi aç", "Unlock bucket", "btn-danger", function () {
          if (!window.confirm("Kova kilidi açılsın mı? " + l.bucket)) { refresh(); return; }
          action("DELETE", "/admin/lockdowns/" + encodeURIComponent(l.bucket), "Kova kilidi açıldı");
        })])
      ]);
    }));
  }

  function renderKeys(keys) {
    fillTable("keys-body", "keys-empty", keys.slice().reverse().map(function (k) {
      var status = k.revoked
        ? el("span", { cls: "badge state-revoked", text: "İptal", title: k.revoked_reason || "revoked" })
        : el("span", { cls: "badge state-active", text: "Aktif", title: "active" });
      var revoke = k.revoked ? null : button("İptal et", "Revoke key", "btn-danger", function () {
        if (!window.confirm("Anahtar iptal edilsin mi? " + k.key_id)) { refresh(); return; }
        action("DELETE", "/admin/keys/" + encodeURIComponent(k.key_id), "Anahtar iptal edildi");
      });
      return el("tr", {}, [
        el("td", { cls: "mono", text: k.key_id }),
        el("td", { text: k.name }),
        el("td", { cls: "mono", text: (k.allowed_buckets || []).length ? k.allowed_buckets.join(", ") : "tümü" }),
        el("td", { cls: "nowrap", text: fmtTime(k.created_at) }),
        el("td", {}, [status]),
        el("td", {}, [revoke])
      ]);
    }));
  }

  function renderModel(m) {
    var card = $("kpi-model"), sub = $("kpi-model-sub");
    if (m.models_ready) {
      card.textContent = "Hibrit AI aktif";
      card.className = "kpi-value kpi-text status-ok";
      sub.textContent = "kurallar + anomali + sınıflandırıcı";
    } else {
      card.textContent = m.training_in_progress ? "Eğitiliyor…" : "Yalnızca kurallar";
      card.className = "kpi-value kpi-text status-warn";
      sub.textContent = m.training_in_progress ? "kurallar devrede" : "model yüklenmedi";
    }
    var dl = $("model-info");
    clear(dl);
    var metrics = m.metrics || {};
    var rows = [
      ["Mod", m.mode, "Mode"],
      ["Özellik sürümü", m.feature_version, "Feature version"],
      ["Eğitim zamanı", m.trained_at ? fmtTime(m.trained_at) : "–", "Trained at"],
      ["Uyarı / engel eşiği", m.alert_threshold + " / " + m.block_threshold, "Alert / block threshold"],
      ["Masum trafik engelleme", fmtPct(metrics.benign_block_rate), "Benign block rate"],
      ["Masum trafik uyarı", fmtPct(metrics.benign_alert_rate), "Benign alert rate"],
      ["Sınıflandırıcı makro F1", typeof metrics.classifier_macro_f1 === "number" ? metrics.classifier_macro_f1.toFixed(3) : "–", "Classifier macro F1"],
      ["Hedefler karşılandı", metrics.targets_met === undefined ? "–" : (metrics.targets_met ? "Evet" : "Hayır"), "Targets met"]
    ];
    var inc = metrics.incident_detection || {};
    Object.keys(inc).forEach(function (t) {
      rows.push(["Tespit: " + attackLabel(t)[0], fmtPct(inc[t]), "Incident detection: " + attackLabel(t)[1]]);
    });
    rows.forEach(function (r) {
      dl.appendChild(el("dt", { text: r[0], title: r[2] }));
      dl.appendChild(el("dd", { text: r[1] === undefined || r[1] === null ? "–" : r[1] }));
    });
  }

  // ------------------------------------------------------------------ wiring
  function init() {
    $("login-form").addEventListener("submit", function (ev) {
      ev.preventDefault();
      var t = $("token-input").value.trim();
      if (t) login(t);
    });
    $("logout").addEventListener("click", function () { logout(); });
    $("pause").addEventListener("click", function () {
      state.paused = !state.paused;
      this.textContent = state.paused ? "Devam et" : "Duraklat";
      if (state.paused) setConn("wait", "Duraklatıldı"); else refresh();
    });
    $("only-open").addEventListener("change", function () {
      state.onlyOpen = this.checked;
      refresh();
    });
    $("key-form").addEventListener("submit", function (ev) {
      ev.preventDefault();
      var name = $("key-name").value.trim();
      var buckets = $("key-buckets").value.split(",").map(function (s) { return s.trim(); })
        .filter(function (s) { return s.length > 0; });
      var body = { name: name };
      if (buckets.length) body.allowed_buckets = buckets;
      api("POST", "/admin/keys", body).then(function (res) {
        $("new-key-value").textContent = res.api_key;
        $("new-key").hidden = false;
        $("key-name").value = "";
        $("key-buckets").value = "";
        toast("Anahtar oluşturuldu");
        refresh();
      }).catch(function (err) {
        if (!handleAuthError(err)) toast("Anahtar oluşturulamadı: " + err.message, true);
      });
    });
    $("copy-key").addEventListener("click", function () {
      var v = $("new-key-value").textContent;
      if (navigator.clipboard && v) {
        navigator.clipboard.writeText(v).then(function () { toast("Panoya kopyalandı"); });
      }
    });

    var saved = null;
    try { saved = sessionStorage.getItem(TOKEN_KEY); } catch (e) { saved = null; }
    if (saved) login(saved); else showLogin();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
