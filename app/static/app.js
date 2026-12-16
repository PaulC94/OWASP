"use strict";
// Front de Hermes — appelle l'API en MÊME ORIGINE.
// Le cookie de session (HttpOnly) part tout seul avec chaque requête ;
// le JS ne le lit jamais. Les écritures (POST/PUT notes) joignent le jeton CSRF.

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

let currentUser = null;
let csrfToken = null;
let editingNoteId = null;

/* ---------------- helper API ---------------- */
async function api(method, path, body, extraHeaders = {}) {
  const opts = { method, headers: { ...extraHeaders } };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  let data = null;
  try { data = await res.json(); } catch (_) { /* pas de corps JSON */ }
  if (!res.ok) {
    const msg = (data && (data.detail || data.error)) || `erreur ${res.status}`;
    const err = new Error(msg);
    err.status = res.status;
    throw err;
  }
  return data;
}

// Jeton anti-CSRF (pour POST/PUT protégés). Récupéré après connexion, mis en cache.
async function getCsrf() {
  if (csrfToken) return csrfToken;
  const d = await api("GET", "/auth/csrf");
  csrfToken = d.csrf_token;
  return csrfToken;
}
async function writeApi(method, path, body) {
  const token = await getCsrf();
  try {
    return await api(method, path, body, { "X-CSRF-Token": token });
  } catch (e) {
    if (e.status === 403) { csrfToken = null; } // jeton périmé → on le reprendra
    throw e;
  }
}

/* ---------------- toast ---------------- */
let toastTimer = null;
function toast(message, kind = "") {
  const t = $("#toast");
  t.textContent = message;
  t.className = "toast " + kind;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 3600);
}

/* ---------------- navigation de vues ---------------- */
function showAuth() {
  currentUser = null; csrfToken = null;
  $("#view-app").hidden = true;
  $("#view-auth").hidden = false;
  $("#session-box").hidden = true;
}

function showApp(user) {
  currentUser = user;
  $("#view-auth").hidden = true;
  $("#view-app").hidden = false;
  $("#session-box").hidden = false;
  $("#who-name").textContent = user.display_name || user.email;
  const roleBadge = $("#who-role");
  roleBadge.textContent = user.role === "admin" ? "admin" : "membre";
  roleBadge.classList.toggle("is-admin", user.role === "admin");
  $("#dash-name").textContent = user.display_name || user.email;
  $(".tab-admin").hidden = user.role !== "admin";
  renderStatus(user);
  loadNotes();
  loadTwofaStatus();
  if (user.role === "admin") loadUsers();
  activateTab("dash");
}

function activateTab(name) {
  $$(".tab").forEach(t => t.classList.toggle("is-active", t.dataset.tab === name));
  $$(".panel").forEach(p => p.classList.toggle("is-active", p.dataset.panel === name));
}

/* ---------------- tableau de bord : état de sécurité ---------------- */
function renderStatus(user) {
  const https = location.protocol === "https:";
  const items = [
    ["Connexion chiffrée (HTTPS)", https, https ? "Trafic protégé par TLS + HSTS via Caddy." : "Ouvrez le site en https://localhost."],
    ["Mot de passe haché (Argon2id)", true, "Stocké salé et lent, jamais en clair."],
    ["Session durcie", true, "Cookie HttpOnly + Secure + SameSite, hors de portée du JS."],
    ["Protection anti-CSRF", true, "Jeton synchronizer exigé sur chaque écriture."],
    ["Double authentification", user.totp_enabled, user.totp_enabled ? "Activée sur ce compte." : "Disponible — activez-la dans l'onglet Sécurité."],
    ["Rôle vérifié côté serveur", true, `Vous êtes « ${user.role} », rechargé depuis la base.`],
  ];
  $("#status-grid").innerHTML = items.map(([title, on, desc]) => `
    <div class="status">
      <div class="s-top"><span class="dot ${on ? "on" : "off"}"></span>${title}</div>
      <div class="s-desc">${esc(desc)}</div>
    </div>`).join("");
}

// Échappement défensif pour tout texte inséré en HTML (le serveur protège déjà,
// mais on reste prudent côté client aussi).
function esc(s) {
  return String(s).replace(/[&<>"']/g, c =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

/* ---------------- inscription ---------------- */
$("#form-register").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  const payload = {
    email: f.email.value.trim(),
    password: f.password.value,
    display_name: f.display_name.value.trim() || null,
  };
  try {
    await api("POST", "/auth/register", payload);
    toast("Compte créé — connectez-vous.", "ok");
    f.reset();
    swapCard("card-login");
    $("#form-login").email.value = payload.email;
  } catch (e) { toast(e.message, "err"); }
});

/* ---------------- connexion (avec 2FA au besoin) ---------------- */
$("#form-login").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  const codeRow = $("#login-code-row");
  const payload = { email: f.email.value.trim(), password: f.password.value };
  if (!codeRow.hidden && f.code.value.trim()) payload.code = f.code.value.trim();
  try {
    const d = await api("POST", "/auth/login", payload);
    codeRow.hidden = true; f.reset();
    toast(`Bienvenue, ${d.user.display_name || d.user.email} !`, "ok");
    const me = await api("GET", "/auth/me");
    showApp(me.user);
  } catch (err) {
    if (/facteur/i.test(err.message)) {
      // la 2FA est active : on révèle le champ code et on laisse réessayer
      if (codeRow.hidden) { codeRow.hidden = false; toast("Entrez votre code à deux facteurs.", ""); }
      else { toast("Code invalide, réessayez.", "err"); }
      f.code.focus();
    } else {
      toast(err.message, "err");
    }
  }
});

$("#btn-logout").addEventListener("click", async () => {
  try { await api("POST", "/auth/logout"); } catch (_) {}
  showAuth();
  toast("Déconnecté.", "");
});

/* ---------------- bascule des cartes auth ---------------- */
function swapCard(id) {
  $("#card-login").hidden = id !== "card-login";
  $("#card-register").hidden = id !== "card-register";
}
$$("[data-show]").forEach(b => b.addEventListener("click", () => swapCard(b.dataset.show)));

/* ---------------- onglets ---------------- */
$$(".tab").forEach(t => t.addEventListener("click", () => activateTab(t.dataset.tab)));

/* ---------------- notes ---------------- */
async function loadNotes() {
  try {
    const d = await api("GET", "/notes");
    const list = $("#notes-list");
    if (!d.notes.length) { list.innerHTML = `<li class="empty">Aucune note pour l'instant.</li>`; return; }
    list.innerHTML = d.notes.map(n => `
      <li class="note">
        <div>
          <h4>${esc(n.title)}</h4>
          <p>${esc(n.body) || "<span class='muted'>(vide)</span>"}</p>
          <span class="nid">note #${n.id} · propriétaire ${n.owner_id}</span>
        </div>
        <button class="btn btn-ghost" data-edit="${n.id}" data-title="${esc(n.title)}" data-body="${esc(n.body)}">Modifier</button>
      </li>`).join("");
    $$("[data-edit]", list).forEach(b => b.addEventListener("click", () => startEdit(b.dataset)));
  } catch (e) { toast(e.message, "err"); }
}

function startEdit(ds) {
  editingNoteId = ds.edit;
  const f = $("#form-note");
  f.id.value = ds.edit; f.title.value = ds.title; f.body.value = ds.body;
  $("#note-submit").textContent = "Enregistrer";
  $("#note-cancel").hidden = false;
  f.title.focus();
}
function resetNoteForm() {
  editingNoteId = null;
  $("#form-note").reset();
  $("#note-submit").textContent = "Ajouter";
  $("#note-cancel").hidden = true;
}
$("#note-cancel").addEventListener("click", resetNoteForm);

$("#form-note").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  const body = { title: f.title.value.trim(), body: f.body.value };
  try {
    if (editingNoteId) {
      await writeApi("PUT", `/notes/${editingNoteId}`, body);
      toast("Note mise à jour.", "ok");
    } else {
      await writeApi("POST", "/notes", body);
      toast("Note ajoutée.", "ok");
    }
    resetNoteForm();
    loadNotes();
  } catch (e) { toast(e.message, "err"); }
});

/* ---------------- 2FA ---------------- */
async function loadTwofaStatus() {
  // On déduit le statut depuis /auth/me (totp_enabled).
  const enabled = !!currentUser.totp_enabled;
  $("#twofa-off").hidden = enabled;
  $("#twofa-on").hidden = !enabled;
  $("#twofa-setup").hidden = true;
}

$("#btn-2fa-setup").addEventListener("click", async () => {
  try {
    const d = await api("POST", "/auth/2fa/setup");
    $("#twofa-qr").src = "/auth/2fa/qr.png?t=" + Date.now();
    $("#backup-codes").innerHTML = d.backup_codes.map(c => `<li>${esc(c)}</li>`).join("");
    $("#twofa-off").hidden = true;
    $("#twofa-setup").hidden = false;
    toast("Scannez le QR puis confirmez avec un code.", "");
  } catch (e) { toast(e.message, "err"); }
});

$("#form-2fa-confirm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const code = e.target.code.value.trim();
  try {
    await api("POST", "/auth/2fa/confirm", { code });
    currentUser.totp_enabled = true;
    e.target.reset();
    loadTwofaStatus();
    renderStatus(currentUser);
    toast("2FA activée ✓", "ok");
  } catch (e) { toast(e.message, "err"); }
});

$("#btn-2fa-disable").addEventListener("click", async () => {
  try {
    await api("POST", "/auth/2fa/disable");
    currentUser.totp_enabled = false;
    loadTwofaStatus();
    renderStatus(currentUser);
    toast("2FA désactivée.", "");
  } catch (e) { toast(e.message, "err"); }
});

/* ---------------- admin ---------------- */
async function loadUsers() {
  try {
    const d = await api("GET", "/admin/users");
    $("#users-list").innerHTML = d.users.map(u => `
      <li>
        <span>${esc(u.display_name)} <span class="u-mail">${esc(u.email)}</span></span>
        <span class="role-badge">#${u.id}</span>
      </li>`).join("");
  } catch (e) {
    $("#users-list").innerHTML = `<li class="empty">${esc(e.message)}</li>`;
  }
}

/* ---------------- démarrage ---------------- */
(async function init() {
  try {
    const me = await api("GET", "/auth/me");
    showApp(me.user);
  } catch (_) {
    showAuth();
  }
})();
