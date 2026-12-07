import { api, getCsrfToken } from "./api.js";
import { errorText, getLocale, initI18n, onLocaleChange, setLocale, t } from "./i18n/index.js";
import {
  avatarHtml,
  confirmDialog,
  copyText,
  escapeHtml,
  formatDate,
  formatTime,
  formatTimeText,
  hideFormError,
  icons,
  initCommon,
  openDialog,
  passwordPrompt,
  qs,
  qsa,
  renderPasswordPolicy,
  requireSession,
  setBusy,
  setDocumentTitle,
  sensitiveCaptchaToken,
  showFormError,
  showRecoveryCodes,
  toast,
  toastError,
} from "./ui.js";
import { fetchAnnouncements, renderAnnouncementList, showAnnouncementPopup } from "./announcements.js";
import { initCaptcha } from "./captcha.js";
import { creationOptions, registrationPayload, webauthnSupported } from "./webauthn.js";

let config = null;
let session = null;
let me = null;
let identities = [];
let apps = [];
let logsPage = 1;
let logsPageSize = 20;
let logsTotal = 0;
let bindCaptcha = null;
let bindCooldownTimer = null;
let bindCooldownLeft = 0;
let announcements = [];
let announcementShown = false;
let currentView = "overview";

const VIEWS = ["overview", "profile", "security", "sessions", "apps", "myapps", "logs"];

function viewFromHash() {
  const value = window.location.hash.replace(/^#/, "");
  return VIEWS.includes(value) ? value : "overview";
}

function renderIcons() {
  qsa("[data-icon]").forEach((node) => {
    node.innerHTML = icons[node.dataset.icon] || icons.grid;
  });
  const logout = qs("[data-logout]");
  if (logout) {
    logout.innerHTML = icons.logout;
    logout.setAttribute("aria-label", t("common.logout"));
    logout.setAttribute("title", t("common.logout"));
  }
  const menu = qs("[data-menu-toggle]");
  if (menu) {
    menu.innerHTML = icons.menu;
    menu.setAttribute("aria-label", "Menu");
  }
}

function renderUser() {
  if (!me) return;
  qs("#chip-avatar").innerHTML = avatarHtml(me, "avatar-sm");
  qs("#chip-name").textContent = me.nickname || me.username;
  qs("#account-avatar").innerHTML = avatarHtml(me, "avatar-lg");
  qs("#profile-avatar").innerHTML = avatarHtml(me, "avatar-lg");
  qs("#account-name").textContent = me.nickname || me.username;
  qs("#account-username").textContent = "@" + me.username;
  qs("#account-joined").textContent = t("console.joined", { date: formatDate(me.created_at) });
  qs("#profile-username").textContent = me.username;
  qs("#profile-joined").textContent = formatDate(me.created_at);
  qs("#current-email").textContent = me.email || t("common.not_set");
  qs("#stat-email").textContent = me.email_verified ? me.email : t("console.email_missing");
  qs("#stat-email-sub").textContent = me.email_verified
    ? t("console.email_bound")
    : me.email
      ? t("console.email_unverified")
      : "";
  qs("#email-banner").classList.toggle("hidden", Boolean(me.email_verified));
  qs("#password-state").textContent = me.has_password ? t("console.password_set") : t("console.password_not_set");
  qs("#password-state").className = "badge " + (me.has_password ? "badge-success" : "badge-warning");
  qs("#password-hint").classList.toggle("hidden", Boolean(me.has_password));
  qs("#current-password-field").classList.toggle("hidden", !me.has_password);
  const emailPasswordField = qs("#email-password-field");
  if (emailPasswordField) emailPasswordField.classList.toggle("hidden", !me.has_password);
  const welcome = qs("[data-welcome]");
  if (welcome) welcome.textContent = t("console.welcome", { name: me.nickname || me.username });

  const metrics = [
    [t("common.username"), me.username],
    [t("common.email"), me.email || t("common.not_set")],
    [t("common.status"), me.status],
    [t("console.joined_label"), formatDate(me.created_at)],
  ];
  qs("#account-metrics").innerHTML = metrics
    .map(
      ([label, value]) =>
        '<div class="metric-line"><span>' +
        escapeHtml(label) +
        "</span><span>" +
        escapeHtml(value) +
        "</span></div>"
    )
    .join("");

}

function updateStats() {
  qs("#stat-apps").textContent = String(apps.length);
  qs("#stat-identities").textContent = String(identities.filter((item) => item.bound).length);
}

async function refreshMe() {
  const data = await api.get("/api/me");
  me = data.user;
  session.user = me;
  renderUser();
}

function showView(name, options = {}) {
  currentView = VIEWS.includes(name) ? name : "overview";
  qsa(".view").forEach((node) => {
    node.classList.toggle("hidden", node.dataset.view !== currentView);
  });
  qsa(".nav-item").forEach((node) => {
    node.classList.toggle("is-active", node.dataset.viewLink === currentView);
  });
  qs("#page-title").textContent = t("console.nav_" + currentView);
  setDocumentTitle("console.nav_" + currentView);
  if (options.hash !== false && window.location.hash !== "#" + currentView) {
    history.replaceState(null, "", "#" + currentView);
  }
  if (currentView === "profile") loadProfile();
  if (currentView === "security") loadSecurity();
  if (currentView === "sessions") loadSessions();
  if (currentView === "apps") loadApps();
  if (currentView === "myapps") loadMyApps();
  if (currentView === "logs") loadLogs(logsPage);
  if (currentView === "overview") loadOverview();
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function bindNavigation() {
  qsa("[data-view-link]").forEach((node) => {
    node.addEventListener("click", (event) => {
      event.preventDefault();
      showView(node.dataset.viewLink);
    });
  });
  window.addEventListener("hashchange", () => showView(viewFromHash(), { hash: false }));
}

async function loadAnnouncements() {
  announcements = await fetchAnnouncements();
  renderAnnouncementList(qs("#announcements-list"), announcements);
  if (!announcementShown) {
    announcementShown = true;
    await showAnnouncementPopup(announcements);
  }
}

async function loadOverview() {
  try {
    const data = await api.get("/api/me/logs?page=1&page_size=5");
    const rows = data.logs || [];
    const body = qs("#recent-logs-body");
    if (!rows.length) {
      body.innerHTML = '<tr><td colspan="3"><div class="empty">' + escapeHtml(t("console.no_logs")) + "</div></td></tr>";
    } else {
      body.innerHTML = rows
        .map(
          (row) =>
            "<tr><td><span class=\"mono\">" +
            escapeHtml(row.action) +
            '</span></td><td class="nowrap">' +
            formatTime(row.created_at) +
            '</td><td class="small muted">' +
            escapeHtml(row.ip || "—") +
            "</td></tr>"
        )
        .join("");
    }
  } catch (error) {
    /* the overview is not critical */
  }
  updateStats();
}

function loadProfile() {
  renderUser();
  qs("#profile-nickname").value = me.nickname || "";
}

async function loadIdentities() {
  try {
    const data = await api.get("/api/me/identities");
    identities = data.providers || [];
    renderIdentities();
    updateStats();
  } catch (error) {
    qs("#identities-list").innerHTML = '<div class="empty">' + escapeHtml(errorText(error.code, error.serverMessage, error.params)) + "</div>";
  }
}

function providerIcon(icon) {
  if (icon === "github") return icons.github;
  if (icon === "microsoft") return icons.microsoft;
  // Custom channels use an uploaded `/channel-icon/...` path or an external URL.
  if (typeof icon === "string" && (/^https?:\/\//i.test(icon) || icon.startsWith("/"))) {
    return '<img data-provider-icon src="' + escapeHtml(icon) + '" alt="" loading="lazy">';
  }
  return icons.globe;
}

function renderIdentities() {
  const container = qs("#identities-list");
  if (!identities.length) {
    container.innerHTML = '<div class="empty">' + escapeHtml(t("common.no_data")) + "</div>";
    return;
  }
  container.innerHTML = identities
    .map((item) => {
      const status = item.bound
        ? '<span class="badge badge-success">' + escapeHtml(t("console.bound")) + "</span>"
        : '<span class="badge">' + escapeHtml(t("console.not_bound")) + "</span>";
      let action = "";
      if (item.bound) {
        action =
          '<button class="btn btn-ghost btn-sm" type="button" data-unbind="' +
          escapeHtml(item.key) +
          '">' +
          escapeHtml(t("console.unbind")) +
          "</button>";
      } else if (item.enabled) {
        // The bind flow is a top-level redirect, so the CSRF token cannot ride
        // in a header; a one-time ticket is fetched with a normal API call.
        action =
          '<button class="btn btn-soft btn-sm" type="button" data-bind="' +
          escapeHtml(item.key) +
          '">' +
          escapeHtml(t("console.bind")) +
          "</button>";
      }
      return (
        '<div class="identity-row">' +
        '<div class="identity-main row items-center gap-2">' +
        '<span class="avatar avatar-sm" style="background:var(--bg-soft);color:var(--text)">' +
        providerIcon(item.icon) +
        "</span>" +
        '<div class="identity-text">' +
        '<div class="identity-name" style="font-weight:600">' +
        escapeHtml(item.name) +
        '</div><div class="small muted identity-desc">' +
        (item.bound
          ? escapeHtml(t("console.bound_as", { name: item.display_name || item.email || item.key }))
          : escapeHtml(t("console.not_bound"))) +
        "</div></div></div>" +
        '<div class="identity-actions">' +
        status +
        action +
        "</div></div>"
      );
    })
    .join("");
  // A broken external icon should not leave an empty box in the row.
  container.querySelectorAll("img[data-provider-icon]").forEach((img) => {
    img.addEventListener("error", () => {
      img.insertAdjacentHTML("afterend", icons.globe);
      img.remove();
    });
  });
  qsa("[data-unbind]").forEach((button) => {
    button.addEventListener("click", () => unbind(button.dataset.unbind));
  });
  qsa("[data-bind]").forEach((button) => {
    button.addEventListener("click", () => startBind(button.dataset.bind, button));
  });
}

async function startBind(providerKey, button) {
  if (button) button.disabled = true;
  try {
    const result = await api.post(
      "/api/me/identities/" + encodeURIComponent(providerKey) + "/ticket"
    );
    const ticket = result && result.ticket ? result.ticket : "";
    if (!ticket) throw new Error("ticket");
    window.location.href =
      "/oauth/upstream/" +
      encodeURIComponent(providerKey) +
      "/start?mode=bind&ticket=" +
      encodeURIComponent(ticket);
  } catch (error) {
    toastError(error);
    if (button) button.disabled = false;
  }
}

async function loadSecurity() {
  renderUser();
  if (bindCaptcha === null) {
    bindCaptcha = await initCaptcha(config, "email_code", qs("#captcha-bind"));
  }
  await loadIdentities();
  await loadPasskeys();
}

function bindSessionActions() {
  const button = qs("#revoke-other-sessions");
  if (!button) return;
  button.addEventListener("click", async () => {
    const confirmed = await confirmDialog({
      title: t("console.sessions_revoke_others"),
      message: t("console.sessions_revoke_others_confirm"),
      confirmText: t("console.sessions_revoke_others"),
      danger: true,
    });
    if (!confirmed) return;
    try {
      await api.post("/api/me/sessions/revoke-others");
      toast(t("console.sessions_revoked"), "success");
      await loadSessions();
    } catch (error) {
      toastError(error);
    }
  });
}

async function unbind(providerKey) {
  const provider = identities.find((item) => item.key === providerKey);
  const confirmed = await confirmDialog({
    title: t("console.unbind"),
    message: t("console.unbind_confirm"),
    confirmText: t("console.unbind"),
    danger: true,
  });
  if (!confirmed) return;
  try {
    await api.post("/api/me/identities/" + encodeURIComponent(providerKey) + "/unbind");
    toast(t("console.unbind_success"), "success");
    await loadIdentities();
  } catch (error) {
    toastError(error);
  }
}

/* ------------------------------------------------------ sessions & devices */
let sessionData = { sessions: [], devices: [] };

function promptInput(options) {
  return new Promise((resolve) => {
    let settled = false;
    const input = document.createElement("input");
    input.className = "input";
    input.type = "text";
    input.value = options.value || "";
    input.maxLength = 64;
    input.placeholder = options.placeholder || "";
    const finish = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
      dlg.close();
    };
    const body = document.createElement("div");
    if (options.message) {
      const note = document.createElement("p");
      note.className = "muted small";
      note.textContent = options.message;
      body.appendChild(note);
    }
    const field = document.createElement("div");
    field.className = "field mt-2";
    const label = document.createElement("label");
    label.textContent = options.label || t("console.device_label");
    field.appendChild(label);
    field.appendChild(input);
    body.appendChild(field);
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "btn btn-ghost";
    cancel.textContent = t("common.cancel");
    cancel.addEventListener("click", () => finish(null));
    const confirm = document.createElement("button");
    confirm.type = "button";
    confirm.className = "btn";
    confirm.textContent = options.confirmText || t("common.confirm");
    confirm.addEventListener("click", () => finish(input.value.trim()));
    const dlg = openDialog({
      title: options.title,
      body,
      footer: [cancel, confirm],
      onClose: () => finish(null),
    });
    window.setTimeout(() => input.focus(), 40);
  });
}

function renderSessions() {
  const body = qs("#sessions-body");
  const sessions = sessionData.sessions || [];
  if (!sessions.length) {
    body.innerHTML = '<tr><td colspan="5"><div class="empty">' + escapeHtml(t("common.no_data")) + "</div></td></tr>";
  } else {
    body.innerHTML = sessions
      .map((item) => {
        const badge = item.current
          ? ' <span class="badge badge-success">' + escapeHtml(t("console.session_current")) + "</span>"
          : "";
        const action = item.current
          ? ""
          : '<button class="btn btn-danger-ghost btn-sm" type="button" data-revoke-session="' +
            item.id +
            '">' +
            escapeHtml(t("console.sessions_revoke")) +
            "</button>";
        return (
          "<tr><td><div style=\"font-weight:600\">" +
          escapeHtml(item.device) +
          badge +
          '</div><div class="faint small">' +
          escapeHtml(item.user_agent || "") +
          '</div></td><td class="small muted">' +
          escapeHtml(item.ip || "—") +
          '</td><td class="nowrap small">' +
          formatTime(item.created_at) +
          '</td><td class="nowrap small">' +
          formatTime(item.last_seen) +
          "</td><td>" +
          action +
          "</td></tr>"
        );
      })
      .join("");
  }
  qsa("[data-revoke-session]").forEach((button) => {
    button.addEventListener("click", () => revokeSession(Number(button.dataset.revokeSession)));
  });

  const list = qs("#devices-list");
  const devices = sessionData.devices || [];
  if (!devices.length) {
    list.innerHTML = '<div class="empty">' + escapeHtml(t("common.no_data")) + "</div>";
    return;
  }
  list.innerHTML = devices
    .map((item) => {
      const name = item.label || item.device;
      const badges =
        (item.trusted
          ? '<span class="badge badge-success">' + escapeHtml(t("console.device_trusted")) + "</span>"
          : "") +
        (item.current
          ? ' <span class="badge badge-info">' + escapeHtml(t("console.session_current")) + "</span>"
          : "");
      return (
        '<div class="row-between" style="padding:12px 0;border-bottom:1px solid var(--border)">' +
        '<div class="row items-center gap-2"><span class="avatar avatar-sm" style="background:var(--bg-soft);color:var(--text)">' +
        icons.monitor +
        "</span><div><div style=\"font-weight:600\">" +
        escapeHtml(name) +
        " " +
        badges +
        '</div><div class="small muted">' +
        escapeHtml(item.device) +
        " · " +
        escapeHtml(item.ip || "—") +
        '</div><div class="faint small">' +
        t("console.device_last_seen", { time: formatTime(item.last_seen) }) +
        "</div></div></div>" +
        '<div class="row gap-1 wrap">' +
        '<button class="btn btn-ghost btn-sm" type="button" data-device-rename="' +
        item.id +
        '">' +
        escapeHtml(t("console.device_rename")) +
        "</button>" +
        '<button class="btn btn-ghost btn-sm" type="button" data-device-trust="' +
        item.id +
        '" data-trusted="' +
        (item.trusted ? "1" : "0") +
        '">' +
        escapeHtml(item.trusted ? t("console.device_untrust") : t("console.device_trust")) +
        "</button>" +
        '<button class="btn btn-danger-ghost btn-sm" type="button" data-device-forget="' +
        item.id +
        '">' +
        escapeHtml(t("console.device_forget")) +
        "</button></div></div>"
      );
    })
    .join("");
  qsa("[data-device-rename]").forEach((button) => {
    button.addEventListener("click", () => renameDevice(Number(button.dataset.deviceRename)));
  });
  qsa("[data-device-trust]").forEach((button) => {
    button.addEventListener("click", () =>
      setDeviceTrust(Number(button.dataset.deviceTrust), button.dataset.trusted !== "1")
    );
  });
  qsa("[data-device-forget]").forEach((button) => {
    button.addEventListener("click", () => forgetDevice(Number(button.dataset.deviceForget)));
  });
}

async function loadSessions() {
  try {
    sessionData = await api.get("/api/me/sessions");
    renderSessions();
  } catch (error) {
    qs("#sessions-body").innerHTML =
      '<tr><td colspan="5"><div class="empty">' +
      escapeHtml(errorText(error.code, error.serverMessage, error.params)) +
      "</div></td></tr>";
  }
}

async function revokeSession(id) {
  const confirmed = await confirmDialog({
    title: t("console.sessions_revoke"),
    message: t("console.sessions_revoke_confirm"),
    confirmText: t("console.sessions_revoke"),
    danger: true,
  });
  if (!confirmed) return;
  try {
    await api.post("/api/me/sessions/" + id + "/revoke");
    toast(t("console.sessions_revoked"), "success");
    await loadSessions();
  } catch (error) {
    toastError(error);
  }
}

async function renameDevice(id) {
  const device = (sessionData.devices || []).find((item) => item.id === id);
  if (!device) return;
  const label = await promptInput({
    title: t("console.device_rename"),
    message: t("console.device_rename_hint"),
    label: t("console.device_label"),
    value: device.label || "",
    confirmText: t("common.save"),
  });
  if (label === null) return;
  try {
    await api.patch("/api/me/devices/" + id, { label });
    toast(t("common.success"), "success");
    await loadSessions();
  } catch (error) {
    toastError(error);
  }
}

async function setDeviceTrust(id, trusted) {
  try {
    await api.patch("/api/me/devices/" + id, { trusted });
    toast(t("common.success"), "success");
    await loadSessions();
  } catch (error) {
    toastError(error);
  }
}

async function forgetDevice(id) {
  const confirmed = await confirmDialog({
    title: t("console.device_forget"),
    message: t("console.device_forget_confirm"),
    confirmText: t("common.remove"),
    danger: true,
  });
  if (!confirmed) return;
  try {
    await api.del("/api/me/devices/" + id);
    toast(t("common.success"), "success");
    await loadSessions();
  } catch (error) {
    toastError(error);
  }
}

async function loadApps() {
  try {
    const data = await api.get("/api/me/authorizations");
    apps = data.authorizations || [];
    renderApps();
    updateStats();
  } catch (error) {
    qs("#apps-list").innerHTML = '<div class="empty">' + escapeHtml(errorText(error.code, error.serverMessage, error.params)) + "</div>";
  }
}

function renderApps() {
  const container = qs("#apps-list");
  if (!apps.length) {
    container.innerHTML = '<div class="empty">' + escapeHtml(t("console.no_apps")) + "</div>";
    return;
  }
  container.innerHTML = apps
    .map((app) => {
      const logo = app.logo
        ? '<img src="' + escapeHtml(app.logo) + '" alt="" style="width:42px;height:42px;border-radius:10px;object-fit:cover">'
        : '<span class="avatar" style="border-radius:10px">' + escapeHtml((app.name || "?").slice(0, 1).toUpperCase()) + "</span>";
      const scopes = (app.scopes || [])
        .map((scope) => '<span class="badge badge-primary">' + escapeHtml(scope) + "</span>")
        .join(" ");
      return (
        '<div class="row-between" style="padding:14px 0;border-bottom:1px solid var(--border)">' +
        '<div class="row items-center gap-2">' +
        logo +
        "<div><div style=\"font-weight:600\">" +
        escapeHtml(app.name) +
        "</div><div class=\"small muted\">" +
        escapeHtml(app.description || "") +
        "</div><div class=\"row gap-1 wrap mt-1\">" +
        scopes +
        "</div></div></div>" +
        '<div class="text-right"><div class="small muted nowrap">' +
        escapeHtml(t("console.authorized_at")) +
        " " +
        formatTime(app.created_at) +
        "</div><button class=\"btn btn-danger-ghost btn-sm mt-1\" type=\"button\" data-revoke=\"" +
        escapeHtml(app.client_id) +
        "\">" +
        escapeHtml(t("console.revoke")) +
        "</button></div></div>"
      );
    })
    .join("");
  qsa("[data-revoke]").forEach((button) => {
    button.addEventListener("click", () => revokeApp(button.dataset.revoke));
  });
}

async function revokeApp(clientId) {
  const app = apps.find((item) => item.client_id === clientId) || { name: clientId };
  const confirmed = await confirmDialog({
    title: t("console.revoke"),
    message: t("console.revoke_confirm", { name: app.name }),
    confirmText: t("console.revoke"),
    danger: true,
  });
  if (!confirmed) return;
  try {
    await api.del("/api/me/authorizations/" + encodeURIComponent(clientId));
    toast(t("console.revoke_success"), "success");
    await loadApps();
    await loadOverview();
  } catch (error) {
    toastError(error);
  }
}

let myAppsState = { settings: {}, apps: [], can_create: false };

async function sensitiveOptions() {
  const token = await sensitiveCaptchaToken();
  return token ? { headers: { "X-Captcha-Token": token } } : undefined;
}

function bindMyApps() {
  const add = qs("#myapp-add");
  if (add) add.addEventListener("click", () => openMyAppEditor(null));
}

async function loadMyApps() {
  const container = qs("#myapps-list");
  container.innerHTML = '<div class="empty">' + escapeHtml(t("common.loading")) + "</div>";
  try {
    myAppsState = await api.get("/api/me/apps");
  } catch (error) {
    container.innerHTML =
      '<div class="empty">' + escapeHtml(errorText(error.code, error.serverMessage, error.params)) + "</div>";
    return;
  }
  renderMyApps();
}

function renderMyApps() {
  const container = qs("#myapps-list");
  const add = qs("#myapp-add");
  if (add) add.classList.toggle("hidden", !myAppsState.can_create);
  const apps = myAppsState.apps || [];
  if (!apps.length) {
    container.innerHTML =
      '<div class="empty">' +
      escapeHtml(
        myAppsState.settings.enabled ? t("console.myapps_empty") : t("console.myapps_disabled")
      ) +
      "</div>";
    return;
  }
  container.innerHTML = apps
    .map((app) => {
      const logo = app.logo
        ? '<img src="' + escapeHtml(app.logo) + '" alt="" style="width:44px;height:44px;border-radius:11px;object-fit:cover">'
        : '<span class="avatar" style="border-radius:11px">' +
          escapeHtml((app.name || "?").slice(0, 1).toUpperCase()) +
          "</span>";
      const status =
        app.review_status === "pending"
          ? '<span class="badge badge-warning">' + escapeHtml(t("console.myapp_pending")) + "</span>"
          : app.review_status === "rejected"
            ? '<span class="badge badge-danger">' + escapeHtml(t("console.myapp_rejected")) + "</span>"
            : app.enabled
              ? '<span class="badge badge-success">' + escapeHtml(t("common.enabled")) + "</span>"
              : '<span class="badge">' + escapeHtml(t("common.disabled")) + "</span>";
      const cert = app.certification
        ? '<span class="badge badge-primary">' +
          escapeHtml(t("console.myapp_certified", { label: app.certification })) +
          "</span>"
        : "";
      return (
        '<div class="row-between wrap gap-2" style="padding:16px 0;border-bottom:1px solid var(--border)">' +
        '<div class="row items-center gap-2">' +
        logo +
        "<div><div style=\"font-weight:650\">" +
        escapeHtml(app.name) +
        " " +
        status +
        " " +
        cert +
        '</div><div class="small muted">' +
        escapeHtml(app.description || "") +
        '</div><div class="small faint mono">' +
        escapeHtml(app.client_id) +
        "</div>" +
        (app.review_note
          ? '<div class="small muted">' + escapeHtml(t("console.myapp_note", { note: app.review_note })) + "</div>"
          : "") +
        "</div></div>" +
        '<div class="row gap-1 wrap">' +
        '<button class="btn btn-ghost btn-sm" type="button" data-myapp-edit="' +
        escapeHtml(String(app.id)) +
        '">' +
        escapeHtml(t("common.edit")) +
        "</button>" +
        (app.has_secret
          ? '<button class="btn btn-ghost btn-sm" type="button" data-myapp-secret="' +
            escapeHtml(String(app.id)) +
            '">' +
            escapeHtml(t("console.myapp_rotate")) +
            "</button>"
          : "") +
        '<button class="btn btn-danger-ghost btn-sm" type="button" data-myapp-delete="' +
        escapeHtml(String(app.id)) +
        '">' +
        escapeHtml(t("common.delete")) +
        "</button></div></div>"
      );
    })
    .join("");
  qsa("[data-myapp-edit]").forEach((button) => {
    button.addEventListener("click", () => {
      const app = myAppsState.apps.find((item) => String(item.id) === button.dataset.myappEdit);
      if (app) openMyAppEditor(app);
    });
  });
  qsa("[data-myapp-secret]").forEach((button) => {
    button.addEventListener("click", async () => {
      const password = await passwordPrompt({
        title: t("console.myapp_rotate"),
        message: t("console.myapp_rotate_confirm"),
        confirmText: t("console.myapp_rotate"),
      });
      if (!password) return;
      try {
        const result = await api.post(
          "/api/me/apps/" + encodeURIComponent(button.dataset.myappSecret) + "/secret",
          { password }
        );
        showMyAppSecret(result.secret);
      } catch (error) {
        toastError(error);
      }
    });
  });
  qsa("[data-myapp-delete]").forEach((button) => {
    button.addEventListener("click", async () => {
      const app = myAppsState.apps.find((item) => String(item.id) === button.dataset.myappDelete);
      if (!app) return;
      const confirmed = await confirmDialog({
        title: t("console.myapp_delete"),
        message: t("console.myapp_delete_confirm", { name: app.name }),
        confirmText: t("console.myapp_delete"),
        danger: true,
      });
      if (!confirmed) return;
      const password = await passwordPrompt({
        title: t("console.myapp_delete"),
        message: t("console.myapp_delete_confirm", { name: app.name }),
        confirmText: t("console.myapp_delete"),
      });
      if (!password) return;
      try {
        await api.del("/api/me/apps/" + encodeURIComponent(app.id), { json: { password } });
        toast(t("common.success"), "success");
        await loadMyApps();
      } catch (error) {
        toastError(error);
      }
    });
  });
}

function showMyAppSecret(secret) {
  const body = document.createElement("div");
  body.innerHTML =
    '<p class="muted">' +
    escapeHtml(t("console.myapp_secret_once")) +
    '</p><div class="secret-box"></div>';
  body.querySelector(".secret-box").textContent = secret;
  const copy = document.createElement("button");
  copy.type = "button";
  copy.className = "btn";
  copy.textContent = t("common.copy");
  copy.addEventListener("click", () => copyText(secret));
  openDialog({ title: t("console.myapp_secret"), body, footer: [copy] });
}

function openMyAppEditor(app) {
  const editing = Boolean(app && app.id);
  const model = editing
    ? {
        ...app,
        redirect_uris: [...(app.redirect_uris || [])],
        post_logout_redirect_uris: [...(app.post_logout_redirect_uris || [])],
        scopes: [...(app.scopes || [])],
      }
    : {
        name: "",
        description: "",
        logo: "",
        redirect_uris: [""],
        post_logout_redirect_uris: [],
        scopes: ["openid", "profile", "email"],
        auth_method: "client_secret_post",
        pkce_required: true,
        enabled: true,
      };
  const body = document.createElement("div");
  body.className = "stack";

  const field = (labelKey, input) => {
    const wrapper = document.createElement("div");
    wrapper.className = "field";
    const label = document.createElement("label");
    label.textContent = t(labelKey);
    wrapper.appendChild(label);
    wrapper.appendChild(input);
    return wrapper;
  };

  const name = document.createElement("input");
  name.className = "input";
  name.maxLength = 64;
  name.value = model.name || "";
  name.addEventListener("input", () => {
    model.name = name.value;
  });
  body.appendChild(field("admin.cl_name", name));

  const desc = document.createElement("textarea");
  desc.className = "textarea";
  desc.style.minHeight = "64px";
  desc.maxLength = 500;
  desc.value = model.description || "";
  desc.addEventListener("input", () => {
    model.description = desc.value;
  });
  body.appendChild(field("admin.cl_description", desc));

  const logoWrap = document.createElement("div");
  logoWrap.className = "field";
  const logoLabel = document.createElement("label");
  logoLabel.textContent = t("admin.cl_logo");
  logoWrap.appendChild(logoLabel);
  const logoPreview = document.createElement("div");
  logoPreview.className = "row items-center gap-2";
  const preview = document.createElement("img");
  preview.alt = "";
  preview.style.cssText = "width:40px;height:40px;border-radius:10px;object-fit:cover";
  const upload = document.createElement("button");
  upload.type = "button";
  upload.className = "btn btn-ghost btn-sm";
  upload.textContent = t("admin.cl_logo_upload");
  const file = document.createElement("input");
  file.type = "file";
  file.accept = "image/png,image/jpeg,image/webp,image/gif";
  file.className = "hidden";
  const syncPreview = () => {
    preview.classList.toggle("hidden", !model.logo);
    if (model.logo) preview.src = model.logo;
  };
  syncPreview();
  upload.addEventListener("click", () => file.click());
  file.addEventListener("change", async () => {
    if (!file.files || !file.files[0]) return;
    const formData = new FormData();
    formData.append("file", file.files[0]);
    setBusy(upload, true, t("common.loading"));
    try {
      const result = await api.upload("/api/me/apps/logo", formData);
      model.logo = result.url;
      syncPreview();
    } catch (error) {
      toastError(error);
    } finally {
      setBusy(upload, false);
      file.value = "";
    }
  });
  logoPreview.appendChild(preview);
  logoPreview.appendChild(upload);
  logoPreview.appendChild(file);
  logoWrap.appendChild(logoPreview);
  body.appendChild(logoWrap);

  const redirects = document.createElement("textarea");
  redirects.className = "textarea";
  redirects.style.minHeight = "90px";
  redirects.value = model.redirect_uris.join("\n");
  redirects.addEventListener("input", () => {
    model.redirect_uris = redirects.value.split("\n").map((line) => line.trim()).filter(Boolean);
  });
  body.appendChild(field("admin.cl_redirects", redirects));

  const logout = document.createElement("textarea");
  logout.className = "textarea";
  logout.style.minHeight = "64px";
  logout.value = model.post_logout_redirect_uris.join("\n");
  logout.addEventListener("input", () => {
    model.post_logout_redirect_uris = logout.value
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean);
  });
  body.appendChild(field("admin.cl_logout_redirects", logout));

  const scopes = document.createElement("div");
  scopes.className = "switch-grid";
  ["openid", "profile", "email", "offline_access"].forEach((scope) => {
    const label = document.createElement("label");
    label.className = "checkbox";
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = model.scopes.includes(scope);
    box.addEventListener("change", () => {
      if (box.checked && !model.scopes.includes(scope)) model.scopes.push(scope);
      if (!box.checked) model.scopes = model.scopes.filter((value) => value !== scope);
    });
    const text = document.createElement("span");
    text.textContent = scope;
    label.appendChild(box);
    label.appendChild(text);
    scopes.appendChild(label);
  });
  body.appendChild(field("admin.cl_scopes", scopes));

  const method = document.createElement("select");
  method.className = "select";
  [
    ["client_secret_post", "client_secret_post"],
    ["client_secret_basic", "client_secret_basic"],
    ["none", "none (public client)"],
  ].forEach(([value, label]) => {
    const option = document.createElement("option");
    option.value = value;
    option.textContent = label;
    if (model.auth_method === value) option.selected = true;
    method.appendChild(option);
  });
  method.addEventListener("change", () => {
    model.auth_method = method.value;
  });
  body.appendChild(field("admin.cl_auth_method", method));

  const toggles = document.createElement("div");
  toggles.className = "switch-grid";
  const makeSwitch = (labelKey, checked, onChange) => {
    const label = document.createElement("label");
    label.className = "switch";
    const input = document.createElement("input");
    input.type = "checkbox";
    input.checked = checked;
    input.addEventListener("change", () => onChange(input.checked));
    const track = document.createElement("span");
    track.className = "track";
    const text = document.createElement("span");
    text.textContent = t(labelKey);
    label.appendChild(input);
    label.appendChild(track);
    label.appendChild(text);
    return label;
  };
  toggles.appendChild(
    makeSwitch("admin.cl_pkce", Boolean(model.pkce_required), (value) => {
      model.pkce_required = value;
    })
  );
  toggles.appendChild(
    makeSwitch("admin.cl_enabled", Boolean(model.enabled), (value) => {
      model.enabled = value;
    })
  );
  body.appendChild(toggles);

  if (editing && app.review_note) {
    const note = document.createElement("div");
    note.className = "form-note";
    note.textContent = t("console.myapp_note", { note: app.review_note });
    body.appendChild(note);
  }
  if (editing && myAppsState.settings.require_approval) {
    const note = document.createElement("div");
    note.className = "hint";
    note.textContent = t("console.myapp_review_hint");
    body.appendChild(note);
  }

  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.className = "btn btn-ghost";
  cancel.textContent = t("common.cancel");
  const save = document.createElement("button");
  save.type = "button";
  save.className = "btn";
  save.textContent = t("common.save");
  const dlg = openDialog({
    title: editing ? t("console.myapp_edit") : t("console.myapp_add"),
    body,
    footer: [cancel, save],
    size: "lg",
  });
  cancel.addEventListener("click", () => dlg.close());
  save.addEventListener("click", async () => {
    if (save.disabled) return;
    if (!model.name.trim()) {
      toast(t("errors.validation_failed"), "error");
      return;
    }
    setBusy(save, true, t("common.saving"));
    try {
      const result = editing
        ? await api.put("/api/me/apps/" + encodeURIComponent(app.id), model)
        : await api.post("/api/me/apps", model);
      if (result && result.secret) showMyAppSecret(result.secret);
      toast(t("common.success"), "success");
      dlg.close();
      await loadMyApps();
    } catch (error) {
      toastError(error);
      setBusy(save, false);
    }
  });
}

async function loadLogs(page) {
  logsPage = Math.max(1, page || 1);
  try {
    const data = await api.get("/api/me/logs?page=" + logsPage + "&page_size=" + logsPageSize);
    logsTotal = data.total || 0;
    const rows = data.logs || [];
    const body = qs("#logs-body");
    if (!rows.length) {
      body.innerHTML = '<tr><td colspan="4"><div class="empty">' + escapeHtml(t("console.no_logs")) + "</div></td></tr>";
    } else {
      body.innerHTML = rows
        .map((row) => {
          const hasDetail = row.detail && Object.keys(row.detail).length;
          return (
            "<tr><td><span class=\"mono\">" +
            escapeHtml(row.action) +
            "</span>" +
            (hasDetail
              ? ' <button class="link-btn small" type="button" data-log-detail="' +
                encodeURIComponent(JSON.stringify(row.detail)) +
                '">' +
                escapeHtml(t("common.detail")) +
                "</button>"
              : "") +
            "</td><td>" +
            escapeHtml(row.target || "—") +
            '</td><td class="nowrap">' +
            formatTime(row.created_at) +
            '</td><td class="small muted">' +
            escapeHtml(row.ip || "—") +
            (row.location ? "<br>" + escapeHtml(row.location) : "") +
            "</td></tr>"
          );
        })
        .join("");
    }
    const pages = Math.max(1, Math.ceil(logsTotal / logsPageSize));
    qs("#logs-page").textContent = logsPage + " / " + pages + " · " + logsTotal;
    qs("#logs-prev").disabled = logsPage <= 1;
    qs("#logs-next").disabled = logsPage >= pages;
    qsa("[data-log-detail]").forEach((button) => {
      button.addEventListener("click", () => {
        const detail = decodeURIComponent(button.dataset.logDetail);
        let parsed = detail;
        try {
          parsed = JSON.stringify(JSON.parse(detail), null, 2);
        } catch (error) {
          /* keep raw */
        }
        const body = document.createElement("pre");
        body.className = "code-block";
        body.textContent = parsed;
        openDialog({ title: t("common.detail"), body, size: "lg" });
      });
    });
  } catch (error) {
    qs("#logs-body").innerHTML =
      '<tr><td colspan="4"><div class="empty">' + escapeHtml(errorText(error.code, error.serverMessage, error.params)) + "</div></td></tr>";
  }
}

function startBindCooldown(seconds) {
  const button = qs("#bind-send-code");
  window.clearInterval(bindCooldownTimer);
  bindCooldownLeft = Math.max(0, Number(seconds) || 0);
  const tick = () => {
    if (bindCooldownLeft <= 0) {
      window.clearInterval(bindCooldownTimer);
      bindCooldownTimer = null;
      button.disabled = false;
      button.textContent = t("register.send_code");
      return;
    }
    button.disabled = true;
    button.textContent = t("login.resend_in", { seconds: bindCooldownLeft });
    bindCooldownLeft -= 1;
  };
  tick();
  bindCooldownTimer = window.setInterval(tick, 1000);
}

async function sendBindCode() {
  const email = qs("#new-email").value.trim();
  if (!email) {
    toast(t("errors.validation_failed"), "error");
    return;
  }
  if (bindCaptcha && bindCaptcha.required && !bindCaptcha.getToken()) {
    toast(errorText("captcha_required"), "error");
    return;
  }
  const button = qs("#bind-send-code");
  setBusy(button, true, t("common.loading"));
  try {
    const result = await api.post("/api/auth/email-code", {
      email,
      purpose: "bind",
      locale: getLocale(),
      captcha_token: bindCaptcha ? bindCaptcha.getToken() : "",
    });
    toast(t("register.code_sent"), "success");
    if (bindCaptcha) bindCaptcha.reset();
    setBusy(button, false);
    startBindCooldown(result.cooldown || 0);
  } catch (error) {
    toastError(error);
    if (bindCaptcha) bindCaptcha.reset();
    setBusy(button, false);
  }
}

function bindProfileForm() {
  const language = qs("#profile-language");
  language.innerHTML = "";
  config.locales.forEach((locale) => {
    const option = document.createElement("option");
    option.value = locale;
    option.textContent = locale === "zh-CN" ? "简体中文" : locale === "en" ? "English" : locale;
    language.appendChild(option);
  });
  language.value = config.locales.includes(me.locale) ? me.locale : getLocale();

  qs("#profile-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = qs("#profile-save");
    setBusy(button, true, t("common.saving"));
    try {
      const data = await api.patch("/api/me", {
        nickname: qs("#profile-nickname").value.trim(),
        locale: language.value,
      });
      me = data.user;
      session.user = me;
      if (me.locale && me.locale !== getLocale()) {
        setLocale(me.locale);
      }
      qs("#profile-nickname").value = me.nickname || "";
      renderUser();
      toast(t("console.profile_saved"), "success");
    } catch (error) {
      toastError(error);
    } finally {
      setBusy(button, false);
    }
  });

  qs("#avatar-upload").addEventListener("click", () => qs("#avatar-file").click());
  qs("#avatar-file").addEventListener("change", async (event) => {
    const file = event.target.files && event.target.files[0];
    if (!file) return;
    const maxKb = Number((config.avatar && config.avatar.max_size_kb) || 512);
    const maxPx = Number((config.avatar && config.avatar.size_px) || 0);
    if (file.size > maxKb * 1024) {
      toast(errorText("file_too_large"), "error");
      event.target.value = "";
      return;
    }
    const prepared = await shrinkImage(file, maxPx);
    if (prepared.size > maxKb * 1024) {
      toast(errorText("file_too_large"), "error");
      event.target.value = "";
      return;
    }
    const form = new FormData();
    form.append("file", prepared, prepared.name || "avatar");
    try {
      const data = await api.upload("/api/me/avatar", form);
      me.avatar = data.avatar;
      session.user.avatar = data.avatar;
      renderUser();
      toast(t("console.avatar_updated"), "success");
    } catch (error) {
      toastError(error);
    } finally {
      event.target.value = "";
    }
  });

  qs("#avatar-remove").addEventListener("click", async () => {
    const confirmed = await confirmDialog({
      title: t("console.remove_avatar"),
      message: t("common.confirm_delete"),
      confirmText: t("common.remove"),
      danger: true,
    });
    if (!confirmed) return;
    try {
      await api.del("/api/me/avatar");
      me.avatar = "";
      session.user.avatar = "";
      renderUser();
      toast(t("common.success"), "success");
    } catch (error) {
      toastError(error);
    }
  });

  language.addEventListener("change", () => {
    setLocale(language.value);
  });
}

function bindPasswordForm() {
  qs("#password-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    hideFormError(qs("#form-error"));
    const current = qs("#current-password").value;
    const next = qs("#new-password").value;
    const confirm = qs("#confirm-password").value;
    if (next !== confirm) {
      toast(t("register.password_mismatch"), "error");
      return;
    }
    if (!next) {
      toast(errorText("password_too_short"), "error");
      return;
    }
    const button = qs("#password-submit");
    setBusy(button, true, t("common.saving"));
    try {
      const options = await sensitiveOptions();
      if (options === null) {
        setBusy(document.activeElement, false);
        return;
      }
await api.post("/api/auth/password", { current, new: next }, options);
      qs("#current-password").value = "";
      qs("#new-password").value = "";
      qs("#confirm-password").value = "";
      me.has_password = true;
      session.user.has_password = true;
      renderUser();
      toast(t("console.password_changed"), "success");
    } catch (error) {
      toastError(error);
    } finally {
      setBusy(button, false);
    }
  });
}

function bindEmailForm() {
  qs("#bind-send-code").addEventListener("click", sendBindCode);
  qs("#email-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const email = qs("#new-email").value.trim();
    const code = qs("#email-code").value.trim();
    if (!email || !code) {
      toast(errorText("validation_failed"), "error");
      return;
    }
    const button = qs("#email-submit");
    setBusy(button, true, t("common.saving"));
    try {
      const options = await sensitiveOptions();
      if (options === null) {
        setBusy(document.activeElement, false);
        return;
      }
const data = await api.post("/api/me/email", {
        email,
        code,
        password: qs("#email-password") ? qs("#email-password").value : "",
      }, options);
      me = data.user;
      session.user = me;
      renderUser();
      qs("#new-email").value = "";
      qs("#email-code").value = "";
      if (qs("#email-password")) qs("#email-password").value = "";
      toast(t("console.email_changed"), "success");
    } catch (error) {
      toastError(error);
    } finally {
      setBusy(button, false);
    }
  });
}

function applyPrivacyState() {
  const exportEnabled = Boolean(config && config.export && config.export.enabled);
  const deletionEnabled = Boolean(config && config.deletion && config.deletion.enabled);
  const card = qs("#privacy-card");
  const exportButton = qs("#export-data");
  const deleteButton = qs("#delete-account");
  if (exportButton) exportButton.classList.toggle("hidden", !exportEnabled);
  if (deleteButton) deleteButton.classList.toggle("hidden", !deletionEnabled);
  if (card) card.classList.toggle("hidden", !exportEnabled && !deletionEnabled);
  const hint = qs("#export-hint");
  if (hint) hint.classList.toggle("hidden", !(exportEnabled && !me.email_verified));
}

function bindPrivacy() {
  const exportButton = qs("#export-data");
  if (exportButton) {
    exportButton.addEventListener("click", async () => {
      if (!me.email || !me.email_verified) {
        toast(t("console.export_need_email"), "error");
        return;
      }
      const confirmed = await confirmDialog({
        title: t("console.export_data"),
        message: t("console.export_confirm", { email: me.email }),
        confirmText: t("console.export_data"),
      });
      if (!confirmed) return;
      setBusy(exportButton, true, t("common.loading"));
      try {
        await api.post("/api/me/export");
        toast(t("console.export_sent", { email: me.email }), "success", 6000);
      } catch (error) {
        toastError(error);
      } finally {
        setBusy(exportButton, false);
      }
    });
  }
  const deleteButton = qs("#delete-account");
  if (deleteButton) deleteButton.addEventListener("click", openDeleteDialog);
}

function openDeleteDialog() {
  const deletion = (config && config.deletion) || {};
  const sentence = t("deletion.sentence");
  const body = document.createElement("div");
  const intro = document.createElement("p");
  intro.className = "muted small";
  intro.textContent = t("console.delete_warning");
  body.appendChild(intro);

  const rules = document.createElement("ul");
  rules.className = "delete-rules";
  const list = [
    Number(deletion.grace_days) > 0
      ? t("console.delete_rule_grace", { days: deletion.grace_days })
      : t("console.delete_rule_immediate"),
    deletion.allow_cancel
      ? t("console.delete_rule_cancel")
      : t("console.delete_rule_no_cancel"),
    t("console.delete_rule_data"),
  ];
  list.forEach((text) => {
    const item = document.createElement("li");
    item.textContent = text;
    rules.appendChild(item);
  });
  body.appendChild(rules);

  let passwordInput = null;
  if (me && me.has_password) {
    const field = document.createElement("div");
    field.className = "field mt-2";
    const label = document.createElement("label");
    label.textContent = t("console.current_password");
    passwordInput = document.createElement("input");
    passwordInput.className = "input";
    passwordInput.type = "password";
    passwordInput.autocomplete = "current-password";
    field.appendChild(label);
    field.appendChild(passwordInput);
    body.appendChild(field);
  }

  const field = document.createElement("div");
  field.className = "field mt-2";
  const label = document.createElement("label");
  label.textContent = t("console.delete_type_label");
  const input = document.createElement("input");
  input.className = "input";
  input.type = "text";
  input.autocomplete = "off";
  input.spellcheck = false;
  input.placeholder = sentence;
  input.addEventListener("paste", (event) => event.preventDefault());
  input.addEventListener("drop", (event) => event.preventDefault());
  field.appendChild(label);
  field.appendChild(input);
  const hint = document.createElement("span");
  hint.className = "hint";
  hint.textContent = sentence;
  field.appendChild(hint);
  body.appendChild(field);

  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.className = "btn btn-ghost";
  cancel.textContent = t("common.cancel");
  const confirm = document.createElement("button");
  confirm.type = "button";
  confirm.className = "btn btn-danger";
  confirm.textContent = t("console.delete_submit");
  confirm.disabled = true;

  const refresh = () => {
    const passwordOk = !passwordInput || Boolean(passwordInput.value);
    confirm.disabled = input.value.trim() !== sentence || !passwordOk;
  };
  input.addEventListener("input", refresh);
  if (passwordInput) passwordInput.addEventListener("input", refresh);

  const dlg = openDialog({
    title: t("console.delete_title"),
    body,
    footer: [cancel, confirm],
  });
  cancel.addEventListener("click", () => dlg.close());
  confirm.addEventListener("click", async () => {
    if (confirm.disabled) return;
    setBusy(confirm, true, t("common.loading"));
    try {
      const options = await sensitiveOptions();
      if (options === null) {
        setBusy(document.activeElement, false);
        return;
      }
const result = await api.post("/api/me/delete", {
        password: passwordInput ? passwordInput.value : "",
        confirm_text: sentence,
        locale: getLocale(),
      }, options);
      dlg.close();
      if (result && result.deleted) {
        try {
          sessionStorage.setItem("lynkauth_flash", t("console.deletion_done"));
        } catch (error) {}
      } else {
        try {
          sessionStorage.setItem(
            "lynkauth_flash",
            t("console.deletion_pending", { date: formatDate(result.due_at) })
          );
        } catch (error) {}
      }
      window.location.href = "/login?logged_out=1";
    } catch (error) {
      toastError(error);
      setBusy(confirm, false);
    }
  });
}

function bindLogs() {
  qs("#logs-prev").addEventListener("click", () => loadLogs(logsPage - 1));
  qs("#logs-next").addEventListener("click", () => loadLogs(logsPage + 1));
}

function handleQueryFlags() {
  const params = new URLSearchParams(window.location.search);
  if (params.get("bind") === "ok") {
    toast(t("console.bind_success"), "success");
  }
  const bindError = params.get("bind_error");
  if (bindError) {
    toast(t("console.bind_error", { reason: errorText(bindError) }), "error", 6000);
  }
  if (params.has("bind") || params.has("bind_error")) {
    const url = new URL(window.location.href);
    url.searchParams.delete("bind");
    url.searchParams.delete("bind_error");
    url.searchParams.delete("provider");
    history.replaceState(null, "", url.pathname + url.search + url.hash);
  }
}

/* -------------------------------------------------------- two-factor auth */
let totpInfo = { enabled: false, confirmed_at: 0 };
let totpBinding = null;
let recoveryInfo = { remaining: 0, total: 10 };

function totpPrompt(options) {
  return new Promise((resolve) => {
    let settled = false;
    let passwordInput = null;
    let codeInput = null;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
      dlg.close();
    };
    const body = document.createElement("div");
    if (options.message) {
      const note = document.createElement("p");
      note.className = "muted small";
      note.textContent = options.message;
      body.appendChild(note);
    }
    if (options.password) {
      const field = document.createElement("div");
      field.className = "field mt-2";
      const label = document.createElement("label");
      label.textContent = t("console.current_password");
      passwordInput = document.createElement("input");
      passwordInput.className = "input";
      passwordInput.type = "password";
      passwordInput.autocomplete = "current-password";
      field.appendChild(label);
      field.appendChild(passwordInput);
      body.appendChild(field);
    }
    if (options.code) {
      const field = document.createElement("div");
      field.className = "field mt-2";
      const label = document.createElement("label");
      label.textContent = t("console.totp_code");
      codeInput = document.createElement("input");
      codeInput.className = "input totp-code-input";
      codeInput.type = "text";
      codeInput.inputMode = "numeric";
      codeInput.autocomplete = "one-time-code";
      codeInput.maxLength = 6;
      field.appendChild(label);
      field.appendChild(codeInput);
      body.appendChild(field);
    }
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "btn btn-ghost";
    cancel.textContent = t("common.cancel");
    cancel.addEventListener("click", () => finish(null));
    const confirm = document.createElement("button");
    confirm.type = "button";
    confirm.className = "btn" + (options.danger ? " btn-danger" : "");
    confirm.textContent = options.confirmText || t("common.confirm");
    confirm.addEventListener("click", () => {
      const password = passwordInput ? passwordInput.value : "";
      const code = codeInput ? codeInput.value.trim() : "";
      if (passwordInput && !password) {
        passwordInput.focus();
        return;
      }
      if (codeInput && code.length < 6) {
        codeInput.focus();
        return;
      }
      finish({ password, code });
    });
    const dlg = openDialog({
      title: options.title,
      body,
      footer: [cancel, confirm],
      onClose: () => finish(null),
    });
  });
}

function renderTotp() {
  const body = qs("#totp-body");
  const badge = qs("#totp-state");
  if (!body || !badge) return;
  const enabled = Boolean(totpInfo && totpInfo.enabled);
  badge.className = "badge " + (totpBinding ? "badge-info" : enabled ? "badge-success" : "badge-warning");
  badge.textContent = totpBinding
    ? t("console.totp_pending")
    : enabled
      ? t("console.totp_on")
      : t("console.totp_off");
  body.innerHTML = "";

  if (totpBinding) {
    const layout = document.createElement("div");
    layout.className = "totp-layout";
    const qrBox = document.createElement("div");
    qrBox.className = "totp-qr";
    if (typeof window.qrcode === "function") {
      try {
        const qr = window.qrcode(0, "M");
        qr.addData(totpBinding.otpauth);
        qr.make();
        qrBox.innerHTML = qr.createSvgTag({ cellSize: 4, margin: 2, scalable: true });
      } catch (error) {
        qrBox.textContent = t("console.totp_qr_failed");
      }
    } else {
      qrBox.textContent = t("console.totp_qr_failed");
    }

    const side = document.createElement("div");
    const steps = document.createElement("ol");
    steps.className = "totp-steps";
    [t("console.totp_step_1"), t("console.totp_step_2"), t("console.totp_step_3")].forEach((text) => {
      const item = document.createElement("li");
      item.textContent = text;
      steps.appendChild(item);
    });
    side.appendChild(steps);

    const secretLabel = document.createElement("div");
    secretLabel.className = "field-label mb-1";
    secretLabel.textContent = t("console.totp_manual");
    side.appendChild(secretLabel);
    const secretRow = document.createElement("div");
    secretRow.className = "totp-secret mb-2";
    const secretCode = document.createElement("code");
    secretCode.textContent = totpBinding.secret;
    const copyButton = document.createElement("button");
    copyButton.type = "button";
    copyButton.className = "btn btn-ghost btn-sm";
    copyButton.textContent = t("common.copy");
    copyButton.addEventListener("click", () => copyText(totpBinding.secret));
    secretRow.appendChild(secretCode);
    secretRow.appendChild(copyButton);
    side.appendChild(secretRow);

    const codeField = document.createElement("div");
    codeField.className = "field";
    const codeLabel = document.createElement("label");
    codeLabel.textContent = t("console.totp_code");
    const codeInput = document.createElement("input");
    codeInput.className = "input totp-code-input";
    codeInput.id = "totp-code";
    codeInput.type = "text";
    codeInput.inputMode = "numeric";
    codeInput.autocomplete = "one-time-code";
    codeInput.maxLength = 6;
    codeInput.placeholder = "000000";
    codeField.appendChild(codeLabel);
    codeField.appendChild(codeInput);
    side.appendChild(codeField);

    const actions = document.createElement("div");
    actions.className = "row gap-1";
    const confirm = document.createElement("button");
    confirm.type = "button";
    confirm.className = "btn";
    confirm.id = "totp-confirm";
    confirm.textContent = t("console.totp_confirm");
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "btn btn-ghost";
    cancel.textContent = t("common.cancel");
    cancel.addEventListener("click", () => {
      totpBinding = null;
      renderTotp();
    });
    confirm.addEventListener("click", async () => {
      const code = codeInput.value.trim();
      if (code.length < 6) {
        codeInput.focus();
        return;
      }
      setBusy(confirm, true, t("common.loading"));
      try {
        const result = await api.post("/api/me/totp/confirm", { code });
        totpBinding = null;
        toast(t("console.totp_enabled_toast"), "success");
        await loadTotp();
        if (result && Array.isArray(result.recovery_codes)) {
          await showRecoveryCodes(result.recovery_codes);
        }
      } catch (error) {
        toastError(error);
        setBusy(confirm, false);
      }
    });
    actions.appendChild(confirm);
    actions.appendChild(cancel);
    side.appendChild(actions);

    layout.appendChild(qrBox);
    layout.appendChild(side);
    body.appendChild(layout);
    return;
  }

  const description = document.createElement("p");
  description.className = "muted small totp-hint";
  description.textContent = enabled ? t("console.totp_enabled_desc") : t("console.totp_disabled_desc");
  body.appendChild(description);

  if (enabled) {
    if (totpInfo.confirmed_at) {
      const status = document.createElement("div");
      status.className = "totp-status mb-2";
      status.innerHTML =
        '<span class="muted small">' +
        escapeHtml(t("console.totp_enabled_at", { date: formatDate(totpInfo.confirmed_at) })) +
        "</span>";
      body.appendChild(status);
    }
    const recoveryBox = document.createElement("div");
    recoveryBox.className = "recovery-status";
    recoveryBox.innerHTML =
      '<div class="row-between"><span class="muted small">' +
      escapeHtml(t("console.recovery_remaining", { count: recoveryInfo.remaining })) +
      '</span><button class="btn btn-ghost btn-sm" type="button" id="recovery-reset">' +
      escapeHtml(t("console.recovery_reset")) +
      "</button></div>" +
      '<div class="hint">' +
      escapeHtml(t("console.recovery_hint")) +
      "</div>";
    body.appendChild(recoveryBox);
    const resetButton = recoveryBox.querySelector("#recovery-reset");
    resetButton.addEventListener("click", resetRecoveryCodes);

    const disable = document.createElement("button");
    disable.type = "button";
    disable.className = "btn btn-danger-ghost";
    disable.textContent = t("console.totp_disable");
    disable.addEventListener("click", async () => {
      const answer = await totpPrompt({
        title: t("console.totp_disable"),
        message: t("console.totp_disable_hint"),
        password: Boolean(me && me.has_password),
        code: true,
        confirmText: t("console.totp_disable"),
        danger: true,
      });
      if (!answer) return;
      try {
        const options = await sensitiveOptions();
        if (options === null) return;
        await api.post("/api/me/totp/disable", answer, options);
        toast(t("console.totp_disabled_toast"), "success");
        await loadTotp();
      } catch (error) {
        toastError(error);
      }
    });
    body.appendChild(disable);
    return;
  }

  const start = document.createElement("button");
  start.type = "button";
  start.className = "btn";
  start.id = "totp-start";
  start.textContent = t("console.totp_bind");
  start.addEventListener("click", async () => {
    let password = "";
    if (me && me.has_password) {
      const answer = await totpPrompt({
        title: t("console.totp_bind"),
        message: t("console.totp_password_hint"),
        password: true,
        confirmText: t("console.totp_continue"),
      });
      if (!answer) return;
      password = answer.password;
    }
    try {
      const options = await sensitiveOptions();
      if (options === null) {
        setBusy(document.activeElement, false);
        return;
      }
      totpBinding = await api.post("/api/me/totp/start", { password }, options);
      renderTotp();
    } catch (error) {
      toastError(error);
    }
  });
  body.appendChild(start);
}

async function loadTotp() {
  try {
    totpInfo = await api.get("/api/me/totp");
  } catch (error) {
    totpInfo = { enabled: false, confirmed_at: 0 };
  }
  try {
    recoveryInfo = await api.get("/api/me/recovery");
  } catch (error) {
    recoveryInfo = { remaining: 0, total: 10 };
  }
  totpBinding = null;
  renderTotp();
}

async function resetRecoveryCodes() {
  let password = "";
  if (me && me.has_password) {
    const answer = await totpPrompt({
      title: t("console.recovery_reset"),
      message: t("console.recovery_password_hint"),
      password: true,
      confirmText: t("console.recovery_continue"),
    });
    if (!answer) return;
    password = answer.password;
  }
  try {
    const options = await sensitiveOptions();
    if (options === null) return;
    const result = await api.post("/api/me/recovery", { password }, options);
    if (result && Array.isArray(result.recovery_codes)) {
      await showRecoveryCodes(result.recovery_codes);
    }
    await loadTotp();
  } catch (error) {
    toastError(error);
  }
}

/* ---------------------------------------------------------------- passkeys */
let passkeyInfo = { enabled: false, passkeys: [] };

function renderPasskeys() {
  const card = qs("#passkey-card");
  if (!card) return;
  const usable = Boolean(passkeyInfo.enabled) && webauthnSupported();
  card.classList.toggle("hidden", !usable);
  if (!usable) return;
  const badge = qs("#passkey-state");
  const count = (passkeyInfo.passkeys || []).length;
  badge.className = "badge " + (count ? "badge-success" : "badge-warning");
  badge.textContent = count
    ? t("console.passkey_count", { count })
    : t("console.passkey_none");
  const body = qs("#passkey-body");
  body.innerHTML = "";
  const description = document.createElement("p");
  description.className = "muted small totp-hint";
  description.textContent = t("console.passkey_hint");
  body.appendChild(description);

  const list = document.createElement("div");
  list.className = "mb-2";
  (passkeyInfo.passkeys || []).forEach((item) => {
    const row = document.createElement("div");
    row.className = "row-between";
    row.style.cssText = "padding:12px 0;border-bottom:1px solid var(--border)";
    const left = document.createElement("div");
    left.innerHTML =
      '<div style="font-weight:600">' +
      escapeHtml(item.label || t("console.passkey_default_label")) +
      (item.backed_up
        ? ' <span class="badge badge-info">' + escapeHtml(t("console.passkey_synced")) + "</span>"
        : "") +
      '</div><div class="small muted">' +
      escapeHtml(t("console.passkey_created", { date: formatDate(item.created_at) })) +
      (item.last_used_at
        ? " · " +
          escapeHtml(
            t("console.passkey_last_used", { time: formatTimeText(item.last_used_at) })
          )
        : "") +
      "</div>";
    const actions = document.createElement("div");
    actions.className = "row gap-1";
    const rename = document.createElement("button");
    rename.type = "button";
    rename.className = "btn btn-ghost btn-sm";
    rename.textContent = t("console.device_rename");
    rename.addEventListener("click", () => renamePasskey(item));
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "btn btn-danger-ghost btn-sm";
    remove.textContent = t("common.remove");
    remove.addEventListener("click", () => deletePasskey(item));
    actions.appendChild(rename);
    actions.appendChild(remove);
    row.appendChild(left);
    row.appendChild(actions);
    list.appendChild(row);
  });
  body.appendChild(list);

  const add = document.createElement("button");
  add.type = "button";
  add.className = "btn";
  add.id = "passkey-add";
  add.textContent = t("console.passkey_add");
  add.addEventListener("click", addPasskey);
  body.appendChild(add);
}

async function loadPasskeys() {
  try {
    passkeyInfo = await api.get("/api/me/passkeys");
  } catch (error) {
    passkeyInfo = { enabled: false, passkeys: [] };
  }
  renderPasskeys();
}

async function addPasskey() {
  if (!webauthnSupported()) {
    toast(errorText("passkey_unavailable"), "error");
    return;
  }
  // One dialog for label + password + human verification: the previous flow
  // opened up to three stacked modals before the browser prompt appeared.
  const body = document.createElement("div");
  const labelField = document.createElement("div");
  labelField.className = "field";
  labelField.innerHTML =
    "<label>" +
    escapeHtml(t("console.passkey_label")) +
    '</label><span class="hint">' +
    escapeHtml(t("console.passkey_label_hint")) +
    "</span>";
  const labelInput = document.createElement("input");
  labelInput.className = "input";
  labelInput.placeholder = t("console.passkey_default_label");
  labelField.appendChild(labelInput);
  body.appendChild(labelField);

  let passwordInput = null;
  if (me && me.has_password) {
    const passwordField = document.createElement("div");
    passwordField.className = "field";
    passwordField.innerHTML =
      "<label>" +
      escapeHtml(t("console.current_password")) +
      '</label><span class="hint">' +
      escapeHtml(t("console.passkey_password_hint")) +
      "</span>";
    passwordInput = document.createElement("input");
    passwordInput.className = "input";
    passwordInput.type = "password";
    passwordInput.autocomplete = "current-password";
    passwordField.appendChild(passwordInput);
    body.appendChild(passwordField);
  }

  const captchaBox = document.createElement("div");
  captchaBox.className = "mt-1";
  body.appendChild(captchaBox);
  const errorBox = document.createElement("div");
  errorBox.className = "form-error mt-1";
  body.appendChild(errorBox);

  let captchaHandle = null;
  initCaptcha(config, "sensitive", captchaBox)
    .then((value) => {
      captchaHandle = value;
    })
    .catch(() => {
      captchaHandle = null;
    });

  const fail = (message) => {
    errorBox.textContent = message;
    errorBox.classList.add("is-visible");
  };

  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.className = "btn btn-ghost";
  cancel.textContent = t("common.cancel");
  const confirm = document.createElement("button");
  confirm.type = "button";
  confirm.className = "btn";
  confirm.textContent = t("console.passkey_add");
  const dlg = openDialog({
    title: t("console.passkey_add"),
    body,
    footer: [cancel, confirm],
  });
  cancel.addEventListener("click", () => dlg.close());

  confirm.addEventListener("click", async () => {
    errorBox.textContent = "";
    errorBox.classList.remove("is-visible");
    const label = labelInput.value.trim();
    const password = passwordInput ? passwordInput.value : "";
    if (passwordInput && !password) {
      fail(errorText("current_password_invalid"));
      passwordInput.focus();
      return;
    }
    if (captchaHandle && captchaHandle.required && !captchaHandle.getToken()) {
      fail(errorText("captcha_required"));
      return;
    }
    const options =
      captchaHandle && captchaHandle.required
        ? { headers: { "X-Captcha-Token": captchaHandle.getToken() } }
        : undefined;
    setBusy(confirm, true, t("common.loading"));
    try {
      const start = await api.post("/api/me/passkeys/options", { password, label }, options);
      let credential = null;
      try {
        credential = await navigator.credentials.create({
          publicKey: creationOptions(start.options || {}),
        });
      } catch (browserError) {
        const name = browserError && browserError.name;
        const key =
          name === "NotAllowedError" || name === "AbortError"
            ? "passkey_cancelled"
            : name === "InvalidStateError"
              ? "passkey_exists"
              : name === "SecurityError" || name === "NotSupportedError"
                ? "passkey_insecure"
                : "passkey_failed";
        fail(errorText(key));
        if (captchaHandle && captchaHandle.reset) captchaHandle.reset();
        return;
      }
      if (!credential) return;
      await api.post("/api/me/passkeys", {
        rid: start.rid,
        credential: registrationPayload(credential),
        label,
      });
      toast(t("console.passkey_added"), "success");
      dlg.close();
      await loadPasskeys();
    } catch (error) {
      fail(errorText(error.code, error.serverMessage, error.params));
      if (captchaHandle && captchaHandle.reset) captchaHandle.reset();
    } finally {
      setBusy(confirm, false);
    }
  });
}

async function renamePasskey(item) {
  const label = await promptInput({
    title: t("console.device_rename"),
    label: t("console.passkey_label"),
    value: item.label || "",
    confirmText: t("common.save"),
  });
  if (label === null) return;
  try {
    await api.patch("/api/me/passkeys/" + item.id, { label });
    toast(t("common.success"), "success");
    await loadPasskeys();
  } catch (error) {
    toastError(error);
  }
}

async function deletePasskey(item) {
  // One dialog: warning + password + human verification, matching the add flow.
  const body = document.createElement("div");
  const warning = document.createElement("p");
  warning.className = "muted";
  warning.textContent = t("console.passkey_remove_confirm");
  body.appendChild(warning);

  let passwordInput = null;
  if (me && me.has_password) {
    const passwordField = document.createElement("div");
    passwordField.className = "field mt-2";
    passwordField.innerHTML =
      "<label>" +
      escapeHtml(t("console.current_password")) +
      '</label><span class="hint">' +
      escapeHtml(t("console.passkey_password_hint")) +
      "</span>";
    passwordInput = document.createElement("input");
    passwordInput.className = "input";
    passwordInput.type = "password";
    passwordInput.autocomplete = "current-password";
    passwordField.appendChild(passwordInput);
    body.appendChild(passwordField);
  }

  const captchaBox = document.createElement("div");
  captchaBox.className = "mt-1";
  body.appendChild(captchaBox);
  const errorBox = document.createElement("div");
  errorBox.className = "form-error mt-1";
  body.appendChild(errorBox);

  let captchaHandle = null;
  initCaptcha(config, "sensitive", captchaBox)
    .then((value) => {
      captchaHandle = value;
    })
    .catch(() => {
      captchaHandle = null;
    });

  const fail = (message) => {
    errorBox.textContent = message;
    errorBox.classList.add("is-visible");
  };

  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.className = "btn btn-ghost";
  cancel.textContent = t("common.cancel");
  const confirm = document.createElement("button");
  confirm.type = "button";
  confirm.className = "btn btn-danger";
  confirm.textContent = t("common.remove");
  const dlg = openDialog({
    title: t("console.passkey_remove"),
    body,
    footer: [cancel, confirm],
  });
  cancel.addEventListener("click", () => dlg.close());

  confirm.addEventListener("click", async () => {
    errorBox.textContent = "";
    errorBox.classList.remove("is-visible");
    const password = passwordInput ? passwordInput.value : "";
    if (passwordInput && !password) {
      fail(errorText("current_password_invalid"));
      passwordInput.focus();
      return;
    }
    if (captchaHandle && captchaHandle.required && !captchaHandle.getToken()) {
      fail(errorText("captcha_required"));
      return;
    }
    const options =
      captchaHandle && captchaHandle.required
        ? { headers: { "X-Captcha-Token": captchaHandle.getToken() } }
        : undefined;
    setBusy(confirm, true, t("common.loading"));
    try {
      await api.post("/api/me/passkeys/" + item.id + "/delete", { password }, options);
      toast(t("console.passkey_removed"), "success");
      dlg.close();
      await loadPasskeys();
    } catch (error) {
      fail(errorText(error.code, error.serverMessage, error.params));
      if (captchaHandle && captchaHandle.reset) captchaHandle.reset();
    } finally {
      setBusy(confirm, false);
    }
  });
}

/**
 * Downscale an oversized avatar in the browser before uploading it, so the
 * `avatar.size_px` limit really bounds what ends up in the database. Animated
 * GIFs are uploaded untouched to keep the animation, and any decoding failure
 * falls back to the original file.
 */
async function shrinkImage(file, maxPx) {
  const type = String(file.type || "");
  if (!maxPx || maxPx < 16 || type === "image/gif") return file;
  if (typeof createImageBitmap !== "function" || typeof File !== "function") return file;
  const canvas = document.createElement("canvas");
  if (typeof canvas.toBlob !== "function") return file;
  try {
    const bitmap = await createImageBitmap(file);
    const longest = Math.max(bitmap.width, bitmap.height);
    if (!longest || longest <= maxPx) {
      if (bitmap.close) bitmap.close();
      return file;
    }
    const scale = maxPx / longest;
    const width = Math.max(1, Math.round(bitmap.width * scale));
    const height = Math.max(1, Math.round(bitmap.height * scale));
    canvas.width = width;
    canvas.height = height;
    const context = canvas.getContext("2d");
    if (!context) {
      if (bitmap.close) bitmap.close();
      return file;
    }
    context.drawImage(bitmap, 0, 0, width, height);
    if (bitmap.close) bitmap.close();
    const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/webp", 0.92));
    if (!blob || blob.size >= file.size) return file;
    return new File([blob], "avatar.webp", { type: "image/webp" });
  } catch (error) {
    return file;
  }
}

function applyAvatarHint() {
  const node = document.querySelector("[data-avatar-hint]");
  if (!node) return;
  const maxKb = Number((config.avatar && config.avatar.max_size_kb) || 512);
  node.textContent = t("console.avatar_hint", { size: maxKb });
}

async function main() {
  initI18n({});
  try {
    config = await api.get("/api/public/config");
  } catch (error) {
    document.body.innerHTML = '<div class="empty">' + escapeHtml(t("common.network_error")) + "</div>";
    return;
  }
  initI18n(config);
  session = await requireSession({ user: true });
  if (!session) return;
  initCommon(config);
  me = session.user;
  setDocumentTitle("console.overview_title");

  renderIcons();
  bindNavigation();
  bindProfileForm();
  bindPasswordForm();
  bindEmailForm();
  bindLogs();
  bindSessionActions();
  bindMyApps();
  bindPrivacy();
  renderUser();
  applyAvatarHint();
  applyPrivacyState();
  renderPasswordPolicy(document, config.password_policy);
  try {
    const flash = sessionStorage.getItem("lynkauth_flash");
    if (flash) {
      sessionStorage.removeItem("lynkauth_flash");
      toast(flash, "success", 7000);
    }
  } catch (error) {}
  handleQueryFlags();

  window.addEventListener("lynkauth:unauthorized", () => {
    window.location.replace("/login?next=" + encodeURIComponent(window.location.pathname));
  });

  const initialView = viewFromHash();
  showView(initialView, { hash: false });

  await loadAnnouncements();
  await loadIdentities();
  await loadTotp();
  await loadPasskeys();
  await loadApps();
  renderUser();

  onLocaleChange(() => {
    renderIcons();
    renderUser();
    applyAvatarHint();
    renderPasswordPolicy(document, config.password_policy);
    setDocumentTitle("console.nav_" + currentView);
    qs("#page-title").textContent = t("console.nav_" + currentView);
    loadAnnouncements();
    if (currentView === "apps") loadApps();
    if (currentView === "myapps") loadMyApps();
    if (currentView === "logs") loadLogs(logsPage);
    if (currentView === "sessions") renderSessions();
    if (currentView === "security") {
      loadIdentities();
      renderTotp();
      renderPasskeys();
    }
    if (currentView === "overview") loadOverview();
    if (bindCooldownTimer && bindCooldownLeft > 0) {
      qs("#bind-send-code").textContent = t("login.resend_in", { seconds: bindCooldownLeft });
    } else {
      qs("#bind-send-code").textContent = t("register.send_code");
    }
  });
}

main();
