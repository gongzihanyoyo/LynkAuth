import { api, clearUnlockToken, setUnlockToken } from "../api.js";
import { errorText, initI18n, onLocaleChange, t } from "../i18n/index.js";
import {
  escapeHtml,
  icons,
  initCommon,
  passwordPrompt,
  qs,
  qsa,
  requireSession,
  setDocumentTitle,
  toastError,
} from "../ui.js";
import {
  collectActiveSettings,
  renderBrandView,
  renderCaptchaView,
  renderDatabaseView,
  renderEmailView,
  renderMcpView,
  renderSecurityView,
  renderUpdateView,
} from "./settings.js";
import { initUpdateNotifier } from "./update.js";
import {
  renderAnnouncements,
  renderBackups,
  renderClients,
  renderLogs,
  renderOverview,
  renderSessions,
  renderUpstreams,
  renderUsers,
} from "./resources.js";

const ROUTES = {
  overview: renderOverview,
  brand: renderBrandView,
  announcements: renderAnnouncements,
  upstreams: renderUpstreams,
  clients: renderClients,
  email: renderEmailView,
  captcha: renderCaptchaView,
  security: renderSecurityView,
  database: renderDatabaseView,
  mcp: renderMcpView,
  update: renderUpdateView,
  logs: renderLogs,
  users: renderUsers,
  sessions: renderSessions,
  backups: renderBackups,
};

const SETTINGS_ROUTES = new Set([
  "brand",
  "clients",
  "email",
  "captcha",
  "security",
  "database",
  "mcp",
  "update",
]);
const state = { sections: {}, meta: null, secrets: {} };
let currentRoute = "overview";
let config = null;
let secretsUnlocked = false;

function routeFromHash() {
  const value = window.location.hash.replace(/^#\/?/, "").split("?")[0];
  return Object.prototype.hasOwnProperty.call(ROUTES, value) ? value : "overview";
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
  const lock = qs("#admin-lock");
  if (lock) {
    lock.innerHTML = secretsUnlocked ? icons.unlock : icons.lock;
    const label = secretsUnlocked ? t("admin.lock_secrets") : t("admin.unlock_secrets");
    lock.setAttribute("aria-label", label);
    lock.setAttribute("title", label);
    lock.classList.toggle("is-active", secretsUnlocked);
  }
}

function applySecretHints(root) {
  if (secretsUnlocked) return;
  const secrets = state.secrets || {};
  Object.entries(secrets).forEach(([path, configured]) => {
    if (!configured) return;
    const [section, ...rest] = path.split(".");
    const group = root.querySelector('.form-section[data-section="' + section + '"]');
    if (!group) return;
    const input = group.querySelector('[data-path="' + rest.join(".") + '"]');
    if (!input || input.value) return;
    input.placeholder = t("admin.secret_keep");
    input.title = t("admin.secret_keep");
    input.dataset.secretConfigured = "1";
  });
}

async function toggleSecrets() {
  if (secretsUnlocked) {
    try {
      await api.post("/api/admin/settings/lock", {});
    } catch (error) {
      /* the local token is dropped even if the server call raced a logout */
    }
    clearUnlockToken();
    secretsUnlocked = false;
    await ensureSettings(true);
    renderIcons();
    if (SETTINGS_ROUTES.has(currentRoute)) {
      await renderRoute(currentRoute, { preserve: true });
    }
    return;
  }
  const password = await passwordPrompt({
    title: t("admin.unlock_title"),
    message: t("admin.unlock_desc"),
    confirmText: t("admin.unlock_button"),
  });
  if (!password) return;
  try {
    const data = await api.post("/api/admin/settings/reveal", { password });
    state.sections = data.sections || {};
    setUnlockToken(data.unlock_token || "");
    secretsUnlocked = true;
    renderIcons();
    if (SETTINGS_ROUTES.has(currentRoute)) {
      await renderRoute(currentRoute, { preserve: true });
    }
  } catch (error) {
    toastError(error);
  }
}

async function ensureSettings(force) {
  if (!force && state.meta) return;
  const data = await api.get("/api/admin/settings");
  state.sections = data.sections || {};
  state.meta = data.meta || {};
  state.secrets = data.secrets || {};
}

async function renderRoute(route, options = {}) {
  currentRoute = Object.prototype.hasOwnProperty.call(ROUTES, route) ? route : "overview";
  qsa(".nav-item").forEach((node) => {
    node.classList.toggle("is-active", node.dataset.route === currentRoute);
  });
  const title = t("admin.nav_" + currentRoute);
  qs("#page-title").textContent = title;
  setDocumentTitle("admin.nav_" + currentRoute);
  const root = qs("#admin-view");
  root.innerHTML = '<div class="empty">' + escapeHtml(t("common.loading")) + "</div>";
  try {
    if (SETTINGS_ROUTES.has(currentRoute)) {
      await ensureSettings(!options.preserve);
      if (!ROUTES[currentRoute]) return;
      ROUTES[currentRoute](root, state.sections);
    } else {
      await ROUTES[currentRoute](root);
    }
  } catch (error) {
    root.innerHTML =
      '<div class="card"><div class="empty">' +
      escapeHtml(errorText(error.code, error.serverMessage, error.params)) +
      "</div></div>";
    toastError(error);
  }
  if (SETTINGS_ROUTES.has(currentRoute)) applySecretHints(root);
  renderIcons();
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
  const session = await requireSession({ admin: true });
  if (!session) return;
  initCommon(config);
  renderIcons();
  const lockButton = qs("#admin-lock");
  if (lockButton) lockButton.addEventListener("click", toggleSecrets);
  await initUpdateNotifier();

  window.addEventListener("lynkauth:unauthorized", () => {
    window.location.replace("/login?next=" + encodeURIComponent("/admin"));
  });

  window.addEventListener("hashchange", () => {
    renderRoute(routeFromHash());
  });

  onLocaleChange(() => {
    renderIcons();
    if (SETTINGS_ROUTES.has(currentRoute)) {
      collectActiveSettings();
      renderRoute(currentRoute, { preserve: true });
    } else {
      renderRoute(currentRoute);
    }
  });

  if (!window.location.hash) {
    history.replaceState(null, "", "#/overview");
  }
  await renderRoute(routeFromHash());
}

main();
