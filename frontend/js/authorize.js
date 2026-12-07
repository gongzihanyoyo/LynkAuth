import { api } from "./api.js";
import { initI18n, errorText, onLocaleChange, t } from "./i18n/index.js";
import {
  avatarHtml,
  escapeHtml,
  icons,
  initCommon,
  qs,
  queryParam,
  requireSession,
  setBusy,
  setDocumentTitle,
  toast,
  toastError,
} from "./ui.js";
import { fetchAnnouncements, showAnnouncementPopup } from "./announcements.js";

let info = null;
let config = null;
const rid = queryParam("rid") || "";

const SCOPE_META = {
  openid: { icon: "shield", title: "authorize.scope_openid", desc: "authorize.scope_openid_desc" },
  profile: { icon: "user", title: "authorize.scope_profile", desc: "authorize.scope_profile_desc" },
  email: { icon: "mail", title: "authorize.scope_email", desc: "authorize.scope_email_desc" },
  offline_access: {
    icon: "refresh",
    title: "authorize.scope_offline_access",
    desc: "authorize.scope_offline_access_desc",
  },
};

function showError(message) {
  qs("#consent-content").classList.add("hidden");
  qs("#consent-error").classList.remove("hidden");
  qs("#consent-error-text").textContent = message || t("authorize.invalid_desc");
}

function render() {
  if (!info) return;
  const client = info.client || {};
  const logo = qs("#client-logo");
  if (client.logo) {
    logo.innerHTML = '<img src="' + escapeHtml(client.logo) + '" alt="">';
  } else {
    logo.textContent = (client.name || "?").slice(0, 1).toUpperCase();
  }
  qs("#client-name").textContent = client.name || client.client_id;
  qs("#client-desc").textContent = client.description || "";
  const cert = qs("#client-certification");
  if (cert) {
    cert.classList.toggle("hidden", !client.certification);
    cert.textContent = client.certification
      ? t("authorize.certified", { label: client.certification })
      : "";
  }
  qs("#request-text").textContent = t("authorize.wants", { client: client.name || client.client_id });
  qs("#consent-avatar").innerHTML = avatarHtml(info.user || {}, "avatar-sm");
  qs("#consent-user-name").textContent =
    (info.user && (info.user.nickname || info.user.username)) || "";
  qs("#consent-user-email").textContent = (info.user && info.user.email) || "";

  const list = qs("#scope-list");
  list.innerHTML = (info.scopes || [])
    .map((scope) => {
      const meta = SCOPE_META[scope];
      const icon = meta ? icons[meta.icon] || "" : "";
      const title = meta ? t(meta.title) : scope;
      const desc = meta ? t(meta.desc) : "";
      return (
        '<div class="scope-item">' +
        '<span class="scope-icon">' +
        icon +
        "</span>" +
        "<div><div class=\"scope-title\">" +
        escapeHtml(title) +
        "</div>" +
        (desc ? '<div class="scope-desc">' + escapeHtml(desc) + "</div>" : "") +
        "</div></div>"
      );
    })
    .join("");

  setDocumentTitle("authorize.title");
  document.title = t("authorize.title") + " · " + (client.name || "LynkAuth");
}

async function decide(approve) {
  const allowButton = qs("#approve");
  const denyButton = qs("#deny");
  allowButton.disabled = true;
  denyButton.disabled = true;
  setBusy(approve ? allowButton : denyButton, true, t("authorize.redirecting"));
  try {
    const data = await api.post("/api/oauth/authorize/decision", {
      rid,
      approve,
      remember: qs("#remember").checked,
    });
    if (!approve) toast(t("authorize.denied"), "success", 1200);
    window.location.href = data.redirect;
  } catch (error) {
    toastError(error);
    allowButton.disabled = false;
    denyButton.disabled = false;
    setBusy(allowButton, false);
    setBusy(denyButton, false);
  }
}

async function main() {
  initI18n({});
  try {
    config = await api.get("/api/public/config");
  } catch (error) {
    showError(t("common.network_error"));
    return;
  }
  initI18n(config);
  const session = await requireSession({ user: true });
  if (!session) return;
  initCommon(config);

  if (!rid) {
    showError(t("errors.invalid_request"));
    return;
  }

  try {
    info = await api.get("/api/oauth/authorize/request/" + encodeURIComponent(rid));
  } catch (error) {
    showError(errorText(error.code, error.serverMessage, error.params));
    return;
  }

  qs("#consent-content").classList.remove("hidden");
  render();

  qs("#approve").addEventListener("click", () => decide(true));
  qs("#deny").addEventListener("click", () => decide(false));

  window.addEventListener("lynkauth:unauthorized", () => {
    window.location.replace(
      "/login?next=" + encodeURIComponent(window.location.pathname + window.location.search)
    );
  });

  onLocaleChange(() => render());

  const announcements = await fetchAnnouncements();
  if (announcements.length) {
    window.setTimeout(() => showAnnouncementPopup(announcements), 250);
  }
}

main();
