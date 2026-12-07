import { api } from "../api.js";
import { t } from "../i18n/index.js";
import {
  escapeHtml,
  formatTime,
  openDialog,
  renderMarkdown,
  safeExternalUrl,
  sanitizeHtml,
} from "../ui.js";

const SKIP_KEY = "lynkauth_update_skip";
const SNOOZE_KEY = "lynkauth_update_snooze";
const BANNER_KEY = "lynkauth_update_banner";

let state = null;
let shown = false;

function localDay() {
  const now = new Date();
  const month = String(now.getMonth() + 1).padStart(2, "0");
  const day = String(now.getDate()).padStart(2, "0");
  return `${now.getFullYear()}-${month}-${day}`;
}

function read(key) {
  try {
    return window.localStorage.getItem(key) || "";
  } catch (error) {
    return "";
  }
}

function write(key, value) {
  try {
    window.localStorage.setItem(key, value);
  } catch (error) {
    /* private mode */
  }
}

function available() {
  return Boolean(state && state.result && state.result.available && state.result.latest);
}

export function getUpdateState() {
  return state;
}

export function openUpdateDialog() {
  if (!available()) return;
  const latest = state.result.latest;
  const body = document.createElement("div");
  const head = document.createElement("div");
  head.className = "update-head";
  head.innerHTML =
    (latest.prerelease
      ? '<span class="badge badge-warning">' + escapeHtml(t("admin.update_prerelease")) + "</span>"
      : "") +
    '<span class="badge badge-primary">' +
    escapeHtml(latest.tag) +
    "</span>" +
    (latest.published_at
      ? '<span class="muted small">' + formatTime(latest.published_at) + "</span>"
      : "");
  body.appendChild(head);
  const notes = document.createElement("div");
  notes.className = "markdown update-notes";
  notes.innerHTML = sanitizeHtml(renderMarkdown(latest.body || ""));
  body.appendChild(notes);

  const skip = document.createElement("button");
  skip.type = "button";
  skip.className = "btn btn-ghost";
  skip.textContent = t("admin.update_skip");
  const later = document.createElement("button");
  later.type = "button";
  later.className = "btn btn-ghost";
  later.textContent = t("admin.update_later");
  const view = document.createElement("button");
  view.type = "button";
  view.className = "btn";
  view.textContent = t("admin.update_view");
  const dlg = openDialog({
    title: t("admin.update_dialog_title", { version: latest.version }),
    body,
    footer: [skip, later, view],
    size: "lg",
  });
  skip.addEventListener("click", () => {
    write(SKIP_KEY, latest.tag);
    dlg.close();
  });
  later.addEventListener("click", () => {
    write(SNOOZE_KEY, localDay());
    dlg.close();
  });
  view.addEventListener("click", () => {
    const target = safeExternalUrl(latest.url);
    if (target) window.open(target, "_blank", "noopener,noreferrer");
    dlg.close();
  });
}

export async function initUpdateNotifier() {
  try {
    state = await api.get("/api/admin/update");
  } catch (error) {
    return;
  }
  if (!available()) return;
  const latest = state.result.latest;
  if (read(SKIP_KEY) === latest.tag) return;
  if (read(SNOOZE_KEY) === localDay()) return;
  if (shown) return;
  shown = true;
  window.setTimeout(openUpdateDialog, 600);
}

export function renderUpdateBanner(container) {
  if (!available() || !container) return;
  const latest = state.result.latest;
  if (read(SKIP_KEY) === latest.tag) return;
  if (read(BANNER_KEY) === localDay()) return;
  const banner = document.createElement("div");
  banner.className = "update-banner";
  banner.innerHTML =
    '<span class="update-banner-icon">' +
    escapeHtml("↑") +
    "</span><div class=\"update-banner-text\"><strong>" +
    escapeHtml(t("admin.update_banner", { version: latest.version })) +
    "</strong><span>" +
    escapeHtml(t("admin.update_banner_hint")) +
    "</span></div>" +
    '<button class="btn btn-sm" type="button" data-update-open>' +
    escapeHtml(t("admin.update_view")) +
    "</button>" +
    '<button class="btn-icon" type="button" data-update-dismiss aria-label="' +
    escapeHtml(t("common.dismiss")) +
    '">&times;</button>';
  banner.addEventListener("click", (event) => {
    if (event.target.closest("[data-update-dismiss]")) {
      write(BANNER_KEY, localDay());
      banner.remove();
      return;
    }
    openUpdateDialog();
  });
  container.appendChild(banner);
}
