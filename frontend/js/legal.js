import { api } from "./api.js";
import { initI18n, onLocaleChange, t } from "./i18n/index.js";
import {
  escapeHtml,
  formatDate,
  initCommon,
  qs,
  safeExternalUrl,
  sanitizeHtml,
  setDocumentTitle,
} from "./ui.js";

let config = null;
const doc = (new URLSearchParams(window.location.search).get("doc") || "terms") === "privacy" ? "privacy" : "terms";

async function load() {
  try {
    const data = await api.get("/api/public/page/" + encodeURIComponent(doc) + "?locale=" + encodeURIComponent(document.documentElement.lang));
    if (data.mode === "external" && data.url) {
      const target = safeExternalUrl(data.url, { allowRelative: true });
      if (target) {
        window.location.replace(target);
        return;
      }
    }
    qs("#doc-title").textContent = data.title || "";
    qs("#doc-updated").textContent = data.updated_at
      ? t("legal.updated", { date: formatDate(data.updated_at) })
      : "";
    qs("#doc-content").innerHTML = sanitizeHtml(data.html || "");
    qs("#doc-content").classList.remove("hidden");
    qs("#doc-missing").classList.add("hidden");
    document.title = (data.title || t("legal.back")) + " · " + (config.brand.name || "LynkAuth");
  } catch (error) {
    qs("#doc-title").textContent = t("legal.not_found");
    qs("#doc-updated").textContent = "";
    qs("#doc-content").classList.add("hidden");
    qs("#doc-missing").classList.remove("hidden");
  }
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
  initCommon(config);
  setDocumentTitle(doc === "privacy" ? "admin.privacy" : "admin.terms");
  await load();
  onLocaleChange(() => {
    load();
  });
}

main();
