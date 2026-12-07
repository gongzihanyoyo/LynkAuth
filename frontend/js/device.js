import { api } from "./api.js";
import { errorText, initI18n, onLocaleChange, t } from "./i18n/index.js";
import {
  escapeHtml,
  hideFormError,
  initCommon,
  qs,
  requireSession,
  setBusy,
  setDocumentTitle,
  showFormError,
  toastError,
} from "./ui.js";

let session = null;
let current = null;

function normalizeCode(value) {
  const raw = String(value || "")
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "")
    .slice(0, 8);
  return raw.length > 4 ? raw.slice(0, 4) + "-" + raw.slice(4) : raw;
}

function showStep(name) {
  qs("#device-entry").classList.toggle("hidden", name !== "entry");
  qs("#device-confirm").classList.toggle("hidden", name !== "confirm");
  qs("#device-done").classList.toggle("hidden", name !== "done");
}

function renderConfirm() {
  qs("#device-client-name").textContent = t("device.request_from", {
    name: current.client.name,
  });
  const details = qs("#device-details");
  const scopes = (current.scopes || []).join(" ") || "—";
  const rows = [
    [t("device.scopes"), scopes],
    [t("device.account"), session && session.user ? session.user.username : ""],
  ];
  details.innerHTML = rows
    .map(
      ([label, value]) =>
        '<div class="metric-line"><span>' +
        escapeHtml(label) +
        "</span><span>" +
        escapeHtml(value) +
        "</span></div>"
    )
    .join("");
  showStep("confirm");
}

async function lookup() {
  hideFormError(qs("#form-error"));
  const code = normalizeCode(qs("#device-code").value);
  if (code.length !== 9) {
    showFormError(qs("#form-error"), errorText("device_code_invalid"));
    return;
  }
  const button = qs("#device-continue");
  setBusy(button, true, t("common.loading"));
  try {
    current = await api.get("/api/device/request?user_code=" + encodeURIComponent(code));
    setBusy(button, false);
    if (current.status !== "pending") {
      showFormError(qs("#form-error"), errorText("device_code_decided"));
      return;
    }
    renderConfirm();
  } catch (error) {
    showFormError(qs("#form-error"), errorText(error.code, error.serverMessage, error.params));
    setBusy(button, false);
  }
}

async function decide(approve) {
  if (!current) return;
  const button = qs(approve ? "#device-approve" : "#device-deny");
  setBusy(button, true, t("common.loading"));
  try {
    await api.post("/api/device/decision", { user_code: current.user_code, approve });
    qs("#device-done-title").textContent = t(
      approve ? "device.approved_title" : "device.denied_title"
    );
    qs("#device-done-desc").textContent = t(
      approve ? "device.approved_desc" : "device.denied_desc"
    );
    showStep("done");
  } catch (error) {
    toastError(error);
    setBusy(button, false);
  }
}

function bind() {
  const input = qs("#device-code");
  input.addEventListener("input", () => {
    const formatted = normalizeCode(input.value);
    if (input.value !== formatted) input.value = formatted;
  });
  qs("#device-form").addEventListener("submit", (event) => {
    event.preventDefault();
    lookup();
  });
  qs("#device-approve").addEventListener("click", () => decide(true));
  qs("#device-deny").addEventListener("click", () => decide(false));
  qs("#device-back").addEventListener("click", () => {
    current = null;
    showStep("entry");
    input.focus();
  });
}

async function main() {
  initI18n({});
  let config = null;
  try {
    config = await api.get("/api/public/config");
  } catch (error) {
    showFormError(qs("#form-error"), t("common.network_error"));
    return;
  }
  initI18n(config);
  initCommon(config);
  setDocumentTitle("device.title");
  session = await requireSession({ user: true });
  if (!session) return;
  bind();

  const hint = new URLSearchParams(window.location.search).get("user_code");
  if (hint) {
    qs("#device-code").value = normalizeCode(hint);
    lookup();
  } else {
    qs("#device-code").focus();
  }

  onLocaleChange(() => {
    setDocumentTitle("device.title");
    if (current && !qs("#device-confirm").classList.contains("hidden")) renderConfirm();
  });
}

main();
