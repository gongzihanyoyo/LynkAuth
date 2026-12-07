import { api } from "./api.js";
import { errorText, initI18n, onLocaleChange, t } from "./i18n/index.js";
import {
  hideFormError,
  initCommon,
  qs,
  renderPasswordPolicy,
  setBusy,
  setDocumentTitle,
  showFormError,
  toast,
} from "./ui.js";
import { initCaptcha } from "./captcha.js";

let config = null;
let captcha = null;
let ticket = "";
let cooldownTimer = null;
let cooldownLeft = 0;

function showError(message) {
  showFormError(qs("#form-error"), message);
}

function clearError() {
  hideFormError(qs("#form-error"));
}

function showStep(step) {
  ["#reset-request", "#reset-totp", "#reset-password", "#reset-done", "#reset-closed"].forEach(
    (selector) => {
      const node = qs(selector);
      if (node) node.classList.toggle("hidden", selector !== step);
    }
  );
}

function startCooldown(seconds) {
  const button = qs("#reset-send-code");
  window.clearInterval(cooldownTimer);
  cooldownLeft = Math.max(0, Number(seconds) || 0);
  const tick = () => {
    if (cooldownLeft <= 0) {
      window.clearInterval(cooldownTimer);
      cooldownTimer = null;
      button.disabled = false;
      button.textContent = t("register.send_code");
      return;
    }
    button.disabled = true;
    button.textContent = t("login.resend_in", { seconds: cooldownLeft });
    cooldownLeft -= 1;
  };
  tick();
  cooldownTimer = window.setInterval(tick, 1000);
}

async function sendCode() {
  const email = qs("#reset-email").value.trim();
  clearError();
  if (!email) {
    showError(errorText("validation_failed"));
    return;
  }
  if (captcha && captcha.required && !captcha.getToken()) {
    showError(errorText("captcha_required"));
    return;
  }
  const button = qs("#reset-send-code");
  setBusy(button, true, t("common.loading"));
  try {
    await api.post("/api/auth/password-reset/request", {
      email,
      captcha_token: captcha ? captcha.getToken() : "",
    });
    toast(t("reset.code_sent"), "success");
    startCooldown(Number((config.email && config.email.resend_interval) || 60));
  } catch (error) {
    showError(errorText(error.code, error.serverMessage, error.params));
    setBusy(button, false);
    if (captcha) captcha.reset();
  }
}

function bindRequestForm() {
  qs("#reset-send-code").addEventListener("click", sendCode);
  qs("#request-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    clearError();
    const email = qs("#reset-email").value.trim();
    const code = qs("#reset-code").value.trim();
    if (!email || !code) {
      showError(errorText("validation_failed"));
      return;
    }
    const button = qs("#reset-verify");
    setBusy(button, true, t("common.loading"));
    try {
      const result = await api.post("/api/auth/password-reset/verify", { email, code });
      ticket = result.ticket;
      if (result.totp_required) {
        showStep("#reset-totp");
        window.setTimeout(() => qs("#totp-code").focus(), 40);
      } else {
        showStep("#reset-password");
        window.setTimeout(() => qs("#new-password").focus(), 40);
      }
    } catch (error) {
      showError(errorText(error.code, error.serverMessage, error.params));
    } finally {
      setBusy(button, false);
    }
  });
}

function bindTotpForm() {
  qs("#totp-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    clearError();
    const code = qs("#totp-code").value.trim();
    if (!/^\d{6}$/.test(code)) {
      showError(errorText("totp_invalid"));
      return;
    }
    const button = qs("#totp-submit");
    setBusy(button, true, t("common.loading"));
    try {
      await api.post("/api/auth/password-reset/totp", { ticket, code });
      showStep("#reset-password");
      window.setTimeout(() => qs("#new-password").focus(), 40);
    } catch (error) {
      showError(errorText(error.code, error.serverMessage, error.params));
      setBusy(button, false);
    }
  });
  qs("#totp-back").addEventListener("click", () => {
    window.location.href = "/login";
  });
}

function bindPasswordForm() {
  qs("#password-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    clearError();
    const password = qs("#new-password").value;
    const confirm = qs("#confirm-password").value;
    if (!password) {
      showError(errorText("password_too_short"));
      return;
    }
    if (password !== confirm) {
      showError(t("register.password_mismatch"));
      return;
    }
    const button = qs("#reset-submit");
    setBusy(button, true, t("common.loading"));
    try {
      await api.post("/api/auth/password-reset/complete", { ticket, password });
      showStep("#reset-done");
      setDocumentTitle("reset.done_title");
    } catch (error) {
      showError(errorText(error.code, error.serverMessage, error.params));
      setBusy(button, false);
    }
  });
}

async function main() {
  initI18n({});
  try {
    config = await api.get("/api/public/config");
  } catch (error) {
    document.body.innerHTML =
      '<div class="empty">' + t("common.network_error") + "</div>";
    return;
  }
  initI18n(config);
  initCommon(config);
  setDocumentTitle("reset.title");

  const allowed = Boolean(config.password_reset && config.password_reset.enabled);
  if (!allowed) {
    showStep("#reset-closed");
    return;
  }

  renderPasswordPolicy(document, config.password_policy);
  bindRequestForm();
  bindTotpForm();
  bindPasswordForm();
  captcha = await initCaptcha(config, "email_code", qs("#captcha-reset"));

  onLocaleChange(() => {
    renderPasswordPolicy(document, config.password_policy);
    if (cooldownTimer && cooldownLeft > 0) {
      qs("#reset-send-code").textContent = t("login.resend_in", { seconds: cooldownLeft });
    } else {
      qs("#reset-send-code").textContent = t("register.send_code");
    }
  });

  if (new URLSearchParams(window.location.search).get("reset") === "1") {
    showStep("#reset-done");
  }
}

main();
