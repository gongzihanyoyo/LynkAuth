import { api, setCsrfToken } from "./api.js";
import { initI18n, errorText, getLocale, onLocaleChange, t } from "./i18n/index.js";
import {
  escapeHtml,
  hideFormError,
  icons,
  initCommon,
  openDialog,
  qs,
  setBusy,
  setDocumentTitle,
  showFormError,
  toast,
} from "./ui.js";
import { initCaptcha } from "./captcha.js";
import {
  authenticationPayload,
  requestOptions,
  webauthnSupported,
} from "./webauthn.js";

let config = null;
let passwordCaptcha = null;
let emailCaptcha = null;
let cooldownTimer = null;
let cooldownLeft = 0;
let totpTicket = "";

function safeNext() {
  const raw = new URLSearchParams(window.location.search).get("next") || "";
  // Browsers strip tab/newline characters, so "/<TAB>/evil.example" becomes
  // "//evil.example". Reject control characters and compare parsed origins.
  if (!raw || /[\u0000-\u001f\u007f]/.test(raw)) return "";
  if (!raw.startsWith("/") || raw.startsWith("//")) return "";
  let parsed;
  try {
    parsed = new URL(raw, window.location.origin);
  } catch (error) {
    return "";
  }
  if (parsed.origin !== window.location.origin) return "";
  return parsed.pathname + parsed.search + parsed.hash;
}

function renderFeaturesList(items) {
  const container = qs("#login-features");
  if (!container) return;
  const list = Array.isArray(items) ? items.filter(Boolean) : [];
  container.innerHTML = "";
  container.classList.toggle("hidden", !list.length);
  list.forEach((text) => {
    const row = document.createElement("div");
    row.className = "auth-feature";
    row.innerHTML =
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" ' +
      'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<path d="M5 12.5l4.5 4.5L19 7"/></svg>';
    const label = document.createElement("span");
    label.textContent = text;
    row.appendChild(label);
    container.appendChild(row);
  });
}

function loginFeatures() {
  const configured = config && config.brand && config.brand.login_features;
  if (Array.isArray(configured)) return configured;
  return [t("login.feature1"), t("login.feature2"), t("login.feature3")];
}

function renderLoginFeatures() {
  renderFeaturesList(loginFeatures());
}

async function refreshLoginFeatures() {
  try {
    const fresh = await api.get(
      "/api/public/config?locale=" + encodeURIComponent(getLocale())
    );
    config.brand.login_features = fresh.brand.login_features;
  } catch (error) {
    /* keep the current language */
  }
  renderFeaturesList(loginFeatures());
}

function upstreamIcon(icon) {
  if (icon === "github") return icons.github;
  if (icon === "microsoft") return icons.microsoft;
  if (typeof icon === "string" && (/^https?:\/\//i.test(icon) || icon.startsWith("/"))) {
    return '<img class="upstream-icon" src="' + escapeHtml(icon) + '" alt="">';
  }
  return icons.globe;
}

function showError(message) {
  showFormError(qs("#form-error"), message);
}

function redirectAfterLogin(result) {
  if (result.deletion_cancelled) {
    try {
      sessionStorage.setItem("lynkauth_flash", t("console.deletion_cancelled"));
    } catch (error) {}
  }
  if (result.is_admin) {
    window.location.href = "/admin";
    return;
  }
  const next = safeNext();
  if (next) {
    window.location.href = next;
    return;
  }
  window.location.href = result.redirect || "/console";
}

function showTotpPanel(ticket) {
  totpTicket = ticket || "";
  qs("#password-form").classList.add("hidden");
  qs("#email-form").classList.add("hidden");
  qs("#passkey-panel").classList.add("hidden");
  qs("#upstream-section").classList.add("hidden");
  qs("#register-switch").classList.add("hidden");
  const tabs = document.querySelector(".tabs");
  if (tabs) tabs.classList.add("hidden");
  document.querySelectorAll("[data-tab]").forEach((button) => {
    button.classList.add("hidden");
  });
  qs("#totp-panel").classList.remove("hidden");
  hideFormError(qs("#form-error"));
  const input = qs("#totp-code");
  if (input) {
    input.value = "";
    window.setTimeout(() => input.focus(), 40);
  }
}

function normalizeRecovery(value) {
  const raw = String(value || "")
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "")
    .slice(0, 10);
  return raw.length > 5 ? raw.slice(0, 5) + "-" + raw.slice(5) : raw;
}

function openRecoveryDialog() {
  const body = document.createElement("div");
  const note = document.createElement("p");
  note.className = "muted small";
  note.textContent = t("login.recovery_desc");
  body.appendChild(note);
  const field = document.createElement("div");
  field.className = "field mt-2";
  const label = document.createElement("label");
  label.textContent = t("login.recovery_code");
  const input = document.createElement("input");
  input.className = "input recovery-input";
  input.type = "text";
  input.autocomplete = "one-time-code";
  input.spellcheck = false;
  input.placeholder = "XXXXX-XXXXX";
  input.maxLength = 11;
  input.addEventListener("input", () => {
    const formatted = normalizeRecovery(input.value);
    if (input.value !== formatted) input.value = formatted;
  });
  field.appendChild(label);
  field.appendChild(input);
  body.appendChild(field);
  const error = document.createElement("div");
  error.className = "form-error mt-1";
  body.appendChild(error);

  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.className = "btn btn-ghost";
  cancel.textContent = t("common.cancel");
  const submit = document.createElement("button");
  submit.type = "button";
  submit.className = "btn";
  submit.textContent = t("login.recovery_submit");
  const dlg = openDialog({
    title: t("login.recovery_title"),
    body,
    footer: [cancel, submit],
  });
  cancel.addEventListener("click", () => dlg.close());
  submit.addEventListener("click", async () => {
    const code = normalizeRecovery(input.value);
    if (code.length !== 11) {
      error.textContent = errorText("recovery_invalid");
      input.focus();
      return;
    }
    setBusy(submit, true, t("common.loading"));
    try {
      const result = await api.post("/api/auth/login/recovery", {
        ticket: totpTicket,
        code,
      });
      setCsrfToken(result.csrf);
      dlg.close();
      redirectAfterLogin(result);
    } catch (failure) {
      error.textContent = errorText(failure.code, failure.serverMessage);
      setBusy(submit, false);
      if (failure.code === "totp_expired" || failure.code === "totp_locked") {
        input.disabled = true;
      }
    }
  });
  window.setTimeout(() => input.focus(), 40);
}

function hideTotpPanel() {
  totpTicket = "";
  const params = new URLSearchParams(window.location.search);
  params.delete("totp_ticket");
  const query = params.toString();
  window.location.replace("/login" + (query ? "?" + query : ""));
}

function switchTab(name) {
  document.querySelectorAll("[data-tab]").forEach((button) => {
    const active = button.getAttribute("data-tab") === name;
    button.classList.toggle("is-active", active);
    button.setAttribute("aria-selected", active ? "true" : "false");
  });
  qs("#password-form").classList.toggle("hidden", name !== "password");
  qs("#email-form").classList.toggle("hidden", name !== "email");
  qs("#passkey-panel").classList.toggle("hidden", name !== "passkey");
  hideFormError(qs("#form-error"));
  let target = null;
  if (name === "email") target = qs("#login-email");
  else if (name === "password") target = qs("#login-username");
  else if (name === "passkey") target = qs("#passkey-login");
  if (target) window.setTimeout(() => target.focus(), 30);
}

function renderUpstreams() {
  const section = qs("#upstream-section");
  const list = qs("#upstream-list");
  const upstreams = (config && config.upstreams) || [];
  if (!upstreams.length) {
    section.classList.add("hidden");
    return;
  }
  section.classList.remove("hidden");
  list.innerHTML = "";
  const next = safeNext();
  upstreams.forEach((item) => {
    const link = document.createElement("a");
    link.className = "upstream-btn";
    link.href =
      "/oauth/upstream/" +
      encodeURIComponent(item.key) +
      "/start?mode=login" +
      (next ? "&next=" + encodeURIComponent(next) : "");
    link.innerHTML = upstreamIcon(item.icon) + "<span>" + escapeHtml(item.name) + "</span>";
    list.appendChild(link);
  });
}

function startCooldown(seconds) {
  const button = qs("#send-code");
  if (!button) return;
  window.clearInterval(cooldownTimer);
  cooldownLeft = Math.max(0, Number(seconds) || 0);
  const tick = () => {
    if (cooldownLeft <= 0) {
      window.clearInterval(cooldownTimer);
      cooldownTimer = null;
      button.disabled = false;
      button.textContent = t("login.send_code");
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
  const email = qs("#login-email").value.trim();
  if (!email) {
    showError(t("errors.validation_failed"));
    return;
  }
  if (emailCaptcha && emailCaptcha.required && !emailCaptcha.getToken()) {
    showError(errorText("captcha_required"));
    return;
  }
  const button = qs("#send-code");
  setBusy(button, true, t("common.loading"));
  try {
    const result = await api.post("/api/auth/email-code", {
      email,
      purpose: "login",
      locale: getLocale(),
      captcha_token: emailCaptcha ? emailCaptcha.getToken() : "",
    });
    hideFormError(qs("#form-error"));
    toast(t("login.code_sent"), "success", 4200);
    if (emailCaptcha) emailCaptcha.reset();
    setBusy(button, false);
    startCooldown(result.cooldown || 0);
  } catch (error) {
    showError(errorText(error.code, error.serverMessage, error.params));
    if (emailCaptcha) emailCaptcha.reset();
    setBusy(button, false);
  }
}

function bindForms() {
  document.querySelectorAll("[data-tab]").forEach((button) => {
    button.addEventListener("click", () => switchTab(button.getAttribute("data-tab")));
  });

  qs("#password-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    hideFormError(qs("#form-error"));
    const username = qs("#login-username").value.trim();
    const password = qs("#login-password").value;
    if (!username || !password) {
      showError(errorText("invalid_credentials"));
      return;
    }
    if (passwordCaptcha && passwordCaptcha.required && !passwordCaptcha.getToken()) {
      showError(errorText("captcha_required"));
      return;
    }
    const button = qs("#password-submit");
    setBusy(button, true, t("common.loading"));
    try {
      const result = await api.post("/api/auth/login", {
        username,
        password,
        captcha_token: passwordCaptcha ? passwordCaptcha.getToken() : "",
        remember: qs("#login-remember").checked,
        next: safeNext(),
      });
      if (result.totp_required) {
        if (result.deletion_cancelled) {
          toast(t("console.deletion_cancelled"), "success", 6000);
        }
        setBusy(button, false);
        showTotpPanel(result.ticket);
        return;
      }
      setCsrfToken(result.csrf);
      redirectAfterLogin(result);
    } catch (error) {
      showError(errorText(error.code, error.serverMessage, error.params));
      if (passwordCaptcha) passwordCaptcha.reset();
      setBusy(button, false);
    }
  });

  qs("#email-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    hideFormError(qs("#form-error"));
    const email = qs("#login-email").value.trim();
    const code = qs("#login-code").value.trim();
    if (!email || !code) {
      showError(errorText("validation_failed"));
      return;
    }
    const button = qs("#email-submit");
    setBusy(button, true, t("common.loading"));
    try {
      const result = await api.post("/api/auth/login-email", {
        email,
        code,
        remember: qs("#email-remember").checked,
        next: safeNext(),
      });
      if (result.totp_required) {
        if (result.deletion_cancelled) {
          toast(t("console.deletion_cancelled"), "success", 6000);
        }
        setBusy(button, false);
        showTotpPanel(result.ticket);
        return;
      }
      setCsrfToken(result.csrf);
      redirectAfterLogin(result);
    } catch (error) {
      showError(errorText(error.code, error.serverMessage, error.params));
      setBusy(button, false);
    }
  });

  qs("#send-code").addEventListener("click", sendCode);
  qs("#passkey-login").addEventListener("click", loginWithPasskey);

  qs("#totp-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    hideFormError(qs("#form-error"));
    const code = qs("#totp-code").value.trim();
    if (!/^\d{6}$/.test(code)) {
      showError(errorText("totp_invalid"));
      return;
    }
    const button = qs("#totp-submit");
    setBusy(button, true, t("common.loading"));
    try {
      const result = await api.post("/api/auth/login/totp", { ticket: totpTicket, code });
      setCsrfToken(result.csrf);
      redirectAfterLogin(result);
    } catch (error) {
      showError(errorText(error.code, error.serverMessage, error.params));
      setBusy(button, false);
      if (error.code === "totp_expired" || error.code === "totp_locked") {
        qs("#totp-code").disabled = true;
      }
    }
  });

  qs("#totp-back").addEventListener("click", hideTotpPanel);
  qs("#recovery-login-link").addEventListener("click", openRecoveryDialog);
}

async function loginWithPasskey() {
  hideFormError(qs("#form-error"));
  if (!webauthnSupported()) {
    showError(errorText("passkey_unavailable"));
    return;
  }
  const button = qs("#passkey-login");
  setBusy(button, true, t("common.loading"));
  try {
    const start = await api.post("/api/auth/login/passkey/options", {});
    let assertion = null;
    try {
      assertion = await navigator.credentials.get({
        publicKey: requestOptions(start.options || {}),
      });
    } catch (browserError) {
      setBusy(button, false);
      showError(
        errorText(
          browserError && browserError.name === "NotAllowedError"
            ? "passkey_cancelled"
            : "passkey_failed"
        )
      );
      return;
    }
    if (!assertion) {
      setBusy(button, false);
      showError(errorText("passkey_cancelled"));
      return;
    }
    const result = await api.post("/api/auth/login/passkey", {
      rid: start.rid,
      credential: authenticationPayload(assertion),
      remember: false,
      next: safeNext(),
    });
    if (result.totp_required) {
      if (result.deletion_cancelled) {
        toast(t("console.deletion_cancelled"), "success", 6000);
      }
      setBusy(button, false);
      showTotpPanel(result.ticket);
      return;
    }
    setCsrfToken(result.csrf);
    redirectAfterLogin(result);
  } catch (error) {
    showError(errorText(error && error.code, error && error.serverMessage));
    setBusy(button, false);
  }
}

function applyLoginMethods() {
  const emailConfig = (config && config.email) || {};
  const emailAllowed = emailConfig.login_code !== false && emailConfig.enabled !== false;
  const passkeyAllowed =
    Boolean(config && config.passkeys && config.passkeys.enabled) && webauthnSupported();
  const tabs = document.querySelector(".tabs");
  const emailTab = document.querySelector('[data-tab="email"]');
  const passkeyTab = document.querySelector('[data-tab="passkey"]');
  if (emailTab) emailTab.classList.toggle("hidden", !emailAllowed);
  if (passkeyTab) passkeyTab.classList.toggle("hidden", !passkeyAllowed);
  // The tab bar stays visible as long as at least one alternative sign-in
  // method is available; it is only redundant when only the password remains.
  if (tabs) tabs.classList.toggle("hidden", !emailAllowed && !passkeyAllowed);
  if (!emailAllowed) qs("#email-form").classList.add("hidden");
  if (!passkeyAllowed) qs("#passkey-panel").classList.add("hidden");
  if (!emailAllowed && !passkeyAllowed) qs("#password-form").classList.remove("hidden");
}

function applyPasswordResetState() {
  const allowed = Boolean(config && config.password_reset && config.password_reset.enabled);
  const block = qs("#forgot-switch");
  if (block) block.classList.toggle("hidden", !allowed);
}

function applyRegistrationState() {
  if (config && config.registration && !config.registration.enabled) {
    const link = qs("#register-switch a");
    if (link) {
      link.outerHTML = '<span class="muted">' + escapeHtml(t("login.register_closed")) + "</span>";
    }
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
  initCommon(config);
  setDocumentTitle("login.title");
  renderLoginFeatures();
  refreshLoginFeatures();

  let session = null;
  try {
    session = await api.get("/api/session");
  } catch (error) {
    session = null;
  }
  const next = safeNext();
  if (session && session.authenticated) {
    if (session.is_admin) {
      window.location.replace("/admin");
    } else {
      window.location.replace(next || "/console");
    }
    return;
  }

  const params = new URLSearchParams(window.location.search);
  if (params.get("logged_out")) {
    toast(t("login.logged_out"), "success");
  }
  if (params.get("reset")) {
    toast(t("reset.done_title"), "success");
  }
  const upstreamError = params.get("error");
  if (upstreamError) {
    showError(errorText(upstreamError));
  }
  passwordCaptcha = await initCaptcha(config, "login", qs("#captcha-password"));
  emailCaptcha = await initCaptcha(config, "email_code", qs("#captcha-email-code"));

  renderUpstreams();
  applyLoginMethods();
  applyPasswordResetState();
  applyRegistrationState();
  bindForms();

  const loginHint = params.get("login_hint") || "";
  if (loginHint) {
    const emailAllowed =
      config.email && config.email.enabled !== false && config.email.login_code !== false;
    if (loginHint.includes("@") && emailAllowed) {
      switchTab("email");
      qs("#login-email").value = loginHint;
    } else {
      qs("#login-username").value = loginHint;
    }
  }

  const ticket = params.get("totp_ticket");
  if (ticket) {
    showTotpPanel(ticket);
  }

  const username = qs("#login-username");
  if (username) username.focus();

  onLocaleChange(() => {
    hideFormError(qs("#form-error"));
    setDocumentTitle("login.title");
    refreshLoginFeatures();
    if (cooldownTimer && cooldownLeft > 0) {
      qs("#send-code").textContent = t("login.resend_in", { seconds: cooldownLeft });
    } else {
      qs("#send-code").textContent = t("login.send_code");
    }
  });
}

main();
