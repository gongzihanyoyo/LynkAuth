import { api, setCsrfToken } from "./api.js";
import { initI18n, errorText, getLocale, onLocaleChange, t } from "./i18n/index.js";
import {
  escapeHtml,
  hideFormError,
  initCommon,
  passwordScore,
  qs,
  renderPasswordPolicy,
  setBusy,
  setDocumentTitle,
  showFormError,
  toast,
} from "./ui.js";
import { initCaptcha } from "./captcha.js";

let config = null;
let registerCaptcha = null;
let emailCaptcha = null;
let cooldownTimer = null;
let cooldownLeft = 0;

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

function showError(message) {
  showFormError(qs("#form-error"), message);
}

function docHref(name) {
  const entry = config && config[name];
  if (entry && entry.mode === "external" && entry.url) return entry.url;
  return "/legal?doc=" + name;
}

function renderAgree() {
  const terms = `<a href="${escapeHtml(docHref("terms"))}" target="_blank" rel="noopener noreferrer">${escapeHtml(
    t("register.terms")
  )}</a>`;
  const privacy = `<a href="${escapeHtml(docHref("privacy"))}" target="_blank" rel="noopener noreferrer">${escapeHtml(
    t("register.privacy")
  )}</a>`;
  qs("#agree-text").innerHTML = t("register.agree", { terms, privacy });
}

function renderEmailState() {
  const required = Boolean(config.registration && config.registration.require_email);
  const emailEnabled = Boolean(config.email && config.email.enabled);
  const emailInput = qs("#reg-email");
  const optional = qs("#email-optional");
  const hint = qs("#email-hint");

  if (!required && !emailEnabled) {
    qs("#email-field").classList.add("hidden");
    qs("#code-field").classList.add("hidden");
    emailInput.value = "";
    qs("#reg-code").value = "";
    return;
  }
  qs("#email-field").classList.remove("hidden");
  qs("#code-field").classList.remove("hidden");
  emailInput.required = required;
  optional.textContent = required ? "" : "(" + t("common.optional") + ")";
  hint.textContent = required ? t("register.email_hint_required") : t("register.email_hint_optional");
  if (required && !emailEnabled) {
    showError(errorText("email_not_configured"));
    qs("#reg-submit").disabled = true;
  }
}

function startCooldown(seconds) {
  const button = qs("#reg-send-code");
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
  const email = qs("#reg-email").value.trim();
  if (!email) {
    showError(errorText("validation_failed"));
    return;
  }
  if (emailCaptcha && emailCaptcha.required && !emailCaptcha.getToken()) {
    showError(errorText("captcha_required"));
    return;
  }
  const button = qs("#reg-send-code");
  setBusy(button, true, t("common.loading"));
  try {
    const result = await api.post("/api/auth/email-code", {
      email,
      purpose: "register",
      locale: getLocale(),
      captcha_token: emailCaptcha ? emailCaptcha.getToken() : "",
    });
    hideFormError(qs("#form-error"));
    toast(t("register.code_sent"), "success");
    if (emailCaptcha) emailCaptcha.reset();
    setBusy(button, false);
    startCooldown(result.cooldown || 0);
  } catch (error) {
    showError(errorText(error.code, error.serverMessage, error.params));
    if (emailCaptcha) emailCaptcha.reset();
    setBusy(button, false);
  }
}

function validateForm() {
  const policy = config.username_policy || {};
  const username = qs("#reg-username").value.trim();
  const password = qs("#reg-password").value;
  const confirm = qs("#reg-confirm").value;
  const email = qs("#reg-email").value.trim();
  const code = qs("#reg-code").value.trim();
  const requireEmail = Boolean(config.registration.require_email);

  if (username.length < Number(policy.min_length || 3) || username.length > Number(policy.max_length || 32)) {
    return errorText("username_length");
  }
  if (policy.pattern) {
    try {
      const pattern = new RegExp(policy.pattern);
      if (!pattern.test(username)) return errorText("username_invalid");
    } catch (error) {
      /* the server will validate if the pattern is broken */
    }
  }
  if (!password) return errorText("password_too_short");
  if (password !== confirm) return t("register.password_mismatch");
  if (requireEmail && !email) return errorText("validation_failed");
  if (email && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return errorText("validation_failed");
  if (email && qs("#code-field").classList.contains("hidden") === false && !code) {
    return errorText("invalid_code");
  }
  if (!qs("#reg-agree").checked) return t("register.must_agree");
  if (registerCaptcha && registerCaptcha.required && !registerCaptcha.getToken()) {
    return errorText("captcha_required");
  }
  return "";
}

function bindForm() {
  qs("#reg-send-code").addEventListener("click", sendCode);
  qs("#reg-password").addEventListener("input", (event) => {
    const score = passwordScore(event.target.value);
    const bar = qs("#strength");
    bar.dataset.score = String(score);
    bar.querySelector("span").style.width = (score / 4) * 100 + "%";
  });

  qs("#register-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    hideFormError(qs("#form-error"));
    const problem = validateForm();
    if (problem) {
      showError(problem);
      return;
    }
    const button = qs("#reg-submit");
    setBusy(button, true, t("common.loading"));
    try {
      const result = await api.post("/api/auth/register", {
        username: qs("#reg-username").value.trim(),
        password: qs("#reg-password").value,
        email: qs("#reg-email").value.trim(),
        code: qs("#reg-code").value.trim(),
        captcha_token: registerCaptcha ? registerCaptcha.getToken() : "",
        remember: false,
      });
      setCsrfToken(result.csrf);
      const next = safeNext();
      window.location.href = result.is_admin ? "/admin" : next || result.redirect || "/console";
    } catch (error) {
      showError(errorText(error.code, error.serverMessage, error.params));
      if (registerCaptcha) registerCaptcha.reset();
      setBusy(button, false);
    }
  });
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
  setDocumentTitle("register.title");

  let session = null;
  try {
    session = await api.get("/api/session");
  } catch (error) {
    session = null;
  }
  if (session && session.authenticated) {
    window.location.replace(session.is_admin ? "/admin" : "/console");
    return;
  }

  if (!config.registration.enabled) {
    qs("#register-body").classList.add("hidden");
    qs("#register-closed").classList.remove("hidden");
    return;
  }

  renderAgree();
  renderEmailState();
  renderPasswordPolicy(document, config.password_policy);

  registerCaptcha = await initCaptcha(config, "register", qs("#captcha-register"));
  emailCaptcha = await initCaptcha(config, "email_code", qs("#captcha-email-code"));

  bindForm();
  qs("#reg-username").focus();

  onLocaleChange(() => {
    hideFormError(qs("#form-error"));
    setDocumentTitle("register.title");
    renderAgree();
    renderEmailState();
    renderPasswordPolicy(document, config.password_policy);
    if (cooldownTimer && cooldownLeft > 0) {
      qs("#reg-send-code").textContent = t("login.resend_in", { seconds: cooldownLeft });
    } else {
      qs("#reg-send-code").textContent = t("register.send_code");
    }
  });
}

main();
