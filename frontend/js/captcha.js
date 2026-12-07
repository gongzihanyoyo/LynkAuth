/**
 * Human verification adapters.
 *
 * Cap assets are vendored locally (including both WASM modules). Turnstile is
 * Cloudflare's hosted widget and must be loaded from their official script.
 */

const TURNSTILE_SRC = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
const CAP_SRC = "/js/vendor/cap/cap.min.js";
const scriptCache = new Map();

function loadScript(src) {
  if (scriptCache.has(src)) return scriptCache.get(src);
  const promise = new Promise((resolve, reject) => {
    const existing = document.querySelector('script[data-src="' + src + '"]');
    if (existing) {
      existing.addEventListener("load", () => resolve());
      existing.addEventListener("error", () => reject(new Error("script error")));
      return;
    }
    const script = document.createElement("script");
    script.src = src;
    script.async = true;
    script.dataset.src = src;
    script.addEventListener("load", () => resolve());
    script.addEventListener("error", () => reject(new Error("script error")));
    document.head.appendChild(script);
  });
  scriptCache.set(src, promise);
  return promise;
}

/**
 * Per-response CSP nonce injected into the page <head>. Cap needs it because
 * its widget renders the challenge in an `about:srcdoc` iframe whose inline
 * bootstrap script inherits this document's policy.
 */
function cspNonce() {
  const meta = document.querySelector('meta[name="csp-nonce"]');
  return meta ? String(meta.getAttribute("content") || "") : "";
}

function noopCaptcha() {
  return {
    required: false,
    getToken() {
      return "";
    },
    reset() {},
    destroy() {},
  };
}

export async function initCaptcha(config, scenario, container) {
  const captcha = (config && config.captcha) || {};
  const provider = captcha.provider || "none";
  const scenarios = captcha.scenarios || {};
  if (!container || provider === "none" || !scenarios[scenario]) {
    if (container) container.classList.add("hidden");
    return noopCaptcha();
  }
  container.classList.remove("hidden");
  container.innerHTML = "";
  if (provider === "turnstile") {
    return initTurnstile(captcha, container);
  }
  if (provider === "cap") {
    return initCap(captcha, container);
  }
  return noopCaptcha();
}

async function initTurnstile(captcha, container) {
  const settings = captcha.turnstile || {};
  if (!settings.site_key) {
    container.classList.add("hidden");
    return noopCaptcha();
  }
  try {
    await loadScript(TURNSTILE_SRC);
  } catch (error) {
    container.classList.add("hidden");
    return noopCaptcha();
  }
  if (!window.turnstile) {
    container.classList.add("hidden");
    return noopCaptcha();
  }
  let token = "";
  const widgetId = window.turnstile.render(container, {
    sitekey: settings.site_key,
    theme: document.documentElement.dataset.theme === "dark" ? "dark" : "light",
    callback(value) {
      token = value || "";
    },
    "expired-callback"() {
      token = "";
    },
    "error-callback"() {
      token = "";
    },
  });
  return {
    required: true,
    getToken() {
      return token;
    },
    reset() {
      token = "";
      try {
        window.turnstile.reset(widgetId);
      } catch (error) {
        /* ignore */
      }
    },
    destroy() {
      try {
        window.turnstile.remove(widgetId);
      } catch (error) {
        /* ignore */
      }
    },
  };
}

async function initCap(captcha, container) {
  const settings = captcha.cap || {};
  if (!settings.endpoint || !settings.site_key) {
    container.classList.add("hidden");
    return noopCaptcha();
  }
  window.CAP_CUSTOM_WASM_URL = "/js/vendor/cap/cap_wasm_bg.wasm";
  window.CAP_CUSTOM_HASHWX_URL = "/js/vendor/cap/hashwx.wasm";
  const nonce = cspNonce();
  if (nonce) window.CAP_SCRIPT_NONCE = nonce;
  try {
    await loadScript(CAP_SRC);
  } catch (error) {
    container.classList.add("hidden");
    return noopCaptcha();
  }
  const endpoint = String(settings.endpoint).replace(/\/+$/, "") + "/" + settings.site_key + "/";
  const widget = document.createElement("cap-widget");
  widget.setAttribute("data-cap-api-endpoint", endpoint);
  widget.setAttribute("data-cap-worker-count", "4");
  container.appendChild(widget);
  let token = "";
  widget.addEventListener("solve", (event) => {
    token = (event.detail && event.detail.token) || widget.token || "";
  });
  widget.addEventListener("error", () => {
    token = "";
  });
  return {
    required: true,
    getToken() {
      if (token) return token;
      const hidden = widget.querySelector('input[name="cap-token"]');
      return hidden && hidden.value ? hidden.value : "";
    },
    reset() {
      token = "";
      try {
        widget.reset();
      } catch (error) {
        /* ignore */
      }
    },
    destroy() {
      widget.remove();
    },
  };
}
