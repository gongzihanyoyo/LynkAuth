import en from "./en.js";
import zhCN from "./zh-CN.js";

const dictionaries = { en, "zh-CN": zhCN };
const STORAGE_KEY = "lynkauth_locale";
const listeners = new Set();

let supported = ["en", "zh-CN"];
let fallback = "en";
let current = "en";
let brandLabel = "LynkAuth";
// Until the public config arrives the real brand name is unknown. Strings that
// embed {brand} stay blank instead of flashing the stock product name.
let brandKnown = false;

function normalize(tag) {
  if (!tag) return null;
  const lowered = String(tag).toLowerCase();
  const exact = supported.find((item) => item.toLowerCase() === lowered);
  if (exact) return exact;
  const base = lowered.split("-")[0];
  return supported.find((item) => item.toLowerCase().split("-")[0] === base) || null;
}

function detectLocale() {
  try {
    const stored = window.localStorage.getItem(STORAGE_KEY);
    const match = normalize(stored);
    if (match) return match;
  } catch (error) {
    /* localStorage may be unavailable in private mode */
  }
  const candidates = navigator.languages && navigator.languages.length
    ? navigator.languages
    : [navigator.language || ""];
  for (const tag of candidates) {
    const match = normalize(tag);
    if (match) return match;
  }
  return null;
}

export function initI18n(publicConfig) {
  const configuredName =
    publicConfig && publicConfig.brand && publicConfig.brand.name
      ? String(publicConfig.brand.name).trim()
      : "";
  if (configuredName) {
    brandLabel = configuredName;
    brandKnown = true;
  }
  const locales = Array.isArray(publicConfig && publicConfig.locales) ? publicConfig.locales : [];
  if (locales.length) {
    supported = locales.filter((item) => dictionaries[item]);
    if (!supported.length) supported = ["en"];
  }
  const configuredFallback = publicConfig && publicConfig.default_locale;
  fallback = supported.includes("en")
    ? "en"
    : supported.includes(configuredFallback)
      ? configuredFallback
      : supported[0];
  current = detectLocale() || fallback;
  if (!dictionaries[current]) current = "en";
  document.documentElement.lang = current;
  applyTranslations(document);
  return current;
}

export function getLocale() {
  return current;
}

export function getSupported() {
  return [...supported];
}

export function setLocale(locale, options = {}) {
  const match = normalize(locale) || fallback;
  if (!dictionaries[match]) return current;
  current = match;
  document.documentElement.lang = match;
  if (options.persist !== false) {
    try {
      window.localStorage.setItem(STORAGE_KEY, match);
    } catch (error) {
      /* ignore */
    }
  }
  applyTranslations(document);
  listeners.forEach((fn) => {
    try {
      fn(match);
    } catch (error) {
      console.error(error);
    }
  });
  return current;
}

export function onLocaleChange(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function setBrandLabel(name) {
  const next = String(name || "").trim() || "LynkAuth";
  const wasKnown = brandKnown;
  brandKnown = true;
  if (next === brandLabel && wasKnown) return;
  brandLabel = next;
  applyTranslations(document);
}

export function t(key, params) {
  const dictionary = dictionaries[current] || dictionaries.en;
  let text = dictionary[key];
  if (text === undefined) text = dictionaries.en[key];
  if (text === undefined) return key;
  // Keep brand-dependent copy blank until the configured name is known.
  if (!brandKnown && text.includes("{brand}")) return "";
  if (params) {
    for (const [name, value] of Object.entries(params)) {
      text = text.split("{" + name + "}").join(String(value));
    }
  }
  return text.split("{brand}").join(brandLabel);
}

export function hasKey(key) {
  return Boolean(dictionaries.en[key]);
}

export function applyTranslations(root) {
  const scope = root || document;
  scope.querySelectorAll("[data-i18n]").forEach((element) => {
    const key = element.getAttribute("data-i18n");
    if (!key) return;
    const value = t(key);
    if (element.hasAttribute("data-i18n-html")) {
      element.innerHTML = value;
    } else {
      element.textContent = value;
    }
  });
  scope.querySelectorAll("[data-i18n-placeholder]").forEach((element) => {
    element.setAttribute("placeholder", t(element.getAttribute("data-i18n-placeholder")));
  });
  scope.querySelectorAll("[data-i18n-title]").forEach((element) => {
    element.setAttribute("title", t(element.getAttribute("data-i18n-title")));
  });
  scope.querySelectorAll("[data-i18n-aria-label]").forEach((element) => {
    element.setAttribute("aria-label", t(element.getAttribute("data-i18n-aria-label")));
  });
}

export function errorText(code, serverMessage, params) {
  const key = "errors." + code;
  const translated = t(key, params);
  if (translated !== key) return translated;
  return serverMessage || t("common.unknown_error");
}
