import { api, clearCsrfToken, setCsrfToken, setPendingCaptchaToken } from "./api.js";
import { initCaptcha } from "./captcha.js";
import { errorText, getLocale, getSupported, onLocaleChange, setBrandLabel, setLocale, t } from "./i18n/index.js";

export const icons = {
  grid: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>',
  user: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 3.6-6.5 8-6.5s8 2.5 8 6.5"/></svg>',
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l7 3v5.5c0 4.5-2.9 7.7-7 9.5-4.1-1.8-7-5-7-9.5V6l7-3z"/><path d="M9.5 12l1.8 1.8 3.4-3.6"/></svg>',
  apps: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2.5"/><path d="M3 9h18M8 4v5"/></svg>',
  list: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 6h13M8 12h13M8 18h13"/><circle cx="3.5" cy="6" r="1"/><circle cx="3.5" cy="12" r="1"/><circle cx="3.5" cy="18" r="1"/></svg>',
  palette: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3a9 9 0 1 0 0 18h1.5a2 2 0 0 0 0-4H13a1.8 1.8 0 0 1 0-3.6h3.5A4.5 4.5 0 0 0 21 8.9C21 5.6 17 3 12 3z"/><circle cx="7.5" cy="10" r="1"/><circle cx="10" cy="6.8" r="1"/><circle cx="14.3" cy="6.8" r="1"/><circle cx="17.2" cy="9.6" r="1"/></svg>',
  megaphone: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 10v4a1 1 0 0 0 1 1h2l9 4V5L6 9H4a1 1 0 0 0-1 1z"/><path d="M18 8a4 4 0 0 1 0 8"/><path d="M7 15v4a1 1 0 0 0 1 1h1"/></svg>',
  key: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="15" r="4"/><path d="M10.8 12.2L20 3m-3 3l3 3m-6 0l2 2"/></svg>',
  link: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 13a5 5 0 0 0 7.5.5l2-2A5 5 0 0 0 12.4 4l-1.2 1.2"/><path d="M14 11a5 5 0 0 0-7.5-.5l-2 2A5 5 0 0 0 11.6 20l1.2-1.2"/></svg>',
  mail: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="M3.5 7l8.5 6 8.5-6"/></svg>',
  robot: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="7" width="16" height="12" rx="3"/><path d="M12 3v4M8 12h.01M16 12h.01M9 16h6"/></svg>',
  database: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><ellipse cx="12" cy="5.5" rx="8" ry="3"/><path d="M4 5.5v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/><path d="M4 11.5v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/></svg>',
  archive: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="5" rx="1.5"/><path d="M5 9v9a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V9M10 13h4"/></svg>',
  users: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c0-3.6 2.9-6 6.5-6s6.5 2.4 6.5 6"/><path d="M16 5.5a3.5 3.5 0 0 1 0 6.8M17.5 14.4c2.4.5 4 2.4 4 5.1"/></svg>',
  sun: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>',
  moon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 15.5A8.5 8.5 0 0 1 8.5 4 8.5 8.5 0 1 0 20 15.5z"/></svg>',
  monitor: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>',
  menu: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg>',
  plug: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 3v6M15 3v6M6 9h12v3a6 6 0 0 1-12 0z"/><path d="M12 18v3"/></svg>',
  chevron: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg>',
  qr: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3h-3zM20 14h1M14 20h1M18 20h3v1"/></svg>',
  close: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg>',
  plus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>',
  trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/><path d="M10 11v5M14 11v5"/></svg>',
  edit: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 20l4.5-1 10-10a2.1 2.1 0 0 0-3-3l-10 10L4 20z"/><path d="M13.5 6.5l4 4"/></svg>',
  external: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 4h6v6M20 4l-9 9"/><path d="M19 14v4a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h4"/></svg>',
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/></svg>',
  logout: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 4H5a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h5"/><path d="M14 8l4 4-4 4M8 12h10"/></svg>',
  arrowLeft: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M19 12H5M11 18l-6-6 6-6"/></svg>',
  check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7"/></svg>',
  info: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5h.01"/></svg>',
  alert: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l9.5 17h-19L12 3z"/><path d="M12 9v5M12 17.5h.01"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 11a8 8 0 1 0-2.3 6.4"/><path d="M20 4v7h-7"/></svg>',
  lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>',
  unlock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 7.5-1.8"/></svg>',
  download: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3v12M7 10l5 5 5-5M4 20h16"/></svg>',
  github: '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 .5C5.7.5.5 5.7.5 12c0 5.1 3.3 9.4 7.9 10.9.6.1.8-.2.8-.6v-2.2c-3.2.7-3.9-1.4-3.9-1.4-.5-1.3-1.3-1.7-1.3-1.7-1-.7.1-.7.1-.7 1.2.1 1.8 1.2 1.8 1.2 1 1.8 2.7 1.3 3.4 1 .1-.8.4-1.3.7-1.6-2.6-.3-5.3-1.3-5.3-5.7 0-1.3.5-2.3 1.2-3.1-.1-.3-.5-1.5.1-3.1 0 0 1-.3 3.2 1.2a11 11 0 0 1 5.8 0C17.3 4.7 18.3 5 18.3 5c.6 1.6.2 2.8.1 3.1.8.8 1.2 1.8 1.2 3.1 0 4.4-2.7 5.4-5.3 5.7.4.4.8 1.1.8 2.2v3.2c0 .4.2.7.8.6a11.5 11.5 0 0 0 7.9-10.9C23.5 5.7 18.3.5 12 .5z"/></svg>',
  microsoft: '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M3 3h8.5v8.5H3zM12.5 3H21v8.5h-8.5zM3 12.5h8.5V21H3zM12.5 12.5H21V21h-8.5z"/></svg>',
  globe: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.5 3.8 5.6 3.8 9S14.5 18.5 12 21c-2.5-2.5-3.8-5.6-3.8-9S9.5 5.5 12 3z"/></svg>',
  eye: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/></svg>',
  eyeOff: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 3l18 18"/><path d="M10.6 6.1A10.8 10.8 0 0 1 12 6c6 0 9.5 6 9.5 6a17 17 0 0 1-3 3.6M6.4 6.4A17 17 0 0 0 2.5 12S6 18 12 18c1.3 0 2.5-.3 3.6-.7"/></svg>',
};

let brandName = "LynkAuth";
let publicConfig = null;
let brandReady = false;
let documentTitleKey = "";

export function qs(selector, root) {
  return (root || document).querySelector(selector);
}

export function qsa(selector, root) {
  return Array.from((root || document).querySelectorAll(selector));
}

export function escapeHtml(value) {
  return String(value === undefined || value === null ? "" : value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function sanitizeHtml(html) {
  if (!window.DOMPurify) return escapeHtml(html || "").replace(/\n/g, "<br>");
  return window.DOMPurify.sanitize(html || "", {
    USE_PROFILES: { html: true },
    FORBID_TAGS: ["style", "form", "input", "button", "iframe", "object", "embed"],
    FORBID_ATTR: ["style"],
  });
}

export function renderMarkdown(text) {
  if (!window.marked) return escapeHtml(text || "").replace(/\n/g, "<br>");
  try {
    const html = window.marked.parse(text || "", { gfm: true, breaks: true });
    return sanitizeHtml(html);
  } catch (error) {
    return escapeHtml(text || "");
  }
}

function hexToRgb(hex) {
  let value = String(hex || "").replace("#", "").trim();
  if (value.length === 3) {
    value = value.split("").map((char) => char + char).join("");
  }
  if (!/^[0-9a-fA-F]{6}$/.test(value)) return null;
  return {
    r: parseInt(value.slice(0, 2), 16),
    g: parseInt(value.slice(2, 4), 16),
    b: parseInt(value.slice(4, 6), 16),
  };
}

function shade(rgb, amount) {
  const adjust = (channel) => Math.max(0, Math.min(255, Math.round(channel + amount)));
  return "#" + [adjust(rgb.r), adjust(rgb.g), adjust(rgb.b)]
    .map((channel) => channel.toString(16).padStart(2, "0"))
    .join("");
}

export function applyBrand(config) {
  publicConfig = config;
  const brand = (config && config.brand) || {};
  brandName = brand.name || "LynkAuth";
  setBrandLabel(brandName);
  document.querySelectorAll("[data-brand-name]").forEach((node) => {
    node.textContent = brandName;
  });
  document.querySelectorAll("[data-brand-tagline]").forEach((node) => {
    node.textContent = brand.tagline || "";
  });
  document.querySelectorAll("[data-brand-logo]").forEach((node) => {
    if (node.tagName === "IMG" && brand.logo) {
      node.src = brand.logo;
      node.alt = brandName;
    }
  });
  const rgb = hexToRgb(brand.theme_color);
  if (rgb) {
    const root = document.documentElement;
    root.style.setProperty("--primary", brand.theme_color);
    root.style.setProperty("--primary-rgb", `${rgb.r}, ${rgb.g}, ${rgb.b}`);
    root.style.setProperty("--primary-strong", shade(rgb, -22));
    const luminance = (0.2126 * rgb.r + 0.7152 * rgb.g + 0.0722 * rgb.b) / 255;
    root.style.setProperty("--on-primary", luminance > 0.72 ? "#161b26" : "#ffffff");
  }
  const background = brand.background_image || "";
  document.querySelectorAll("[data-brand-bg]").forEach((node) => {
    if (background) {
      node.style.backgroundImage = 'url("' + background.replace(/"/g, "%22") + '")';
      node.classList.remove("hidden");
    } else {
      node.style.backgroundImage = "";
    }
  });
  const favicon = document.querySelector('link[rel="icon"]');
  if (favicon && brand.logo) favicon.href = brand.logo;
  // Reveal brand placeholders only now that real values are in place; the CSS
  // keeps them blank beforehand so slow loads never flash "LynkAuth".
  document.documentElement.classList.add("brand-ready");
  brandReady = true;
  if (documentTitleKey) setDocumentTitle(documentTitleKey);
}

export function renderFooter(config) {
  const brand = (config && config.brand) || {};
  const containers = document.querySelectorAll("[data-site-footer]");
  if (!containers.length) return;
  const links = (brand.footer_links || []).map((link) => {
    const label = link.label || link.doc || "";
    let href = link.url || "#";
    if (link.type === "doc") {
      href = "/legal?doc=" + encodeURIComponent(link.doc || "terms");
    }
    const target = link.new_tab ? ' target="_blank" rel="noopener noreferrer"' : "";
    return `<a href="${escapeHtml(href)}"${target}>${escapeHtml(label)}</a>`;
  });
  const copy = brand.footer_text
    ? `<div class="foot-copy">${escapeHtml(brand.footer_text)}</div>`
    : "";
  const powered =
    '<div class="powered"><a href="https://github.com/gongzihanyoyo/LynkAuth" target="_blank" rel="noopener noreferrer">Powered by LynkAuth</a></div>';
  containers.forEach((container) => {
    container.innerHTML =
      (links.length ? `<div class="foot-links">${links.join("")}</div>` : "") +
      copy +
      powered;
  });
}

/* ------------------------------------------------------------------- theme */
const THEME_KEY = "lynkauth_theme";
const themeOrder = ["light", "dark", "auto"];

function systemDark() {
  return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
}

function resolvedTheme(value) {
  return value === "dark" || (value === "auto" && systemDark()) ? "dark" : "light";
}

function readTheme() {
  try {
    const value = window.localStorage.getItem(THEME_KEY);
    return themeOrder.includes(value) ? value : "auto";
  } catch (error) {
    return "auto";
  }
}

function applyTheme(value) {
  const resolved = resolvedTheme(value);
  document.documentElement.dataset.theme = resolved;
  document.querySelectorAll("[data-theme-toggle]").forEach((button) => {
    button.innerHTML = value === "dark" ? icons.moon : value === "light" ? icons.sun : icons.monitor;
    button.setAttribute("title", t("common.theme") + ": " + t("common.theme_" + value));
    button.setAttribute("aria-label", t("common.theme") + ": " + t("common.theme_" + value));
  });
}

export function initTheme() {
  let current = readTheme();
  applyTheme(current);
  document.querySelectorAll("[data-theme-toggle]").forEach((button) => {
    button.addEventListener("click", () => {
      const index = themeOrder.indexOf(current);
      current = themeOrder[(index + 1) % themeOrder.length];
      try {
        window.localStorage.setItem(THEME_KEY, current);
      } catch (error) {
        /* ignore */
      }
      applyTheme(current);
    });
  });
  if (window.matchMedia) {
    window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
      if (current === "auto") applyTheme(current);
    });
  }
  onLocaleChange(() => applyTheme(current));
}

/* ---------------------------------------------------------------- language */
export function initLanguageSelect() {
  const selects = document.querySelectorAll("[data-language-select]");
  if (!selects.length) return;
  const labels = { en: "English", "zh-CN": "简体中文" };
  selects.forEach((select) => {
    select.innerHTML = "";
    getSupported().forEach((locale) => {
      const option = document.createElement("option");
      option.value = locale;
      option.textContent = labels[locale] || locale;
      select.appendChild(option);
    });
    select.value = getLocale();
    select.addEventListener("change", () => {
      setLocale(select.value);
      selects.forEach((other) => {
        other.value = getLocale();
      });
    });
  });
  onLocaleChange((locale) => {
    selects.forEach((select) => {
      select.value = locale;
    });
  });
}

/* ---------------------------------------------------------- custom select */
let openSelectWrapper = null;
let selectObserver = null;

function closeSelect(wrapper) {
  if (!wrapper) return;
  const wasOpen = wrapper.classList.contains("is-open");
  wrapper.classList.remove("is-open", "drop-up");
  const trigger = wrapper.querySelector(".cselect-trigger");
  if (trigger) trigger.setAttribute("aria-expanded", "false");
  const menu = wrapper.querySelector(".cselect-menu");
  if (menu) {
    menu.classList.remove("is-floating");
    menu.style.top = "";
    menu.style.left = "";
    menu.style.width = "";
    if (wasOpen) {
      wrapper.classList.add("is-closing");
      window.setTimeout(() => wrapper.classList.remove("is-closing"), 140);
    }
  }
  if (openSelectWrapper === wrapper) openSelectWrapper = null;
}

function closeAllSelects() {
  if (openSelectWrapper) closeSelect(openSelectWrapper);
}

export function syncSelect(select) {
  const wrapper = select && select._cselect;
  if (!wrapper) return;
  const trigger = wrapper.querySelector(".cselect-trigger");
  const label = wrapper.querySelector(".cselect-label");
  if (!trigger || !label) return;
  const option = select.options[select.selectedIndex];
  label.textContent = option ? option.textContent : "";
  wrapper.classList.toggle("is-empty", !select.value);
  wrapper.classList.toggle("is-disabled", select.disabled);
  trigger.disabled = select.disabled;
  trigger.title = label.textContent;
}

function buildSelectMenu(wrapper) {
  const select = wrapper.querySelector("select");
  const menu = wrapper.querySelector(".cselect-menu");
  menu.innerHTML = "";
  Array.from(select.options).forEach((option, index) => {
    const item = document.createElement("button");
    item.type = "button";
    item.className = "cselect-option";
    item.setAttribute("role", "option");
    item.dataset.index = String(index);
    item.disabled = option.disabled;
    item.classList.toggle("is-active", index === select.selectedIndex);
    item.setAttribute("aria-selected", index === select.selectedIndex ? "true" : "false");
    const text = document.createElement("span");
    text.textContent = option.textContent;
    item.appendChild(text);
    if (index === select.selectedIndex) {
      const check = document.createElement("span");
      check.className = "cselect-check";
      check.innerHTML = icons.check;
      item.appendChild(check);
    }
    item.addEventListener("click", () => {
      if (select.disabled) return;
      select.selectedIndex = index;
      syncSelect(select);
      closeSelect(wrapper);
      select.dispatchEvent(new Event("change", { bubbles: true }));
      const trigger = wrapper.querySelector(".cselect-trigger");
      if (trigger) trigger.focus();
    });
    menu.appendChild(item);
  });
}

function openSelect(wrapper) {
  closeAllSelects();
  wrapper.classList.remove("is-closing");
  buildSelectMenu(wrapper);
  syncSelect(wrapper.querySelector("select"));
  wrapper.classList.add("is-open");
  const trigger = wrapper.querySelector(".cselect-trigger");
  trigger.setAttribute("aria-expanded", "true");
  openSelectWrapper = wrapper;
  const rect = trigger.getBoundingClientRect();
  const estimated = Math.min(280, wrapper.querySelectorAll(".cselect-option").length * 38 + 12);
  wrapper.classList.toggle("drop-up", rect.bottom + estimated + 12 > window.innerHeight && rect.top > estimated);
  const menu = wrapper.querySelector(".cselect-menu");
  if (menu && wrapper.closest(".modal")) {
    // A modal body scrolls, so anchor the menu to the viewport instead.
    menu.classList.add("is-floating");
    menu.style.left = rect.left + "px";
    menu.style.width = rect.width + "px";
    menu.style.top = rect.bottom + 6 + "px";
    if (rect.bottom + estimated + 12 > window.innerHeight && rect.top > estimated) {
      menu.style.top = rect.top - Math.min(estimated, menu.scrollHeight || estimated) - 6 + "px";
    }
  }
  const active = wrapper.querySelector(".cselect-option.is-active");
  window.setTimeout(() => {
    if (active) {
      active.focus();
      active.scrollIntoView({ block: "nearest" });
    }
  }, 10);
}

export function enhanceSelect(select) {
  if (!select || select.dataset.cselect === "1") return;
  select.dataset.cselect = "1";
  const width = select.style.width || "";
  const wrapper = document.createElement("div");
  wrapper.className = "cselect";
  if (width) wrapper.style.width = width;
  select.parentNode.insertBefore(wrapper, select);
  wrapper.appendChild(select);
  select.classList.add("cselect-native");
  select.removeAttribute("style");
  select.tabIndex = -1;
  select.setAttribute("aria-hidden", "true");

  const trigger = document.createElement("button");
  trigger.type = "button";
  trigger.className = "cselect-trigger";
  trigger.setAttribute("aria-haspopup", "listbox");
  trigger.setAttribute("aria-expanded", "false");
  trigger.innerHTML =
    '<span class="cselect-label"></span><span class="cselect-caret">' + icons.chevron + "</span>";
  const menu = document.createElement("div");
  menu.className = "cselect-menu";
  menu.setAttribute("role", "listbox");
  wrapper.appendChild(trigger);
  wrapper.appendChild(menu);

  trigger.addEventListener("click", () => {
    if (select.disabled) return;
    if (wrapper.classList.contains("is-open")) closeSelect(wrapper);
    else openSelect(wrapper);
  });
  trigger.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (!wrapper.classList.contains("is-open")) openSelect(wrapper);
      const items = Array.from(menu.querySelectorAll(".cselect-option:not(:disabled)"));
      const target = event.key === "ArrowDown" ? items[0] : items[items.length - 1];
      if (target) target.focus();
      return;
    }
    if (event.key === "Escape") closeSelect(wrapper);
  });
  menu.addEventListener("keydown", (event) => {
    const items = Array.from(menu.querySelectorAll(".cselect-option:not(:disabled)"));
    const index = items.indexOf(document.activeElement);
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const next = event.key === "ArrowDown" ? index + 1 : index - 1;
      const target = items[(next + items.length) % items.length];
      if (target) target.focus();
      return;
    }
    if (event.key === "Escape") {
      event.preventDefault();
      closeSelect(wrapper);
      trigger.focus();
      return;
    }
    if (event.key === "Tab") closeSelect(wrapper);
  });
  select.addEventListener("change", () => syncSelect(select));

  const descriptor = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value");
  if (descriptor && descriptor.get && descriptor.set) {
    Object.defineProperty(select, "value", {
      configurable: true,
      get() {
        return descriptor.get.call(select);
      },
      set(value) {
        descriptor.set.call(select, value);
        syncSelect(select);
      },
    });
  }
  select._cselect = wrapper;
  syncSelect(select);
}

export function initSelects(root) {
  const scope = root || document;
  scope.querySelectorAll("select.select:not([data-cselect])").forEach(enhanceSelect);
  if (selectObserver || !document.body) return;
  selectObserver = new MutationObserver((records) => {
    records.forEach((record) => {
      record.addedNodes.forEach((node) => {
        if (!node || node.nodeType !== 1) return;
        if (node.matches && node.matches("select.select")) enhanceSelect(node);
        if (node.querySelectorAll) node.querySelectorAll("select.select").forEach(enhanceSelect);
      });
    });
  });
  selectObserver.observe(document.body, { childList: true, subtree: true });
  document.addEventListener("click", (event) => {
    if (openSelectWrapper && !openSelectWrapper.contains(event.target)) closeAllSelects();
  });
  window.addEventListener("resize", closeAllSelects);
  document.addEventListener("scroll", closeAllSelects, true);
}

/* --------------------------------------------------------- password policy */
/**
 * Return a URL that is safe to navigate to (http/https), or "" when the value
 * comes from configuration/API data and could be `javascript:`.
 */
export function safeExternalUrl(url, options = {}) {
  const text = String(url || "").trim();
  if (!text) return "";
  if (options.allowRelative && text.startsWith("/") && !text.startsWith("//")) {
    return text;
  }
  try {
    const parsed = new URL(text, window.location.origin);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
    return parsed.href;
  } catch (error) {
    return "";
  }
}

export function passwordPolicyRules(policy) {
  const source = policy || {};
  const rules = [];
  const min = Number(source.min_length || 0);
  const max = Number(source.max_length || 0);
  if (min > 0) rules.push(t("policy.min_length", { min }));
  if (max > 0) rules.push(t("policy.max_length", { max }));
  const classes = Number(source.min_classes || 0);
  if (classes > 0) rules.push(t("policy.classes", { count: classes }));
  return rules;
}

export function renderPasswordPolicy(scope, policy) {
  const root = scope || document;
  const rules = passwordPolicyRules(policy);
  root.querySelectorAll("[data-password-policy]").forEach((node) => {
    node.innerHTML = rules
      .map((rule) => "<span>" + escapeHtml(rule) + "</span>")
      .join("");
    node.classList.toggle("hidden", rules.length === 0);
  });
}

/* ------------------------------------------------------------------ toasts */
function ensureToastStack() {
  let stack = document.querySelector(".toast-stack");
  if (!stack) {
    stack = document.createElement("div");
    stack.className = "toast-stack";
    document.body.appendChild(stack);
  }
  return stack;
}

export function toast(message, type = "success", timeout = 3600) {
  const stack = ensureToastStack();
  const node = document.createElement("div");
  node.className = "toast " + type;
  node.textContent = message;
  stack.appendChild(node);
  window.setTimeout(() => {
    node.classList.add("is-leaving");
    window.setTimeout(() => node.remove(), 240);
  }, timeout);
}

export function toastError(error) {
  const message =
    error && error.code
      ? errorText(error.code, error.serverMessage, error.params)
      : t("common.unknown_error");
  toast(message, "error", 5200);
}

/* ----------------------------------------------------------------- dialogs */
export function openDialog(options) {
  const opts = options || {};
  const backdrop = document.createElement("div");
  backdrop.className = "modal-backdrop";
  const modal = document.createElement("div");
  modal.className = "modal" + (opts.size ? " modal-" + opts.size : "");
  modal.setAttribute("role", "dialog");
  modal.setAttribute("aria-modal", "true");

  const header = document.createElement("div");
  header.className = "modal-header";
  const closable = opts.closable !== false;
  header.innerHTML =
    '<div><h3></h3>' + (opts.subtitle ? '<div class="modal-sub"></div>' : "") + "</div>" +
    (closable
      ? '<button type="button" class="modal-close" aria-label="' +
        escapeHtml(t("common.close")) +
        '">&times;</button>'
      : "");
  header.querySelector("h3").textContent = opts.title || "";
  if (opts.subtitle) header.querySelector(".modal-sub").textContent = opts.subtitle;

  const body = document.createElement("div");
  body.className = "modal-body" + (opts.bodyClass ? " " + opts.bodyClass : "");
  if (opts.body instanceof Node) {
    body.appendChild(opts.body);
  } else if (typeof opts.body === "string") {
    body.innerHTML = opts.body;
  }

  const footer = document.createElement("div");
  footer.className = "modal-footer";
  if (opts.footer instanceof Node) {
    footer.appendChild(opts.footer);
  } else if (Array.isArray(opts.footer)) {
    opts.footer.forEach((item) => footer.appendChild(item));
  }

  modal.appendChild(header);
  modal.appendChild(body);
  if (footer.childNodes.length) modal.appendChild(footer);
  backdrop.appendChild(modal);
  document.body.appendChild(backdrop);
  const previousOverflow = document.body.style.overflow;
  document.body.style.overflow = "hidden";

  let closed = false;
  function close() {
    if (closed) return;
    closed = true;
    const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    backdrop.classList.add("is-closing");
    document.body.style.overflow = previousOverflow;
    document.removeEventListener("keydown", onKey);
    if (typeof opts.onClose === "function") opts.onClose();
    if (reduced) {
      backdrop.remove();
      return;
    }
    window.setTimeout(() => backdrop.remove(), 190);
  }
  function onKey(event) {
    if (closable && event.key === "Escape") close();
  }
  const closeButton = header.querySelector(".modal-close");
  if (closeButton) closeButton.addEventListener("click", close);
  backdrop.addEventListener("mousedown", (event) => {
    if (event.target === backdrop && opts.dismissible !== false && closable) close();
  });
  if (closable) document.addEventListener("keydown", onKey);
  const focusable = modal.querySelector("input, textarea, select, button");
  if (focusable) window.setTimeout(() => focusable.focus(), 30);
  return { close, root: modal, body, footer };
}

export function confirmDialog(options) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
      dlg.close();
    };
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "btn btn-ghost";
    cancel.textContent = t("common.cancel");
    cancel.addEventListener("click", () => finish(false));
    const confirm = document.createElement("button");
    confirm.type = "button";
    confirm.className = "btn " + (options.danger ? "btn-danger" : "");
    confirm.textContent = options.confirmText || t("common.confirm");
    confirm.addEventListener("click", () => finish(true));
    const dlg = openDialog({
      title: options.title || t("common.confirm"),
      body: '<p class="muted">' + escapeHtml(options.message || "") + "</p>",
      footer: [cancel, confirm],
      onClose: () => finish(false),
    });
  });
}

export function showRecoveryCodes(codes, options = {}) {
  return new Promise((resolve) => {
    const list = Array.isArray(codes) ? codes : [];
    const body = document.createElement("div");
    const intro = document.createElement("p");
    intro.className = "muted small";
    intro.textContent = options.message || t("recovery.intro");
    body.appendChild(intro);

    const grid = document.createElement("div");
    grid.className = "recovery-grid";
    list.forEach((code) => {
      const item = document.createElement("code");
      item.textContent = code;
      grid.appendChild(item);
    });
    body.appendChild(grid);

    const warning = document.createElement("p");
    warning.className = "recovery-warning";
    warning.textContent = t("recovery.warning");
    body.appendChild(warning);

    const copy = document.createElement("button");
    copy.type = "button";
    copy.className = "btn btn-ghost btn-sm";
    copy.textContent = t("recovery.copy_all");
    copy.addEventListener("click", () => copyText(list.join("\n")));
    body.appendChild(copy);

    let remaining = Math.max(0, Number(options.waitSeconds ?? 10));
    const confirm = document.createElement("button");
    confirm.type = "button";
    confirm.className = "btn";
    confirm.disabled = remaining > 0;
    const label = () => {
      if (remaining > 0) {
        confirm.textContent = t("recovery.wait_button", { seconds: remaining });
      } else {
        confirm.textContent = t("recovery.done_button");
      }
    };
    label();
    const timer = window.setInterval(() => {
      remaining -= 1;
      label();
      if (remaining <= 0) {
        window.clearInterval(timer);
        confirm.disabled = false;
      }
    }, 1000);
    confirm.addEventListener("click", () => {
      if (confirm.disabled) return;
      window.clearInterval(timer);
      dlg.close();
      resolve(true);
    });
    const dlg = openDialog({
      title: t("recovery.title"),
      body,
      footer: [confirm],
      closable: false,
      dismissible: false,
    });
  });
}

export function passwordPrompt(options = {}) {
  return new Promise((resolve) => {
    const body = document.createElement("div");
    const note = document.createElement("p");
    note.className = "muted small";
    note.textContent = options.message || t("admin.confirm_password_hint");
    body.appendChild(note);
    const field = document.createElement("div");
    field.className = "field mt-2";
    const label = document.createElement("label");
    label.textContent = options.label || t("common.password");
    const input = document.createElement("input");
    input.className = "input";
    input.type = "password";
    input.autocomplete = "current-password";
    field.appendChild(label);
    field.appendChild(input);
    body.appendChild(field);
    const captchaBox = document.createElement("div");
    captchaBox.className = "field mt-2 hidden";
    body.appendChild(captchaBox);
    const error = document.createElement("div");
    error.className = "form-error mt-1";
    body.appendChild(error);

    let captchaHandle = null;
    initCaptcha(appConfig, "sensitive", captchaBox)
      .then((handle) => {
        captchaHandle = handle;
        if (handle.required) captchaBox.classList.remove("hidden");
      })
      .catch(() => {
        captchaHandle = null;
      });

    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "btn btn-ghost";
    cancel.textContent = t("common.cancel");
    const confirm = document.createElement("button");
    confirm.type = "button";
    confirm.className = "btn";
    confirm.textContent = options.confirmText || t("common.confirm");
    const dlg = openDialog({
      title: options.title || t("admin.confirm_password_title"),
      body,
      footer: [cancel, confirm],
      onClose: () => finish(null),
    });
    cancel.addEventListener("click", () => {
      finish(null);
      dlg.close();
    });
    const submit = () => {
      if (confirm.disabled) return;
      if (!input.value) {
        error.textContent = t("errors.current_password_invalid");
        input.focus();
        return;
      }
      if (captchaHandle && captchaHandle.required) {
        const token = captchaHandle.getToken();
        if (!token) {
          error.textContent = t("errors.captcha_required");
          return;
        }
        setPendingCaptchaToken(token);
      }
      finish(input.value);
      dlg.close();
    };
    confirm.addEventListener("click", submit);
    input.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        submit();
      }
    });
    window.setTimeout(() => input.focus(), 40);
  });
}

export function sensitiveCaptchaToken(options = {}) {
  return new Promise((resolve) => {
    const captcha = (appConfig && appConfig.captcha) || {};
    const scenarios = captcha.scenarios || {};
    if (captcha.provider === "none" || !scenarios.sensitive) {
      resolve("");
      return;
    }
    const body = document.createElement("div");
    const note = document.createElement("p");
    note.className = "muted small";
    note.textContent = options.message || t("admin.captcha_sensitive_hint");
    body.appendChild(note);
    const box = document.createElement("div");
    box.className = "mt-2";
    body.appendChild(box);
    const error = document.createElement("div");
    error.className = "form-error mt-1";
    body.appendChild(error);
    let handle = null;
    initCaptcha(appConfig, "sensitive", box)
      .then((value) => {
        handle = value;
      })
      .catch(() => {
        handle = null;
      });
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "btn btn-ghost";
    cancel.textContent = t("common.cancel");
    const confirm = document.createElement("button");
    confirm.type = "button";
    confirm.className = "btn";
    confirm.textContent = t("common.verify");
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
    const dlg = openDialog({
      title: options.title || t("admin.captcha_title"),
      body,
      footer: [cancel, confirm],
      onClose: () => finish(null),
    });
    cancel.addEventListener("click", () => {
      finish(null);
      dlg.close();
    });
    confirm.addEventListener("click", () => {
      if (!handle || !handle.required) {
        finish("");
        dlg.close();
        return;
      }
      const token = handle.getToken();
      if (!token) {
        error.textContent = t("errors.captcha_required");
        return;
      }
      finish(token);
      dlg.close();
    });
  });
}

/* ------------------------------------------------------------------- misc */
export function showFormError(container, message) {
  if (!container) return;
  container.textContent = message || "";
  container.classList.toggle("is-visible", Boolean(message));
}

export function hideFormError(container) {
  if (!container) return;
  container.textContent = "";
  container.classList.remove("is-visible");
}

export function setBusy(button, busy, busyLabel) {
  if (!button) return;
  if (busy) {
    button.dataset.originalHtml = button.innerHTML;
    button.disabled = true;
    button.classList.add("is-busy");
    button.innerHTML = '<span class="spinner"></span>' + escapeHtml(busyLabel || t("common.loading"));
  } else {
    button.disabled = false;
    button.classList.remove("is-busy");
    if (button.dataset.originalHtml) {
      button.innerHTML = button.dataset.originalHtml;
      delete button.dataset.originalHtml;
    }
  }
}

export function initials(name) {
  const text = String(name || "?").trim();
  if (!text) return "?";
  const parts = text.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return text.slice(0, 1).toUpperCase();
}

export function avatarHtml(user, sizeClass) {
  const size = sizeClass ? " " + sizeClass : "";
  const src = user && user.avatar ? String(user.avatar) : "";
  if (src && /^(https?:\/\/|\/)/.test(src)) {
    return `<span class="avatar${size}"><img src="${escapeHtml(src)}" alt="${escapeHtml(
      (user && (user.nickname || user.username)) || ""
    )}"></span>`;
  }
  return `<span class="avatar${size}">${escapeHtml(initials(user && (user.nickname || user.username)))}</span>`;
}

export function timezoneLabel() {
  const offset = -new Date().getTimezoneOffset();
  const sign = offset >= 0 ? "+" : "-";
  const absolute = Math.abs(offset);
  const hours = String(Math.floor(absolute / 60)).padStart(2, "0");
  const minutes = String(absolute % 60).padStart(2, "0");
  return "UTC" + sign + hours + ":" + minutes;
}

export function formatTime(ts, options = {}) {
  if (!ts) return '<span class="faint">—</span>';
  const date = new Date(Number(ts) * 1000);
  if (Number.isNaN(date.getTime())) return '<span class="faint">—</span>';
  const locale = getLocale() === "zh-CN" ? "zh-CN" : "en-GB";
  const formatter = new Intl.DateTimeFormat(locale, {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: options.seconds === false ? undefined : "2-digit",
    hour12: false,
  });
  const text = formatter.format(date);
  return escapeHtml(text) + '<small class="tz">' + timezoneLabel() + "</small>";
}

/** Same as formatTime but plain text, for places that escape the result. */
export function formatTimeText(ts, options = {}) {
  if (!ts) return "—";
  const date = new Date(Number(ts) * 1000);
  if (Number.isNaN(date.getTime())) return "—";
  const locale = getLocale() === "zh-CN" ? "zh-CN" : "en-GB";
  const formatter = new Intl.DateTimeFormat(locale, {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: options.seconds === false ? undefined : "2-digit",
    hour12: false,
  });
  return formatter.format(date) + timezoneLabel();
}

export function formatDate(ts) {
  if (!ts) return "—";
  const date = new Date(Number(ts) * 1000);
  // Intl.format throws RangeError on an invalid date; a single bad legacy row
  // must not blank out a whole detail dialog.
  if (Number.isNaN(date.getTime())) return "—";
  const locale = getLocale() === "zh-CN" ? "zh-CN" : "en-GB";
  return new Intl.DateTimeFormat(locale, {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).format(date);
}

export function formatBytes(bytes) {
  const value = Number(bytes) || 0;
  if (value < 1024) return value + " B";
  if (value < 1024 * 1024) return (value / 1024).toFixed(1) + " KB";
  return (value / (1024 * 1024)).toFixed(1) + " MB";
}

export function passwordScore(password) {
  let score = 0;
  if (password.length >= 8) score += 1;
  if (password.length >= 12) score += 1;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score += 1;
  if (/[0-9]/.test(password)) score += 1;
  if (/[^A-Za-z0-9]/.test(password)) score += 1;
  return Math.min(score, 4);
}

export function initPasswordToggles(root) {
  const scope = root || document;
  scope.querySelectorAll("[data-password-toggle]").forEach((button) => {
    if (button.dataset.bound) return;
    button.dataset.bound = "1";
    button.innerHTML = icons.eye;
    button.addEventListener("click", (event) => {
      event.preventDefault();
      const input = button.parentElement.querySelector("input");
      if (!input) return;
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      button.innerHTML = show ? icons.eyeOff : icons.eye;
    });
  });
}

export function debounce(fn, delay = 250) {
  let timer = null;
  return function debounced(...args) {
    window.clearTimeout(timer);
    timer = window.setTimeout(() => fn.apply(this, args), delay);
  };
}

export async function copyText(value) {
  const text = String(value || "");
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
    } else {
      const area = document.createElement("textarea");
      area.value = text;
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      document.execCommand("copy");
      area.remove();
    }
    toast(t("common.copied"), "success", 1600);
    return true;
  } catch (error) {
    toast(t("common.copy_failed"), "error");
    return false;
  }
}

export function queryParam(name) {
  return new URLSearchParams(window.location.search).get(name);
}

export function setDocumentTitle(pageKey) {
  documentTitleKey = pageKey;
  const page = t(pageKey);
  // Keep the tab title free of the stock product name until branding is ready.
  document.title = brandReady && brandName ? page + " · " + brandName : page;
}

export function getBrandName() {
  return brandName;
}

export async function requireSession(options = {}) {
  let data = null;
  try {
    data = await api.get("/api/session");
  } catch (error) {
    data = null;
  }
  if (!data || !data.authenticated) {
    if (options.redirect !== false) {
      const next = window.location.pathname + window.location.search;
      window.location.replace("/login?next=" + encodeURIComponent(next));
    }
    return null;
  }
  if (options.admin && !data.is_admin) {
    window.location.replace("/console");
    return null;
  }
  if (options.user && data.actor_type !== "user") {
    window.location.replace("/admin");
    return null;
  }
  setCsrfToken(data.csrf);
  return data;
}

export async function logout() {
  try {
    await api.post("/api/auth/logout");
  } catch (error) {
    /* ignore */
  }
  clearCsrfToken();
  window.location.href = "/login?logged_out=1";
}

export function initSidebar() {
  const sidebar = document.querySelector(".sidebar");
  const toggle = document.querySelector("[data-menu-toggle]");
  if (!sidebar || !toggle) return;
  let backdrop = document.querySelector(".sidebar-backdrop");
  if (!backdrop) {
    backdrop = document.createElement("div");
    backdrop.className = "sidebar-backdrop";
    document.body.appendChild(backdrop);
  }
  const close = () => {
    sidebar.classList.remove("is-open");
    backdrop.classList.remove("is-visible");
  };
  toggle.addEventListener("click", () => {
    sidebar.classList.toggle("is-open");
    backdrop.classList.toggle("is-visible");
  });
  backdrop.addEventListener("click", close);
  sidebar.querySelectorAll(".nav-item").forEach((item) => item.addEventListener("click", close));
  window.addEventListener("keydown", (event) => {
    if (event.key === "Escape") close();
  });
}

export function bindLogoutButtons(root) {
  const scope = root || document;
  scope.querySelectorAll("[data-logout]").forEach((button) => {
    if (button.dataset.bound) return;
    button.dataset.bound = "1";
    button.addEventListener("click", () => logout());
  });
}

async function refreshLocalizedBrand(locale) {
  try {
    const fresh = await api.get(
      "/api/public/config?locale=" + encodeURIComponent(locale)
    );
    applyBrand(fresh);
    renderFooter(fresh);
  } catch (error) {
    /* keep the previous brand copy when the refresh fails */
  }
}

let appConfig = null;

export function initCommon(config) {
  if (config) {
    appConfig = config;
    applyBrand(config);
    renderFooter(config);
  }
  initTheme();
  initLanguageSelect();
  initSelects(document);
  initPasswordToggles(document);
  initSidebar();
  bindLogoutButtons(document);
  onLocaleChange((locale) => {
    if (publicConfig) {
      renderFooter(publicConfig);
    }
    refreshLocalizedBrand(locale);
  });
}
