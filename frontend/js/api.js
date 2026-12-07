/**
 * Thin fetch wrapper. It attaches the session CSRF token, normalises errors and
 * keeps a single place for credentials / JSON handling.
 */

import { getLocale } from "./i18n/index.js";

const CSRF_COOKIE = "lynkauth_csrf";
const CSRF_COOKIE_HOST = "__Host-lynkauth_csrf";
let csrfToken = "";
let unlockToken = "";
let pendingCaptchaToken = "";

export class ApiError extends Error {
  constructor(code, status, message, params) {
    super(message || code);
    this.name = "ApiError";
    this.code = code || "unknown_error";
    this.status = status || 0;
    this.params = params || {};
    this.serverMessage = message || "";
  }
}

export function setCsrfToken(token) {
  if (token) csrfToken = token;
}

export function clearCsrfToken() {
  csrfToken = "";
}

export function setUnlockToken(token) {
  unlockToken = token || "";
}

export function clearUnlockToken() {
  unlockToken = "";
}

export function setPendingCaptchaToken(token) {
  pendingCaptchaToken = token || "";
}

export function getCsrfToken() {
  if (csrfToken) return csrfToken;
  const parts = document.cookie.split(";").map((part) => part.trim());
  for (const name of [CSRF_COOKIE_HOST, CSRF_COOKIE]) {
    const match = parts.find((part) => part.startsWith(name + "="));
    if (match) return decodeURIComponent(match.slice(name.length + 1));
  }
  return "";
}

async function parseResponse(response) {
  const contentType = response.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    try {
      return await response.json();
    } catch (error) {
      return null;
    }
  }
  const text = await response.text();
  return text || null;
}

export async function request(method, path, options = {}) {
  const headers = new Headers(options.headers || {});
  let body;
  if (options.json !== undefined) {
    body = JSON.stringify(options.json);
    headers.set("Content-Type", "application/json");
  } else if (options.body !== undefined) {
    body = options.body;
  }
  headers.set("Accept", "application/json");
  if (unlockToken) headers.set("X-Unlock-Token", unlockToken);
  if (pendingCaptchaToken) {
    headers.set("X-Captcha-Token", pendingCaptchaToken);
    // Turnstile/Cap tokens are single-use; never attach the same one twice.
    pendingCaptchaToken = "";
  }
  if (!["GET", "HEAD"].includes(method.toUpperCase())) {
    const token = getCsrfToken();
    if (token) headers.set("X-CSRF-Token", token);
  }

  // The public config carries localized brand copy; the server cannot see the
  // UI choice stored in localStorage, so send it explicitly. Without this an
  // English UI keeps receiving Chinese taglines and footer links after reload.
  let target = path;
  if (typeof path === "string" && path.startsWith("/api/public/config")) {
    const url = new URL(path, window.location.origin);
    if (!url.searchParams.get("locale")) url.searchParams.set("locale", getLocale());
    target = url.pathname + url.search;
  }

  let response;
  try {
    response = await fetch(target, {
      method: method.toUpperCase(),
      headers,
      body,
      credentials: "same-origin",
      signal: options.signal,
    });
  } catch (error) {
    if (error && error.name === "AbortError") throw error;
    throw new ApiError("network_error", 0);
  }

  const payload = await parseResponse(response);
  if (!response.ok) {
    const error = payload && typeof payload === "object" && payload.error ? payload.error : {};
    const apiError = new ApiError(
      error.code || "http_" + response.status,
      response.status,
      error.message || response.statusText,
      error.params
    );
    if (response.status === 401) {
      window.dispatchEvent(new CustomEvent("lynkauth:unauthorized"));
    }
    throw apiError;
  }
  return payload;
}

export const api = {
  get(path, options) {
    return request("GET", path, options);
  },
  post(path, json, options) {
    return request("POST", path, { ...options, json });
  },
  put(path, json, options) {
    return request("PUT", path, { ...options, json });
  },
  patch(path, json, options) {
    return request("PATCH", path, { ...options, json });
  },
  del(path, options) {
    return request("DELETE", path, options);
  },
  async download(path, json, options = {}) {
    const headers = new Headers(options.headers || {});
    headers.set("Content-Type", "application/json");
    headers.set("Accept", "application/zip");
    const token = getCsrfToken();
    if (token) headers.set("X-CSRF-Token", token);
    if (unlockToken) headers.set("X-Unlock-Token", unlockToken);
    if (pendingCaptchaToken) {
      headers.set("X-Captcha-Token", pendingCaptchaToken);
      pendingCaptchaToken = "";
    }
    const response = await fetch(path, {
      method: "POST",
      headers,
      body: JSON.stringify(json || {}),
      credentials: "same-origin",
    });
    if (!response.ok) {
      const payload = await parseResponse(response);
      const error = payload && typeof payload === "object" && payload.error ? payload.error : {};
      throw new ApiError(
        error.code || "http_" + response.status,
        response.status,
        error.message || response.statusText,
        error.params
      );
    }
    return response.blob();
  },
  async upload(path, formData, options = {}) {
    const headers = new Headers(options.headers || {});
    const token = getCsrfToken();
    if (token) headers.set("X-CSRF-Token", token);
    let response;
    try {
      response = await fetch(path, {
        method: "POST",
        headers,
        body: formData,
        credentials: "same-origin",
      });
    } catch (error) {
      throw new ApiError("network_error", 0);
    }
    const payload = await parseResponse(response);
    if (!response.ok) {
      const error = payload && typeof payload === "object" && payload.error ? payload.error : {};
      throw new ApiError(
        error.code || "http_" + response.status,
        response.status,
        error.message || response.statusText,
        error.params
      );
    }
    return payload;
  },
};
