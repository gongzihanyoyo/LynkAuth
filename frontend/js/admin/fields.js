import { api } from "../api.js";
import { getLocale, getSupported, t } from "../i18n/index.js";
import {
  escapeHtml,
  initPasswordToggles,
  openDialog,
  passwordPrompt,
  setBusy,
  toast,
  toastError,
} from "../ui.js";

export function getPath(object, path) {
  return String(path)
    .split(".")
    .reduce((current, key) => (current && typeof current === "object" ? current[key] : undefined), object);
}

export function setPath(object, path, value) {
  const keys = String(path).split(".");
  let current = object;
  keys.forEach((key, index) => {
    if (index === keys.length - 1) {
      current[key] = value;
      return;
    }
    if (!current[key] || typeof current[key] !== "object") current[key] = {};
    current = current[key];
  });
}

function fieldWrapper(labelText, input, hint) {
  const wrapper = document.createElement("div");
  wrapper.className = "field";
  if (labelText) {
    const label = document.createElement("label");
    label.textContent = labelText;
    wrapper.appendChild(label);
  }
  wrapper.appendChild(input);
  if (hint) {
    const hintNode = document.createElement("span");
    hintNode.className = "hint";
    hintNode.textContent = hint;
    wrapper.appendChild(hintNode);
  }
  return wrapper;
}

function makeInput(field, value) {
  if (field.multiline) {
    const area = document.createElement("textarea");
    area.className = "textarea";
    area.rows = field.rows || 5;
    area.value = value || "";
    area.readOnly = Boolean(field.readonly);
    area.placeholder = field.placeholder ? t(field.placeholder) : "";
    return area;
  }
  const input = document.createElement("input");
  input.className = "input";
  input.type = field.type === "password" ? "password" : "text";
  input.value = value === undefined || value === null ? "" : String(value);
  input.readOnly = Boolean(field.readonly);
  input.placeholder = field.placeholder ? t(field.placeholder) : "";
  return input;
}

function localizedFields(field, data) {
  const wrapper = document.createElement("div");
  wrapper.className = "field";
  const label = document.createElement("label");
  label.textContent = t(field.label);
  wrapper.appendChild(label);
  if (field.hint) {
    const hint = document.createElement("span");
    hint.className = "hint";
    hint.textContent = t(field.hint);
    wrapper.appendChild(hint);
  }
  const current = getPath(data, field.path) || {};
  getSupported().forEach((locale) => {
    const row = document.createElement("div");
    row.className = "inline-field";
    const badge = document.createElement("span");
    badge.className = "badge";
    badge.style.minWidth = "54px";
    badge.style.justifyContent = "center";
    badge.textContent = locale;
    const input = makeInput(
      { type: field.type || "text", multiline: field.multiline, rows: field.rows, placeholder: field.placeholder },
      current[locale] || ""
    );
    input.dataset.path = field.path;
    input.dataset.locale = locale;
    if (field.multiline) input.style.minHeight = "90px";
    row.appendChild(badge);
    row.appendChild(input);
    wrapper.appendChild(row);
  });
  return wrapper;
}

function imageField(field, data) {
  const wrapper = document.createElement("div");
  wrapper.className = "field";
  const label = document.createElement("label");
  label.textContent = t(field.label);
  wrapper.appendChild(label);
  const row = document.createElement("div");
  row.className = "image-field";
  const preview = document.createElement("div");
  preview.className = "image-preview";
  const value = getPath(data, field.path) || "";
  const renderPreview = (url) => {
    preview.innerHTML = url
      ? '<img src="' + escapeHtml(url) + '" alt="">'
      : escapeHtml(t("common.not_set"));
  };
  renderPreview(value);
  const controls = document.createElement("div");
  controls.className = "stack";
  const upload = document.createElement("button");
  upload.type = "button";
  upload.className = "btn btn-ghost btn-sm";
  upload.textContent = t("admin.upload_image");
  const remove = document.createElement("button");
  remove.type = "button";
  remove.className = "btn btn-ghost btn-sm";
  remove.textContent = t("admin.remove_image");
  const file = document.createElement("input");
  file.type = "file";
  file.accept = "image/png,image/jpeg,image/webp,image/gif";
  file.className = "hidden";
  controls.appendChild(upload);
  controls.appendChild(remove);
  controls.appendChild(file);
  row.appendChild(preview);
  row.appendChild(controls);
  wrapper.appendChild(row);
  if (field.hint) {
    const hint = document.createElement("span");
    hint.className = "hint";
    hint.textContent = t(field.hint);
    wrapper.appendChild(hint);
  }
  upload.addEventListener("click", () => file.click());
  file.addEventListener("change", async () => {
    const selected = file.files && file.files[0];
    if (!selected) return;
    if (selected.size > 3 * 1024 * 1024) {
      toast(t("errors.file_too_large"), "error");
      file.value = "";
      return;
    }
    const form = new FormData();
    form.append("file", selected);
    setBusy(upload, true, t("common.loading"));
    try {
      const result = await api.upload(field.endpoint, form);
      setPath(data, field.path, result.url);
      renderPreview(result.url);
      toast(t("common.success"), "success");
    } catch (error) {
      toastError(error);
    } finally {
      setBusy(upload, false);
      file.value = "";
    }
  });
  remove.addEventListener("click", () => {
    setPath(data, field.path, "");
    renderPreview("");
  });
  return wrapper;
}

export function renderField(field, data) {
  if (field.type === "heading") {
    const wrapper = document.createElement("div");
    wrapper.className = "mt-2";
    const title = document.createElement("div");
    title.className = "form-section-title";
    title.textContent = t(field.label);
    wrapper.appendChild(title);
    if (field.hint) {
      const desc = document.createElement("div");
      desc.className = "form-section-desc";
      desc.textContent = t(field.hint);
      wrapper.appendChild(desc);
    }
    return wrapper;
  }
  if (field.type === "localized") return localizedFields(field, data);
  if (field.type === "image") return imageField(field, data);
  if (field.type === "custom") {
    const wrapper = document.createElement("div");
    wrapper.className = "field";
    if (field.label) {
      const label = document.createElement("label");
      label.textContent = t(field.label);
      wrapper.appendChild(label);
    }
    wrapper.appendChild(field.render(data));
    return wrapper;
  }

  const value = getPath(data, field.path);
  if (field.type === "switch") {
    const wrapper = document.createElement("div");
    wrapper.className = "field";
    const label = document.createElement("label");
    label.className = "switch";
    const input = document.createElement("input");
    input.type = "checkbox";
    input.checked = Boolean(value);
    input.dataset.path = field.path;
    const track = document.createElement("span");
    track.className = "track";
    const text = document.createElement("span");
    text.textContent = t(field.label);
    label.appendChild(input);
    label.appendChild(track);
    label.appendChild(text);
    wrapper.appendChild(label);
    if (field.hint) {
      const hint = document.createElement("span");
      hint.className = "hint";
      hint.textContent = t(field.hint);
      wrapper.appendChild(hint);
    }
    return wrapper;
  }

  if (field.type === "select") {
    const select = document.createElement("select");
    select.className = "select";
    select.dataset.path = field.path;
    (field.options || []).forEach((option) => {
      const node = document.createElement("option");
      node.value = option.value;
      node.textContent = option.labelKey ? t(option.labelKey) : option.label;
      if (String(value) === String(option.value)) node.selected = true;
      select.appendChild(node);
    });
    return fieldWrapper(t(field.label), select, field.hint ? t(field.hint) : "");
  }

  if (field.type === "color") {
    const row = document.createElement("div");
    row.className = "inline-field";
    const picker = document.createElement("input");
    picker.type = "color";
    picker.value = value || "#5b7cfa";
    picker.style.width = "52px";
    picker.style.height = "42px";
    picker.style.padding = "3px";
    picker.style.border = "1px solid var(--border)";
    picker.style.borderRadius = "9px";
    picker.style.background = "var(--bg-elev)";
    const text = document.createElement("input");
    text.className = "input";
    text.value = value || "#5b7cfa";
    text.dataset.path = field.path;
    picker.addEventListener("input", () => {
      text.value = picker.value;
    });
    text.addEventListener("input", () => {
      if (/^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/.test(text.value)) picker.value = text.value;
    });
    row.appendChild(picker);
    row.appendChild(text);
    return fieldWrapper(t(field.label), row, field.hint ? t(field.hint) : "");
  }

  if (field.type === "number") {
    const input = document.createElement("input");
    input.className = "input";
    input.type = "number";
    input.value = value === undefined || value === null ? "" : String(value);
    input.dataset.path = field.path;
    input.dataset.type = "number";
    if (field.min !== undefined) input.min = String(field.min);
    if (field.max !== undefined) input.max = String(field.max);
    return fieldWrapper(t(field.label), input, field.hint ? t(field.hint) : "");
  }

  const input = makeInput(field, value);
  input.dataset.path = field.path;
  if (field.type === "password") {
    const wrap = document.createElement("div");
    wrap.className = "password-wrap";
    const toggle = document.createElement("button");
    toggle.type = "button";
    toggle.className = "password-toggle";
    toggle.dataset.passwordToggle = "1";
    wrap.appendChild(input);
    wrap.appendChild(toggle);
    const wrapper = fieldWrapper(t(field.label), wrap, field.hint ? t(field.hint) : "");
    initPasswordToggles(wrapper);
    return wrapper;
  }
  return fieldWrapper(t(field.label), input, field.hint ? t(field.hint) : "");
}

const groupMeta = new WeakMap();

function applyCondition(node, condition) {
  if (!node || !condition || !condition.path) return;
  const values = Array.isArray(condition.equals) ? condition.equals : [condition.equals];
  node.dataset.showPath = condition.path;
  node.dataset.showValue = values.map((item) => String(item)).join("|");
}

function fieldValue(node) {
  if (!node) return "";
  if (node.type === "checkbox") return node.checked ? "true" : "false";
  return String(node.value === undefined || node.value === null ? "" : node.value);
}

export function refreshConditionals(root) {
  const scope = root || document;
  scope.querySelectorAll("[data-show-path]").forEach((node) => {
    const source = scope.querySelector('[data-path="' + node.dataset.showPath + '"]');
    const allowed = String(node.dataset.showValue || "").split("|");
    const visible = allowed.includes(fieldValue(source));
    node.classList.toggle("hidden", !visible);
  });
}

export function renderFormGroup(options) {
  const group = document.createElement("div");
  group.className = "form-section";
  group.dataset.section = options.section;
  if (options.title) {
    const title = document.createElement("div");
    title.className = "form-section-title";
    title.textContent = t(options.title);
    group.appendChild(title);
  }
  if (options.desc) {
    const desc = document.createElement("div");
    desc.className = "form-section-desc";
    desc.textContent = t(options.desc);
    group.appendChild(desc);
  }
  if (options.visibleWhen) applyCondition(group, options.visibleWhen);
  if (options.fields) {
    const prefix = options.section + ".";
    options.fields.forEach((field) => {
      const local = field.path && field.path.startsWith(prefix)
        ? { ...field, path: field.path.slice(prefix.length) }
        : field;
      const node = renderField(local, options.data);
      if (field.showWhen) applyCondition(node, field.showWhen);
      group.appendChild(node);
    });
  }
  if (options.render) {
    group.appendChild(options.render(options.data));
  }
  groupMeta.set(group, { section: options.section, fields: options.fields || [] });
  return group;
}

function clone(value) {
  if (typeof structuredClone === "function") {
    try {
      return structuredClone(value);
    } catch (error) {
      /* fall through */
    }
  }
  return JSON.parse(JSON.stringify(value || {}));
}

export function collectGroup(group, state) {
  const meta = groupMeta.get(group);
  if (!meta) return null;
  const result = clone(state[meta.section] || {});
  group.querySelectorAll("[data-path]").forEach((input) => {
    const path = input.dataset.path;
    if (!path) return;
    if (input.dataset.locale) {
      const current = getPath(result, path);
      const localized = current && typeof current === "object" ? current : {};
      localized[input.dataset.locale] = input.value;
      setPath(result, path, localized);
      return;
    }
    let value;
    if (input.type === "checkbox") value = input.checked;
    else if (input.dataset.type === "number") value = Number(input.value) || 0;
    else value = input.value;
    setPath(result, path, value);
  });
  return result;
}

export function collectSections(groups, state) {
  const payload = {};
  groups.forEach((group) => {
    const value = collectGroup(group, state);
    if (value !== null) payload[group.dataset.section] = value;
  });
  return payload;
}

export async function saveSections(payload, state) {
  let relogin = false;
  let restart = false;
  let warning = "";
  for (const [section, rawValue] of Object.entries(payload)) {
    let value = rawValue;
    if (
      section === "server" &&
      state.server &&
      value &&
      value.issuer !== state.server.issuer
    ) {
      const password = await passwordPrompt({
        title: t("admin.confirm_password_title"),
        message: t("admin.sec_issuer_confirm"),
        confirmText: t("common.confirm"),
      });
      if (!password) return { cancelled: true };
      value = { ...value, admin_password: password };
    }
    if (section === "captcha") {
      const password = await passwordPrompt({
        title: t("admin.confirm_password_title"),
        message: t("admin.cap_confirm"),
        confirmText: t("common.confirm"),
      });
      if (!password) return { cancelled: true };
      value = { ...value, admin_password: password };
    }
    const result = await api.put("/api/admin/settings/" + encodeURIComponent(section), value);
    if (result && result.section) state[section] = result.section;
    if (result && result.relogin_required) relogin = true;
    if (result && result.restart_required) restart = true;
    if (result && result.warning) warning = result.warning;
  }
  if (relogin) {
    window.location.href = "/login?relogin=1";
    return { relogin: true };
  }
  if (warning) toast(warning, "warning", 6000);
  if (restart) toast(t("common.restart_required"), "warning", 6000);
  toast(t("admin.saved"), "success");
  return { relogin: false, restart, warning };
}

export function textField(path, label, options = {}) {
  return { path, type: "text", label, ...options };
}

export function numberField(path, label, options = {}) {
  return { path, type: "number", label, ...options };
}

export function switchField(path, label, options = {}) {
  return { path, type: "switch", label, ...options };
}

export function selectField(path, label, choices, options = {}) {
  return { path, type: "select", label, options: choices, ...options };
}

export function localizedField(path, label, options = {}) {
  return { path, type: "localized", label, ...options };
}

export function textareaField(path, label, options = {}) {
  return { path, type: "textarea", label, multiline: true, ...options };
}

export function imageFieldDef(path, label, endpoint, options = {}) {
  return { path, type: "image", label, endpoint, ...options };
}

export function showPreview(title, markdown) {
  const body = document.createElement("div");
  body.className = "md-body";
  body.innerHTML = markdown;
  openDialog({ title, body, size: "lg" });
}

export function localeLabel(locale) {
  if (locale === "zh-CN") return "简体中文";
  if (locale === "en") return "English";
  return locale;
}

export function currentLocale() {
  return getLocale();
}
