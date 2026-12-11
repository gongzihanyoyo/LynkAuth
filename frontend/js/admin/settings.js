import { api } from "../api.js";
import { errorText, getLocale, getSupported, t } from "../i18n/index.js";
import {
  confirmDialog,
  copyText,
  escapeHtml,
  formatBytes,
  formatDate,
  formatTime,
  initPasswordToggles,
  openDialog,
  passwordPrompt,
  qs,
  sensitiveCaptchaToken,
  renderMarkdown,
  safeExternalUrl,
  sanitizeHtml,
  setBusy,
  showRecoveryCodes,
  toast,
  toastError,
} from "../ui.js";
import {
  collectGroup,
  collectSections,
  imageFieldDef,
  localizedField,
  numberField,
  refreshConditionals,
  renderFormGroup,
  saveSections,
  selectField,
  showPreview,
  switchField,
  textField,
  textareaField,
} from "./fields.js";

function id(prefix) {
  return (prefix || "id") + "-" + Math.random().toString(36).slice(2, 10);
}

let activeGroups = [];
let activeState = null;

export function collectActiveSettings() {
  if (!activeGroups.length || !activeState) return;
  const payload = collectSections(activeGroups, activeState);
  Object.entries(payload).forEach(([section, value]) => {
    activeState[section] = value;
  });
}

function pageHeader(titleKey, descKey) {
  const header = document.createElement("div");
  header.innerHTML =
    '<h1 class="section-title">' +
    escapeHtml(t(titleKey)) +
    '</h1><p class="section-desc">' +
    escapeHtml(t(descKey)) +
    "</p>";
  return header;
}

function actionButton(labelKey, primary) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "btn" + (primary === false ? " btn-ghost" : "");
  button.textContent = t(labelKey);
  return button;
}

function renderSettingsPage(root, options) {
  activeGroups = options.groups;
  activeState = options.state;
  root.innerHTML = "";
  root.appendChild(pageHeader(options.title, options.desc));
  const wrapper = document.createElement("div");
  wrapper.className = "card";
  options.groups.forEach((group) => wrapper.appendChild(group));
  const actions = document.createElement("div");
  actions.className = "row-end";
  if (options.extraActions) {
    options.extraActions.forEach((button) => actions.appendChild(button));
  }
  const save = actionButton(options.saveLabel || "common.save");
  save.id = "settings-save";
  actions.appendChild(save);
  wrapper.appendChild(actions);
  root.appendChild(wrapper);

  refreshConditionals(wrapper);
  const reevaluate = (event) => {
    if (event.target && event.target.matches && event.target.matches("[data-path]")) {
      refreshConditionals(wrapper);
    }
  };
  wrapper.addEventListener("change", reevaluate);
  wrapper.addEventListener("input", reevaluate);

  save.addEventListener("click", async () => {
    if (save.disabled) return;
    const payload = collectSections(options.groups, options.state);
    if (options.beforeSave) {
      const proceed = await options.beforeSave(payload);
      if (!proceed) return;
    }
    setBusy(save, true, t("common.saving"));
    try {
      const result = await saveSections(payload, options.state);
      if (result && result.cancelled) return;
    } catch (error) {
      toastError(error);
    } finally {
      setBusy(save, false);
    }
  });
  return wrapper;
}

/* ------------------------------------------------------------------- brand */
function footerLinksEditor(data) {
  const section = document.createElement("div");
  section.className = "form-section";
  section.innerHTML =
    '<div class="form-section-title">' +
    escapeHtml(t("admin.brand_footer_links")) +
    '</div><div class="form-section-desc">' +
    escapeHtml(t("admin.brand_footer_links_desc")) +
    "</div>";

  const list = document.createElement("div");
  list.className = "link-list-editor";
  section.appendChild(list);
  const add = document.createElement("button");
  add.type = "button";
  add.className = "btn btn-ghost btn-sm mt-2";
  add.textContent = "+ " + t("admin.add_link");
  section.appendChild(add);

  if (!Array.isArray(data.footer_links)) data.footer_links = [];

  const render = () => {
    list.innerHTML = "";
    if (!data.footer_links.length) {
      const empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = t("admin.no_links");
      list.appendChild(empty);
      return;
    }
    data.footer_links.forEach((link, index) => {
      if (!link.label || typeof link.label !== "object") link.label = {};
      if (!link.id) link.id = id("link");
      const row = document.createElement("div");
      row.className = "link-row";

      const labels = document.createElement("div");
      labels.className = "stack";
      getSupported().forEach((locale) => {
        const input = document.createElement("input");
        input.className = "input";
        input.value = link.label[locale] || "";
        input.placeholder = locale;
        input.addEventListener("input", () => {
          link.label[locale] = input.value;
        });
        labels.appendChild(input);
      });

      const type = document.createElement("select");
      type.className = "select";
      [
        ["doc", t("admin.link_builtin")],
        ["external", t("admin.link_external")],
      ].forEach(([value, label]) => {
        const option = document.createElement("option");
        option.value = value;
        option.textContent = label;
        if ((link.type || "external") === value) option.selected = true;
        type.appendChild(option);
      });
      type.addEventListener("change", () => {
        link.type = type.value;
        render();
      });

      const target = document.createElement("div");
      target.className = "stack";
      if (link.type === "doc") {
        const select = document.createElement("select");
        select.className = "select";
        [
          ["terms", t("admin.doc_terms")],
          ["privacy", t("admin.doc_privacy")],
        ].forEach(([value, label]) => {
          const option = document.createElement("option");
          option.value = value;
          option.textContent = label;
          if ((link.doc || "terms") === value) option.selected = true;
          select.appendChild(option);
        });
        select.addEventListener("change", () => {
          link.doc = select.value;
        });
        target.appendChild(select);
      } else {
        const url = document.createElement("input");
        url.className = "input";
        url.placeholder = "https://example.com";
        url.value = link.url || "";
        url.addEventListener("input", () => {
          link.url = url.value;
        });
        target.appendChild(url);
      }
      const newTab = document.createElement("label");
      newTab.className = "checkbox";
      newTab.innerHTML = '<input type="checkbox"><span>' + escapeHtml(t("admin.link_new_tab")) + "</span>";
      const checkbox = newTab.querySelector("input");
      checkbox.checked = Boolean(link.new_tab);
      checkbox.addEventListener("change", () => {
        link.new_tab = checkbox.checked;
      });
      target.appendChild(newTab);

      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "btn btn-ghost btn-sm";
      remove.textContent = t("common.remove");
      remove.addEventListener("click", () => {
        data.footer_links.splice(index, 1);
        render();
      });

      row.appendChild(labels);
      row.appendChild(type);
      row.appendChild(target);
      row.appendChild(remove);
      list.appendChild(row);
    });
  };

  add.addEventListener("click", () => {
    data.footer_links.push({
      id: id("link"),
      label: { en: "", "zh-CN": "" },
      type: "external",
      doc: "",
      url: "",
      new_tab: true,
    });
    render();
  });
  render();
  return section;
}

function legalEditor(data, docKey) {
  if (!data[docKey] || typeof data[docKey] !== "object") data[docKey] = {};
  const page = data[docKey];
  if (!page.title || typeof page.title !== "object") page.title = {};
  if (!page.content || typeof page.content !== "object") page.content = {};
  if (!page.mode) page.mode = "internal";
  if (!page.url) page.url = "";

  const section = document.createElement("div");
  section.className = "form-section";
  const title = document.createElement("div");
  title.className = "form-section-title";
  title.textContent = t(docKey === "terms" ? "admin.terms" : "admin.privacy");
  section.appendChild(title);

  const mode = document.createElement("select");
  mode.className = "select";
  [
    ["internal", t("admin.legal_internal")],
    ["external", t("admin.legal_external")],
  ].forEach(([value, label]) => {
    const option = document.createElement("option");
    option.value = value;
    option.textContent = label;
    if (page.mode === value) option.selected = true;
    mode.appendChild(option);
  });
  const modeField = document.createElement("div");
  modeField.className = "field";
  modeField.innerHTML = "<label>" + escapeHtml(t("admin.legal_mode")) + "</label>";
  modeField.appendChild(mode);
  section.appendChild(modeField);

  const url = document.createElement("input");
  url.className = "input";
  url.placeholder = "https://example.com/terms";
  url.value = page.url || "";
  const urlField = document.createElement("div");
  urlField.className = "field";
  urlField.innerHTML = "<label>" + escapeHtml(t("admin.legal_url")) + "</label>";
  urlField.appendChild(url);
  section.appendChild(urlField);
  const syncMode = () => {
    urlField.classList.toggle("hidden", mode.value !== "external");
  };
  mode.addEventListener("change", () => {
    page.mode = mode.value;
    syncMode();
  });
  url.addEventListener("input", () => {
    page.url = url.value;
  });
  syncMode();

  const titles = document.createElement("div");
  titles.className = "field";
  titles.innerHTML = "<label>" + escapeHtml(t("admin.legal_title")) + "</label>";
  getSupported().forEach((locale) => {
    const row = document.createElement("div");
    row.className = "inline-field";
    row.innerHTML = '<span class="badge" style="min-width:54px;justify-content:center">' + escapeHtml(locale) + "</span>";
    const input = document.createElement("input");
    input.className = "input";
    input.value = page.title[locale] || "";
    input.addEventListener("input", () => {
      page.title[locale] = input.value;
    });
    row.appendChild(input);
    titles.appendChild(row);
  });
  section.appendChild(titles);

  let activeLocale = getSupported().includes(getLocale()) ? getLocale() : getSupported()[0];
  const contentWrap = document.createElement("div");
  contentWrap.className = "field";
  contentWrap.innerHTML = "<label>" + escapeHtml(t("admin.legal_content")) + "</label>";
  const tabs = document.createElement("div");
  tabs.className = "locale-tabs";
  const textarea = document.createElement("textarea");
  textarea.className = "textarea";
  textarea.style.minHeight = "260px";
  const tabButtons = {};
  const syncTextarea = () => {
    textarea.value = page.content[activeLocale] || "";
    Object.entries(tabButtons).forEach(([locale, button]) => {
      button.classList.toggle("is-active", locale === activeLocale);
    });
  };
  getSupported().forEach((locale) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "locale-tab";
    button.textContent = locale;
    button.addEventListener("click", () => {
      page.content[activeLocale] = textarea.value;
      activeLocale = locale;
      syncTextarea();
    });
    tabButtons[locale] = button;
    tabs.appendChild(button);
  });
  textarea.addEventListener("input", () => {
    page.content[activeLocale] = textarea.value;
  });
  syncTextarea();

  const preview = document.createElement("button");
  preview.type = "button";
  preview.className = "btn btn-ghost btn-sm";
  preview.textContent = t("admin.legal_preview");
  preview.addEventListener("click", () => {
    page.content[activeLocale] = textarea.value;
    const html = renderMarkdown(page.content[activeLocale] || "");
    openDialog({ title: page.title[activeLocale] || t("admin.legal_preview"), body: html, bodyClass: "md-body", size: "lg" });
  });
  const toolbar = document.createElement("div");
  toolbar.className = "row gap-1 items-center";
  toolbar.appendChild(tabs);
  toolbar.appendChild(preview);
  contentWrap.appendChild(toolbar);
  contentWrap.appendChild(textarea);
  section.appendChild(contentWrap);

  return section;
}

function loginFeaturesEditor(data) {
  if (!Array.isArray(data.login_features)) data.login_features = [];
  const section = document.createElement("div");
  section.className = "form-section";
  section.innerHTML =
    '<div class="form-section-title">' +
    escapeHtml(t("admin.brand_login_features")) +
    '</div><div class="form-section-desc">' +
    escapeHtml(t("admin.brand_login_features_desc")) +
    "</div>";
  const list = document.createElement("div");
  list.className = "stack";
  section.appendChild(list);
  const add = document.createElement("button");
  add.type = "button";
  add.className = "btn btn-ghost btn-sm mt-2";
  add.textContent = "+ " + t("admin.brand_login_feature_add");
  section.appendChild(add);

  const render = () => {
    list.innerHTML = "";
    if (!data.login_features.length) {
      const empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = t("admin.brand_login_feature_empty");
      list.appendChild(empty);
      return;
    }
    data.login_features.forEach((item, index) => {
      if (!item.text || typeof item.text !== "object") item.text = {};
      if (!item.id) item.id = id("feature");
      const row = document.createElement("div");
      row.className = "link-row";
      const labels = document.createElement("div");
      labels.className = "stack";
      getSupported().forEach((locale) => {
        const input = document.createElement("input");
        input.className = "input";
        input.value = item.text[locale] || "";
        input.placeholder = locale;
        input.addEventListener("input", () => {
          item.text[locale] = input.value;
        });
        labels.appendChild(input);
      });
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "btn btn-ghost btn-sm";
      remove.textContent = t("common.remove");
      remove.addEventListener("click", () => {
        data.login_features.splice(index, 1);
        render();
      });
      row.appendChild(labels);
      row.appendChild(remove);
      list.appendChild(row);
    });
  };
  add.addEventListener("click", () => {
    if (data.login_features.length >= 10) return;
    data.login_features.push({ id: id("feature"), text: { en: "", "zh-CN": "" } });
    render();
  });
  render();
  return section;
}

function brandExtras(data) {
  const fragment = document.createElement("div");
  fragment.appendChild(loginFeaturesEditor(data));
  fragment.appendChild(footerLinksEditor(data));
  fragment.appendChild(legalEditor(data, "terms"));
  fragment.appendChild(legalEditor(data, "privacy"));
  return fragment;
}

export function renderBrandView(root, state) {
  const group = renderFormGroup({
    section: "brand",
    title: "admin.brand_identity",
    desc: "admin.brand_desc",
    data: state.brand,
    fields: [
      textField("brand.name", "admin.brand_name"),
      localizedField("brand.tagline", "admin.brand_tagline"),
      { path: "brand.theme_color", type: "color", label: "admin.brand_theme_color" },
      imageFieldDef("brand.logo", "admin.brand_logo", "/api/admin/branding/logo", {
        hint: "admin.image_hint",
      }),
      imageFieldDef("brand.background_image", "admin.brand_background", "/api/admin/branding/background", {
        hint: "admin.image_hint",
      }),
      textField("brand.footer_text", "admin.brand_footer_text"),
      textareaField("brand.robots_txt", "admin.brand_robots", {
        hint: "admin.brand_robots_hint",
        rows: 6,
        placeholder: "User-agent: *\nDisallow: /admin",
      }),
    ],
    render: brandExtras,
  });
  const storageGroup = renderFormGroup({
    section: "storage",
    title: "admin.brand_storage",
    desc: "admin.brand_storage_desc",
    data: state.storage || {},
    fields: [
      selectField("storage.image_mode", "admin.brand_storage_mode", [
        { value: "database", labelKey: "admin.brand_storage_db" },
        { value: "filesystem", labelKey: "admin.brand_storage_fs" },
      ], { hint: "admin.brand_storage_hint" }),
    ],
  });
  renderSettingsPage(root, {
    title: "admin.brand_title",
    desc: "admin.brand_desc",
    groups: [group, storageGroup],
    state,
    saveLabel: "admin.save_brand",
  });
}

/* ------------------------------------------------------------------- email */
function domainsEditor(data) {
  const wrapper = document.createElement("div");
  wrapper.className = "field";
  wrapper.innerHTML =
    "<label>" +
    escapeHtml(t("admin.em_domains")) +
    '</label><span class="hint">' +
    escapeHtml(t("admin.em_domains_hint")) +
    "</span>";
  const textarea = document.createElement("textarea");
  textarea.className = "textarea";
  textarea.style.minHeight = "90px";
  textarea.value = (data.domains || []).join("\n");
  textarea.addEventListener("input", () => {
    data.domains = textarea.value
      .split(/\n|,/)
      .map((item) => item.trim())
      .filter(Boolean);
  });
  wrapper.appendChild(textarea);
  return wrapper;
}

const PLACEHOLDERS = {
  code: [
    ["brand_name", "admin.ph_brand_name"],
    ["code", "admin.ph_code"],
    ["expires_minutes", "admin.ph_expires"],
    ["email", "admin.ph_email"],
    ["username", "admin.ph_username"],
    ["site_url", "admin.ph_site"],
    ["year", "admin.ph_year"],
  ],
  alert: [
    ["brand_name", "admin.ph_brand_name"],
    ["username", "admin.ph_username"],
    ["email", "admin.ph_email"],
    ["ip", "admin.ph_ip"],
    ["location", "admin.ph_location"],
    ["device", "admin.ph_device"],
    ["time", "admin.ph_time"],
    ["site_url", "admin.ph_site"],
    ["year", "admin.ph_year"],
  ],
  security: [
    ["brand_name", "admin.ph_brand_name"],
    ["username", "admin.ph_username"],
    ["action", "admin.ph_action"],
    ["note", "admin.ph_note"],
    ["time", "admin.ph_time"],
    ["ip", "admin.ph_ip"],
    ["device", "admin.ph_device"],
    ["site_url", "admin.ph_site"],
    ["year", "admin.ph_year"],
  ],
  export: [
    ["brand_name", "admin.ph_brand_name"],
    ["username", "admin.ph_username"],
    ["email", "admin.ph_email"],
    ["filename", "admin.ph_filename"],
    ["size", "admin.ph_size"],
    ["site_url", "admin.ph_site"],
    ["year", "admin.ph_year"],
  ],
};

function placeholderList(kind) {
  const list = document.createElement("div");
  list.className = "placeholder-list";
  (PLACEHOLDERS[kind] || []).forEach(([token, labelKey]) => {
    const row = document.createElement("div");
    row.className = "placeholder-row";
    const code = document.createElement("code");
    code.textContent = "{" + token + "}";
    const text = document.createElement("span");
    text.textContent = t(labelKey);
    row.appendChild(code);
    row.appendChild(text);
    list.appendChild(row);
  });
  return list;
}

function templateCards(data, key, kind) {
  if (!data[key] || typeof data[key] !== "object") data[key] = {};
  const source = data[key];
  const fragment = document.createDocumentFragment();
  getSupported().forEach((locale) => {
    if (!source[locale] || typeof source[locale] !== "object") {
      source[locale] = { subject: "", html: "", text: "" };
    }
    const template = source[locale];
    const card = document.createElement("div");
    card.className = "card";
    card.style.boxShadow = "none";
    const head = document.createElement("div");
    head.className = "row-between mb-2";
    head.innerHTML = "<strong>" + escapeHtml(locale) + "</strong>";
    const preview = document.createElement("button");
    preview.type = "button";
    preview.className = "btn btn-ghost btn-sm";
    preview.textContent = t("admin.em_preview");
    preview.addEventListener("click", async () => {
      try {
        const result = await api.get(
          "/api/admin/email/preview?locale=" +
            encodeURIComponent(locale) +
            "&kind=" +
            encodeURIComponent(kind)
        );
        const body = document.createElement("div");
        const subject = document.createElement("div");
        subject.className = "metric-line";
        subject.innerHTML =
          "<span>" +
          escapeHtml(t("admin.em_subject")) +
          "</span><span>" +
          escapeHtml(result.subject) +
          "</span>";
        const frame = document.createElement("iframe");
        frame.setAttribute("sandbox", "");
        frame.style.width = "100%";
        frame.style.height = "55vh";
        frame.style.border = "1px solid var(--border)";
        frame.style.borderRadius = "10px";
        frame.srcdoc = result.html || "";
        body.appendChild(subject);
        body.appendChild(frame);
        openDialog({ title: t("admin.em_preview") + " · " + locale, body, size: "lg" });
      } catch (error) {
        toastError(error);
      }
    });
    head.appendChild(preview);
    card.appendChild(head);

    const subjectInput = document.createElement("input");
    subjectInput.className = "input mb-2";
    subjectInput.value = template.subject || "";
    subjectInput.placeholder = "{brand_name}";
    subjectInput.addEventListener("input", () => {
      template.subject = subjectInput.value;
    });
    card.appendChild(subjectInput);

    const htmlLabel = document.createElement("div");
    htmlLabel.className = "field-label mb-1";
    htmlLabel.textContent = t("admin.em_html");
    card.appendChild(htmlLabel);
    const htmlArea = document.createElement("textarea");
    htmlArea.className = "textarea";
    htmlArea.style.minHeight = "180px";
    htmlArea.value = template.html || "";
    htmlArea.addEventListener("input", () => {
      template.html = htmlArea.value;
    });
    card.appendChild(htmlArea);

    const textLabel = document.createElement("div");
    textLabel.className = "field-label mt-2 mb-1";
    textLabel.textContent = t("admin.em_text");
    card.appendChild(textLabel);
    const textArea = document.createElement("textarea");
    textArea.className = "textarea";
    textArea.style.minHeight = "90px";
    textArea.value = template.text || "";
    textArea.addEventListener("input", () => {
      template.text = textArea.value;
    });
    card.appendChild(textArea);
    fragment.appendChild(card);
  });
  return fragment;
}

function templateBlock(titleKey, descKey, kind, data, key) {
  const block = document.createElement("div");
  block.className = "template-block";
  const head = document.createElement("div");
  head.className = "template-block-head";
  head.innerHTML =
    '<div><div class="template-block-title">' +
    escapeHtml(t(titleKey)) +
    '</div><div class="template-block-desc">' +
    escapeHtml(t(descKey)) +
    "</div></div>";
  block.appendChild(head);
  block.appendChild(placeholderList(kind));
  block.appendChild(templateCards(data, key, kind));
  return block;
}

function templatesEditor(data) {
  if (!data.templates || typeof data.templates !== "object") data.templates = {};
  if (!data.alert_templates || typeof data.alert_templates !== "object") data.alert_templates = {};
  if (!data.security_templates || typeof data.security_templates !== "object") {
    data.security_templates = {};
  }
  if (!data.export_templates || typeof data.export_templates !== "object") {
    data.export_templates = {};
  }
  const section = document.createElement("div");
  section.className = "form-section";
  section.innerHTML =
    '<div class="form-section-title">' +
    escapeHtml(t("admin.em_templates")) +
    '</div><div class="form-section-desc">' +
    escapeHtml(t("admin.em_template_hint")) +
    "</div>";
  section.appendChild(
    templateBlock("admin.em_tpl_code", "admin.em_tpl_code_desc", "code", data, "templates")
  );
  section.appendChild(
    templateBlock("admin.em_tpl_alert", "admin.em_tpl_alert_desc", "alert", data, "alert_templates")
  );
  section.appendChild(
    templateBlock(
      "admin.em_tpl_security",
      "admin.em_tpl_security_desc",
      "security",
      data,
      "security_templates"
    )
  );
  section.appendChild(
    templateBlock(
      "admin.em_tpl_export",
      "admin.em_tpl_export_desc",
      "export",
      data,
      "export_templates"
    )
  );
  return section;
}

function emailTestEditor() {
  const section = document.createElement("div");
  section.className = "form-section";
  section.innerHTML =
    '<div class="form-section-title">' +
    escapeHtml(t("admin.em_test")) +
    '</div><div class="form-section-desc">' +
    escapeHtml(t("admin.em_test_desc")) +
    "</div>";
  const row = document.createElement("div");
  row.className = "row gap-1";
  const email = document.createElement("input");
  email.className = "input";
  email.type = "email";
  email.placeholder = "you@example.com";
  email.style.flex = "1 1 220px";
  const kind = document.createElement("select");
  kind.className = "select";
  kind.style.width = "180px";
  [
    { value: "code", labelKey: "admin.em_tpl_code" },
    { value: "alert", labelKey: "admin.em_tpl_alert" },
    { value: "security", labelKey: "admin.em_tpl_security" },
    { value: "export", labelKey: "admin.em_tpl_export" },
  ].forEach((item) => {
    const option = document.createElement("option");
    option.value = item.value;
    option.textContent = t(item.labelKey);
    kind.appendChild(option);
  });
  const locale = document.createElement("select");
  locale.className = "select";
  locale.style.width = "140px";
  getSupported().forEach((item) => {
    const option = document.createElement("option");
    option.value = item;
    option.textContent = item;
    locale.appendChild(option);
  });
  const send = document.createElement("button");
  send.type = "button";
  send.className = "btn btn-ghost";
  send.textContent = t("admin.em_send_test");
  send.addEventListener("click", async () => {
    if (!email.value.trim()) {
      toast(t("errors.validation_failed"), "error");
      return;
    }
    setBusy(send, true, t("common.loading"));
    try {
      await api.post("/api/admin/email/test", {
        to: email.value.trim(),
        locale: locale.value,
        kind: kind.value,
      });
      toast(t("admin.em_test_sent"), "success");
    } catch (error) {
      toastError(error);
    } finally {
      setBusy(send, false);
    }
  });
  row.appendChild(email);
  row.appendChild(kind);
  row.appendChild(locale);
  row.appendChild(send);
  section.appendChild(row);
  return section;
}

export function renderEmailView(root, state) {
  const data = state.email;
  const smtpOnly = { path: "mode", equals: ["smtp"] };
  const resendOnly = { path: "mode", equals: ["resend"] };
  const consoleOnly = { path: "mode", equals: ["console"] };
  const group = renderFormGroup({
    section: "email",
    title: "admin.em_title",
    desc: "admin.em_desc",
    data,
    fields: [
      switchField("email.enabled", "admin.em_enabled", { hint: "admin.em_enable_hint" }),
      switchField("email.login_code", "admin.em_login_code", { hint: "admin.em_login_code_hint" }),
      switchField("email.login_alert", "admin.em_alert_enabled", { hint: "admin.em_alert_hint" }),
      switchField("email.security_alert", "admin.em_security_alert", {
        hint: "admin.em_security_alert_hint",
      }),
      selectField("email.mode", "admin.em_mode", [
        { value: "smtp", labelKey: "admin.em_smtp" },
        { value: "resend", labelKey: "admin.em_resend" },
        { value: "console", labelKey: "admin.em_console" },
      ]),
      { type: "heading", label: "admin.em_console", hint: "admin.em_console_hint", showWhen: consoleOnly },
      textField("email.from_name", "admin.em_from_name"),
      textField("email.from_address", "admin.em_from_address"),
      textField("email.reply_to", "admin.em_reply_to"),
      numberField("email.code_ttl_minutes", "admin.em_ttl", { min: 1, max: 120 }),
      numberField("email.max_attempts", "admin.em_attempts", { min: 1, max: 20 }),
      numberField("email.resend_interval", "admin.em_interval", { min: 0, max: 3600 }),
      { type: "heading", label: "admin.em_smtp", hint: "admin.em_smtp_section_hint", showWhen: smtpOnly },
      textField("email.smtp.host", "admin.em_smtp_host", { showWhen: smtpOnly }),
      numberField("email.smtp.port", "admin.em_smtp_port", { min: 1, max: 65535, showWhen: smtpOnly }),
      textField("email.smtp.username", "admin.em_smtp_user", { showWhen: smtpOnly }),
      { path: "email.smtp.password", type: "password", label: "admin.em_smtp_pass", showWhen: smtpOnly },
      selectField("email.smtp.security", "admin.em_smtp_security", [
        { value: "ssl", label: "SSL/TLS" },
        { value: "starttls", label: "STARTTLS" },
        { value: "none", labelKey: "common.none" },
      ], { showWhen: smtpOnly }),
      numberField("email.smtp.timeout", "admin.em_smtp_timeout", { min: 3, max: 120, showWhen: smtpOnly }),
      { type: "heading", label: "admin.em_resend", showWhen: resendOnly },
      { path: "email.resend.api_key", type: "password", label: "admin.em_resend_key", showWhen: resendOnly },
      textField("email.resend.endpoint", "admin.em_resend_endpoint", { showWhen: resendOnly }),
      // Keep the policy selector next to its domain list: the editor is
      // appended by render() directly below these fields.
      { type: "heading", label: "admin.em_domain_section", hint: "admin.em_domain_section_hint" },
      selectField("email.domain_mode", "admin.em_domain_mode", [
        { value: "none", labelKey: "admin.em_domain_none" },
        { value: "whitelist", labelKey: "admin.em_domain_whitelist" },
        { value: "blacklist", labelKey: "admin.em_domain_blacklist" },
      ]),
    ],
    render(d) {
      const fragment = document.createElement("div");
      const domains = document.createElement("div");
      domains.dataset.showPath = "domain_mode";
      domains.dataset.showValue = "whitelist|blacklist";
      domains.appendChild(domainsEditor(d));
      fragment.appendChild(domains);
      fragment.appendChild(templatesEditor(d));
      fragment.appendChild(emailTestEditor());
      return fragment;
    },
  });
  renderSettingsPage(root, {
    title: "admin.em_title",
    desc: "admin.em_desc",
    groups: [group],
    state,
    saveLabel: "common.save",
  });
}

/* ----------------------------------------------------------------- captcha */
export function renderCaptchaView(root, state) {
  const capOnly = { path: "provider", equals: ["cap"] };
  const turnstileOnly = { path: "provider", equals: ["turnstile"] };
  const anyProvider = { path: "provider", equals: ["cap", "turnstile"] };
  const group = renderFormGroup({
    section: "captcha",
    title: "admin.cap_title",
    desc: "admin.cap_desc",
    data: state.captcha,
    fields: [
      selectField("captcha.provider", "admin.cap_provider", [
        { value: "none", labelKey: "admin.cap_none" },
        { value: "cap", labelKey: "admin.cap_cap" },
        { value: "turnstile", labelKey: "admin.cap_turnstile" },
      ]),
      { type: "heading", label: "admin.cap_cap", hint: "admin.cap_cap_hint", showWhen: capOnly },
      textField("captcha.cap.endpoint", "admin.cap_endpoint", {
        hint: "admin.cap_endpoint_hint",
        showWhen: capOnly,
      }),
      textField("captcha.cap.site_key", "admin.cap_site_key", { showWhen: capOnly }),
      { path: "captcha.cap.secret_key", type: "password", label: "admin.cap_secret", showWhen: capOnly },
      { type: "heading", label: "admin.cap_turnstile", hint: "admin.cap_turnstile_hint", showWhen: turnstileOnly },
      textField("captcha.turnstile.site_key", "admin.cap_turnstile_site", { showWhen: turnstileOnly }),
      {
        path: "captcha.turnstile.secret_key",
        type: "password",
        label: "admin.cap_turnstile_secret",
        showWhen: turnstileOnly,
      },
      { type: "heading", label: "admin.cap_scenarios", hint: "admin.cap_js_hint", showWhen: anyProvider },
      switchField("captcha.scenarios.login", "admin.cap_login", { showWhen: anyProvider }),
      switchField("captcha.scenarios.register", "admin.cap_register", { showWhen: anyProvider }),
      switchField("captcha.scenarios.email_code", "admin.cap_email_code", { showWhen: anyProvider }),
      switchField("captcha.scenarios.sensitive", "admin.cap_sensitive", {
        hint: "admin.cap_sensitive_hint",
        showWhen: anyProvider,
      }),
    ],
  });
  renderSettingsPage(root, {
    title: "admin.cap_title",
    desc: "admin.cap_desc",
    groups: [group],
    state,
  });
}

/* --------------------------------------------------------------------- mcp */
function randomMcpToken() {
  const bytes = new Uint8Array(32);
  window.crypto.getRandomValues(bytes);
  let binary = "";
  bytes.forEach((value) => {
    binary += String.fromCharCode(value);
  });
  return window
    .btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

const MCP_TOOL_NAMES = [
  "system_status",
  "list_audit_logs",
  "get_settings",
  "update_settings",
  "list_upstreams",
  "create_upstream",
  "update_upstream",
  "set_upstream_enabled",
  "delete_upstream",
  "list_clients",
  "create_client",
  "update_client",
  "delete_client",
  "list_users",
];

export function renderMcpView(root, state) {
  if (!state.mcp || typeof state.mcp !== "object") {
    state.mcp = { enabled: false, tool_prefix: false };
  }
  const data = state.mcp;
  const group = renderFormGroup({
    section: "mcp",
    title: "admin.mcp_title",
    desc: "admin.mcp_desc",
    data,
    fields: [
      switchField("mcp.enabled", "admin.mcp_enabled", { hint: "admin.mcp_enabled_hint" }),
      switchField("mcp.tool_prefix", "admin.mcp_prefix", {
        hint: "admin.mcp_prefix_hint",
      }),
    ],
  });

  const endpoint = document.createElement("div");
  endpoint.className = "mcp-block";
  const endpointLabel = document.createElement("div");
  endpointLabel.className = "field-label mb-1";
  endpointLabel.textContent = t("admin.mcp_endpoint");
  const endpointCode = document.createElement("div");
  endpointCode.className = "mcp-endpoint";
  const code = document.createElement("code");
  code.textContent = window.location.origin + "/mcp";
  endpointCode.appendChild(code);
  const endpointHint = document.createElement("span");
  endpointHint.className = "hint";
  endpointHint.textContent = t("admin.mcp_endpoint_hint");
  endpoint.appendChild(endpointLabel);
  endpoint.appendChild(endpointCode);
  endpoint.appendChild(endpointHint);
  group.appendChild(endpoint);

  const tools = document.createElement("div");
  tools.className = "mcp-block";
  tools.innerHTML =
    '<div class="field-label mb-1">' +
    escapeHtml(t("admin.mcp_tools")) +
    '</div><div class="hint mb-1">' +
    escapeHtml(t("admin.mcp_tools_hint")) +
    '</div><div class="mcp-tools">' +
    MCP_TOOL_NAMES.map((name) => "<code>" + escapeHtml(name) + "</code>").join("") +
    "</div>";
  group.appendChild(tools);

  renderSettingsPage(root, {
    title: "admin.mcp_page_title",
    desc: "admin.mcp_page_desc",
    groups: [group],
    state,
    saveLabel: "common.save",
  });
  root.appendChild(mcpTokensCard());
}

function showMcpSecret(token) {
  const body = document.createElement("div");
  const note = document.createElement("p");
  note.className = "muted small";
  note.textContent = t("admin.mcp_token_once");
  body.appendChild(note);
  const code = document.createElement("div");
  code.className = "mcp-endpoint";
  code.innerHTML = "<code></code>";
  code.querySelector("code").textContent = token;
  body.appendChild(code);
  const copy = document.createElement("button");
  copy.type = "button";
  copy.className = "btn btn-ghost btn-sm mt-2";
  copy.textContent = t("common.copy");
  copy.addEventListener("click", () => copyText(token));
  body.appendChild(copy);
  const close = document.createElement("button");
  close.type = "button";
  close.className = "btn";
  close.textContent = t("common.close");
  const dlg = openDialog({
    title: t("admin.mcp_token_created"),
    body,
    footer: [close],
    closable: true,
  });
  close.addEventListener("click", () => dlg.close());
}

function mcpTokenDialog(entry, onDone) {
  const editing = Boolean(entry && entry.id);
  const model = editing
    ? {
        ...entry,
        expires_in_days: entry.expires_at
          ? Math.max(0, Math.ceil((entry.expires_at - Date.now() / 1000) / 86400))
          : 0,
      }
    : { note: "", access: "limited", expires_in_days: 0 };
  const body = document.createElement("div");
  const noteField = document.createElement("div");
  noteField.className = "field";
  noteField.innerHTML = "<label>" + escapeHtml(t("admin.mcp_note")) + "</label>";
  const note = document.createElement("input");
  note.className = "input";
  note.placeholder = t("admin.mcp_note_placeholder");
  note.value = model.note || "";
  noteField.appendChild(note);
  body.appendChild(noteField);

  const accessField = document.createElement("div");
  accessField.className = "field";
  accessField.innerHTML = "<label>" + escapeHtml(t("admin.mcp_access")) + "</label>";
  const access = document.createElement("select");
  access.className = "select";
  [
    ["readonly", "admin.mcp_access_readonly"],
    ["limited", "admin.mcp_access_limited"],
    ["full", "admin.mcp_access_full"],
  ].forEach(([value, labelKey]) => {
    const option = document.createElement("option");
    option.value = value;
    option.textContent = t(labelKey);
    if ((model.access || "readonly") === value) option.selected = true;
    access.appendChild(option);
  });
  accessField.appendChild(access);
  body.appendChild(accessField);

  const daysField = document.createElement("div");
  daysField.className = "field";
  daysField.innerHTML =
    "<label>" +
    escapeHtml(t("admin.mcp_expires_days")) +
    '</label><span class="hint">' +
    escapeHtml(t("admin.mcp_expires_hint")) +
    "</span>";
  const days = document.createElement("input");
  days.className = "input";
  days.type = "number";
  days.min = "0";
  days.max = "3650";
  days.value = String(model.expires_in_days || 0);
  daysField.appendChild(days);
  body.appendChild(daysField);

  if (editing && model.expires_at) {
    const current = document.createElement("div");
    current.className = "hint";
    current.textContent = t("admin.mcp_expires_current", { date: formatDate(model.expires_at) });
    daysField.appendChild(current);
  }

  const passwordField = document.createElement("div");
  passwordField.className = "field";
  passwordField.innerHTML =
    "<label>" +
    escapeHtml(t("admin.confirm_password")) +
    '</label><span class="hint">' +
    escapeHtml(t("admin.confirm_password_hint")) +
    "</span>";
  const passwordInput = document.createElement("input");
  passwordInput.className = "input";
  passwordInput.type = "password";
  passwordInput.autocomplete = "current-password";
  passwordField.appendChild(passwordInput);
  body.appendChild(passwordField);

  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.className = "btn btn-ghost";
  cancel.textContent = t("common.cancel");
  const save = document.createElement("button");
  save.type = "button";
  save.className = "btn";
  save.textContent = editing ? t("common.save") : t("admin.mcp_token_create");
  const dlg = openDialog({
    title: editing ? t("admin.mcp_token_edit") : t("admin.mcp_token_create"),
    body,
    footer: [cancel, save],
  });
  cancel.addEventListener("click", () => dlg.close());
  save.addEventListener("click", async () => {
    if (save.disabled) return;
    if (passwordInput && !passwordInput.value) {
      toast(t("errors.current_password_invalid"), "error");
      passwordInput.focus();
      return;
    }
    setBusy(save, true, t("common.loading"));
    try {
      const payload = {
        note: note.value.trim(),
        access: access.value,
        expires_in_days: Math.max(0, Math.min(3650, Number(days.value) || 0)),
      };
      let result;
      if (editing) {
        result = await api.put(
          "/api/admin/mcp/tokens/" + encodeURIComponent(entry.id),
          { ...payload, password: passwordInput.value }
        );
        toast(t("common.success"), "success");
      } else {
        const captcha = await sensitiveCaptchaToken();
        result = await api.post(
          "/api/admin/mcp/tokens",
          { ...payload, password: passwordInput.value },
          captcha ? { headers: { "X-Captcha-Token": captcha } } : undefined
        );
        showMcpSecret(result.token);
      }
      dlg.close();
      onDone();
    } catch (error) {
      toastError(error);
    } finally {
      setBusy(save, false);
    }
  });
}

function mcpTokensCard() {
  const card = document.createElement("div");
  card.className = "card";
  const header = document.createElement("div");
  header.className = "card-header";
  header.innerHTML =
    "<div><h2>" +
    escapeHtml(t("admin.mcp_tokens")) +
    '</h2><div class="card-desc">' +
    escapeHtml(t("admin.mcp_tokens_desc")) +
    "</div></div>";
  const create = document.createElement("button");
  create.type = "button";
  create.className = "btn btn-sm";
  create.textContent = t("admin.mcp_token_create");
  const actions = document.createElement("div");
  actions.className = "card-actions";
  actions.appendChild(create);
  header.appendChild(actions);
  card.appendChild(header);

  const body = document.createElement("div");
  card.appendChild(body);

  const load = async () => {
    body.innerHTML = '<div class="empty">' + escapeHtml(t("common.loading")) + "</div>";
    let tokens = [];
    try {
      const result = await api.get("/api/admin/mcp/tokens");
      tokens = result.tokens || [];
    } catch (error) {
      body.innerHTML =
        '<div class="empty">' + escapeHtml(errorText(error.code, error.serverMessage, error.params)) + "</div>";
      return;
    }
    if (!tokens.length) {
      body.innerHTML = '<div class="empty">' + escapeHtml(t("admin.mcp_tokens_empty")) + "</div>";
      return;
    }
    const wrap = document.createElement("div");
    wrap.className = "table-wrap";
    const table = document.createElement("table");
    table.className = "data";
    table.innerHTML =
      "<thead><tr><th>" +
      escapeHtml(t("admin.mcp_note")) +
      "</th><th>" +
      escapeHtml(t("admin.mcp_access")) +
      "</th><th>" +
      escapeHtml(t("admin.mcp_token_hint")) +
      "</th><th>" +
      escapeHtml(t("admin.mcp_created")) +
      "</th><th>" +
      escapeHtml(t("admin.mcp_expires")) +
      "</th><th>" +
      escapeHtml(t("admin.mcp_last_used")) +
      "</th><th></th></tr></thead><tbody></tbody>";
    const tbody = table.querySelector("tbody");
    tokens.forEach((entry) => {
      const row = document.createElement("tr");
      const status = entry.expired
        ? ' <span class="badge badge-warning">' + escapeHtml(t("admin.mcp_expired")) + "</span>"
        : "";
      row.innerHTML =
        "<td>" +
        escapeHtml(entry.note || "—") +
        "</td><td><code>" +
        escapeHtml(entry.access) +
        "</code></td><td><code>…" +
        escapeHtml(entry.hint || "") +
        "</code>" +
        status +
        "</td><td>" +
        (entry.created_at ? formatDate(entry.created_at) : "—") +
        "</td><td>" +
        (entry.expires_at ? formatDate(entry.expires_at) : escapeHtml(t("admin.mcp_never"))) +
        "</td><td>" +
        (entry.last_used_at ? formatDate(entry.last_used_at) : "—") +
        "</td>";
      const cell = document.createElement("td");
      cell.className = "actions";
      const edit = document.createElement("button");
      edit.type = "button";
      edit.className = "btn btn-ghost btn-sm";
      edit.textContent = t("common.edit");
      edit.addEventListener("click", () => mcpTokenDialog(entry, load));
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "btn btn-danger-ghost btn-sm";
      remove.textContent = t("common.delete");
      remove.addEventListener("click", async () => {
        const password = await passwordPrompt({
          title: t("admin.mcp_token_delete"),
          message: t("admin.mcp_token_delete_confirm"),
          confirmText: t("common.delete"),
        });
        if (!password) return;
        try {
          await api.del("/api/admin/mcp/tokens/" + encodeURIComponent(entry.id), {
            json: { password },
          });
          toast(t("common.success"), "success");
          load();
        } catch (error) {
          toastError(error);
        }
      });
      cell.appendChild(edit);
      cell.appendChild(remove);
      row.appendChild(cell);
      tbody.appendChild(row);
    });
    wrap.appendChild(table);
    body.innerHTML = "";
    body.appendChild(wrap);
  };

  create.addEventListener("click", () => mcpTokenDialog(null, load));
  load();
  return card;
}

/* ---------------------------------------------------------------- security */
function trustedProxiesEditor(data) {
  if (!data.ip || typeof data.ip !== "object") data.ip = {};
  const wrapper = document.createElement("div");
  wrapper.className = "field";
  wrapper.innerHTML =
    "<label>" +
    escapeHtml(t("admin.sec_trusted")) +
    '</label><span class="hint">CIDR</span>';
  const textarea = document.createElement("textarea");
  textarea.className = "textarea";
  textarea.style.minHeight = "80px";
  textarea.value = (data.ip.trusted_proxies || []).join("\n");
  textarea.addEventListener("input", () => {
    data.ip.trusted_proxies = textarea.value
      .split(/\n|,/)
      .map((item) => item.trim())
      .filter(Boolean);
  });
  wrapper.appendChild(textarea);
  return wrapper;
}

function cspEditor(data) {
  if (!Array.isArray(data.csp_extra)) data.csp_extra = [];
  const wrapper = document.createElement("div");
  wrapper.className = "field";
  wrapper.innerHTML =
    "<label>" +
    escapeHtml(t("admin.sec_csp_extra")) +
    '</label><span class="hint">' +
    escapeHtml(t("admin.sec_csp_extra_hint")) +
    "</span>";
  const textarea = document.createElement("textarea");
  textarea.className = "textarea";
  textarea.style.minHeight = "90px";
  textarea.placeholder = "https://cdn.example.com\nhttps://analytics.example.com";
  textarea.value = data.csp_extra.join("\n");
  textarea.addEventListener("input", () => {
    data.csp_extra = textarea.value
      .split(/\n|,/)
      .map((item) => item.trim())
      .filter(Boolean);
  });
  wrapper.appendChild(textarea);
  return wrapper;
}

function adminPasswordCard() {
  const card = document.createElement("div");
  card.className = "card";
  card.innerHTML =
    '<div class="card-header"><div><h2>' +
    escapeHtml(t("admin.sec_admin_password")) +
    '</h2><div class="card-desc">' +
    escapeHtml(t("admin.sec_admin_password")) +
    "</div></div></div>";
  const form = document.createElement("form");
  form.className = "grid-2";
  const current = document.createElement("div");
  current.className = "field";
  current.innerHTML = "<label>" + escapeHtml(t("admin.sec_current")) + "</label>";
  const currentInput = document.createElement("input");
  currentInput.className = "input";
  currentInput.type = "password";
  currentInput.autocomplete = "current-password";
  current.appendChild(currentInput);
  const next = document.createElement("div");
  next.className = "field";
  next.innerHTML = "<label>" + escapeHtml(t("admin.sec_new")) + "</label>";
  const nextInput = document.createElement("input");
  nextInput.className = "input";
  nextInput.type = "password";
  nextInput.autocomplete = "new-password";
  next.appendChild(nextInput);
  form.appendChild(current);
  form.appendChild(next);
  const actions = document.createElement("div");
  actions.className = "row-end";
  actions.style.gridColumn = "1 / -1";
  const submit = document.createElement("button");
  submit.type = "submit";
  submit.className = "btn";
  submit.textContent = t("admin.sec_change_password");
  actions.appendChild(submit);
  form.appendChild(actions);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    setBusy(submit, true, t("common.saving"));
    try {
      await api.post("/api/admin/password", {
        current: currentInput.value,
        new: nextInput.value,
      });
      currentInput.value = "";
      nextInput.value = "";
      toast(t("admin.sec_admin_pw_changed"), "success", 5000);
    } catch (error) {
      toastError(error);
    } finally {
      setBusy(submit, false);
    }
  });
  card.appendChild(form);
  return card;
}

let adminTotpState = { enabled: false, confirmed_at: 0 };
let adminTotpBinding = null;

function adminTotpPrompt(options) {
  return new Promise((resolve) => {
    let settled = false;
    let passwordInput = null;
    let codeInput = null;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
      dlg.close();
    };
    const body = document.createElement("div");
    if (options.message) {
      const note = document.createElement("p");
      note.className = "muted small";
      note.textContent = options.message;
      body.appendChild(note);
    }
    if (options.password) {
      const field = document.createElement("div");
      field.className = "field mt-2";
      const label = document.createElement("label");
      label.textContent = t("admin.sec_current");
      passwordInput = document.createElement("input");
      passwordInput.className = "input";
      passwordInput.type = "password";
      passwordInput.autocomplete = "current-password";
      field.appendChild(label);
      field.appendChild(passwordInput);
      body.appendChild(field);
    }
    if (options.code) {
      const field = document.createElement("div");
      field.className = "field mt-2";
      const label = document.createElement("label");
      label.textContent = t("console.totp_code");
      codeInput = document.createElement("input");
      codeInput.className = "input totp-code-input";
      codeInput.type = "text";
      codeInput.inputMode = "numeric";
      codeInput.autocomplete = "one-time-code";
      codeInput.maxLength = 6;
      field.appendChild(label);
      field.appendChild(codeInput);
      body.appendChild(field);
    }
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "btn btn-ghost";
    cancel.textContent = t("common.cancel");
    cancel.addEventListener("click", () => finish(null));
    const confirm = document.createElement("button");
    confirm.type = "button";
    confirm.className = "btn" + (options.danger ? " btn-danger" : "");
    confirm.textContent = options.confirmText || t("common.confirm");
    confirm.addEventListener("click", () => {
      const password = passwordInput ? passwordInput.value : "";
      const code = codeInput ? codeInput.value.trim() : "";
      if (passwordInput && !password) {
        passwordInput.focus();
        return;
      }
      if (codeInput && code.length < 6) {
        codeInput.focus();
        return;
      }
      finish({ password, code });
    });
    const dlg = openDialog({
      title: options.title,
      body,
      footer: [cancel, confirm],
      onClose: () => finish(null),
    });
  });
}

function renderAdminTotp() {
  const body = qs("#admin-totp-body");
  const badge = qs("#admin-totp-state");
  if (!body || !badge) return;
  const enabled = Boolean(adminTotpState.enabled);
  badge.className = "badge " + (adminTotpBinding ? "badge-info" : enabled ? "badge-success" : "badge-warning");
  badge.textContent = adminTotpBinding
    ? t("console.totp_pending")
    : enabled
      ? t("console.totp_on")
      : t("console.totp_off");
  body.innerHTML = "";

  if (adminTotpBinding) {
    const layout = document.createElement("div");
    layout.className = "totp-layout";
    const qrBox = document.createElement("div");
    qrBox.className = "totp-qr";
    if (typeof window.qrcode === "function") {
      try {
        const qr = window.qrcode(0, "M");
        qr.addData(adminTotpBinding.otpauth);
        qr.make();
        qrBox.innerHTML = qr.createSvgTag({ cellSize: 4, margin: 2, scalable: true });
      } catch (error) {
        qrBox.textContent = t("console.totp_qr_failed");
      }
    } else {
      qrBox.textContent = t("console.totp_qr_failed");
    }
    const side = document.createElement("div");
    const steps = document.createElement("ol");
    steps.className = "totp-steps";
    [t("console.totp_step_1"), t("console.totp_step_2"), t("console.totp_step_3")].forEach((text) => {
      const item = document.createElement("li");
      item.textContent = text;
      steps.appendChild(item);
    });
    side.appendChild(steps);
    const secretLabel = document.createElement("div");
    secretLabel.className = "field-label mb-1";
    secretLabel.textContent = t("console.totp_manual");
    side.appendChild(secretLabel);
    const secretRow = document.createElement("div");
    secretRow.className = "totp-secret mb-2";
    const secretCode = document.createElement("code");
    secretCode.textContent = adminTotpBinding.secret;
    secretRow.appendChild(secretCode);
    side.appendChild(secretRow);

    const field = document.createElement("div");
    field.className = "field";
    const label = document.createElement("label");
    label.textContent = t("console.totp_code");
    const codeInput = document.createElement("input");
    codeInput.className = "input totp-code-input";
    codeInput.id = "admin-totp-code";
    codeInput.type = "text";
    codeInput.inputMode = "numeric";
    codeInput.maxLength = 6;
    codeInput.placeholder = "000000";
    field.appendChild(label);
    field.appendChild(codeInput);
    side.appendChild(field);

    const actions = document.createElement("div");
    actions.className = "row gap-1";
    const confirm = document.createElement("button");
    confirm.type = "button";
    confirm.className = "btn";
    confirm.textContent = t("console.totp_confirm");
    confirm.addEventListener("click", async () => {
      const code = codeInput.value.trim();
      if (code.length < 6) {
        codeInput.focus();
        return;
      }
      setBusy(confirm, true, t("common.loading"));
      try {
        const result = await api.post("/api/admin/totp/confirm", { code });
        adminTotpBinding = null;
        toast(t("console.totp_enabled_toast"), "success");
        await loadAdminTotp();
        if (result && Array.isArray(result.recovery_codes)) {
          await showRecoveryCodes(result.recovery_codes);
        }
      } catch (error) {
        toastError(error);
        setBusy(confirm, false);
      }
    });
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "btn btn-ghost";
    cancel.textContent = t("common.cancel");
    cancel.addEventListener("click", () => {
      adminTotpBinding = null;
      renderAdminTotp();
    });
    actions.appendChild(confirm);
    actions.appendChild(cancel);
    side.appendChild(actions);
    layout.appendChild(qrBox);
    layout.appendChild(side);
    body.appendChild(layout);
    return;
  }

  const description = document.createElement("p");
  description.className = "muted small";
  description.textContent = enabled
    ? t("console.totp_enabled_desc")
    : t("admin.totp_enable_hint");
  body.appendChild(description);

  if (enabled) {
    if (adminTotpState.confirmed_at) {
      const status = document.createElement("div");
      status.className = "totp-status mb-2";
      status.innerHTML =
        '<span class="muted small">' +
        escapeHtml(t("console.totp_enabled_at", { date: formatDate(adminTotpState.confirmed_at) })) +
        "</span>";
      body.appendChild(status);
    }
    const recoveryBox = document.createElement("div");
    recoveryBox.className = "recovery-status";
    const remaining = (adminTotpState.recovery && adminTotpState.recovery.remaining) || 0;
    recoveryBox.innerHTML =
      '<div class="row-between"><span class="muted small">' +
      escapeHtml(t("console.recovery_remaining", { count: remaining })) +
      '</span><button class="btn btn-ghost btn-sm" type="button" id="admin-recovery-reset">' +
      escapeHtml(t("console.recovery_reset")) +
      "</button></div>" +
      '<div class="hint">' +
      escapeHtml(t("console.recovery_hint")) +
      "</div>";
    body.appendChild(recoveryBox);
    const resetRecovery = recoveryBox.querySelector("#admin-recovery-reset");
    resetRecovery.addEventListener("click", async () => {
      const answer = await adminTotpPrompt({
        title: t("console.recovery_reset"),
        message: t("console.recovery_password_hint"),
        password: true,
        confirmText: t("console.recovery_continue"),
      });
      if (!answer) return;
      try {
        const result = await api.post("/api/admin/recovery", { password: answer.password });
        if (result && Array.isArray(result.recovery_codes)) {
          await showRecoveryCodes(result.recovery_codes);
        }
        await loadAdminTotp();
      } catch (error) {
        toastError(error);
      }
    });
    const disable = document.createElement("button");
    disable.type = "button";
    disable.className = "btn btn-danger-ghost";
    disable.textContent = t("console.totp_disable");
    disable.addEventListener("click", async () => {
      const answer = await adminTotpPrompt({
        title: t("console.totp_disable"),
        message: t("admin.totp_reset_hint"),
        password: true,
        code: true,
        confirmText: t("console.totp_disable"),
        danger: true,
      });
      if (!answer) return;
      try {
        await api.post("/api/admin/totp/disable", answer);
        toast(t("console.totp_disabled_toast"), "success");
        await loadAdminTotp();
      } catch (error) {
        toastError(error);
      }
    });
    body.appendChild(disable);
    return;
  }

  const start = document.createElement("button");
  start.type = "button";
  start.className = "btn";
  start.id = "admin-totp-start";
  start.textContent = t("console.totp_bind");
  start.addEventListener("click", async () => {
    const answer = await adminTotpPrompt({
      title: t("console.totp_bind"),
      message: t("admin.totp_enable_hint"),
      password: true,
      confirmText: t("console.totp_continue"),
    });
    if (!answer) return;
    try {
      adminTotpBinding = await api.post("/api/admin/totp/start", {
        password: answer.password,
      });
      renderAdminTotp();
    } catch (error) {
      toastError(error);
    }
  });
  body.appendChild(start);
}

async function loadAdminTotp() {
  try {
    adminTotpState = await api.get("/api/admin/totp");
  } catch (error) {
    adminTotpState = { enabled: false, confirmed_at: 0 };
  }
  adminTotpBinding = null;
  renderAdminTotp();
}

function adminTotpCard() {
  const card = document.createElement("div");
  card.className = "card";
  card.innerHTML =
    '<div class="card-header"><div><h2>' +
    escapeHtml(t("admin.totp_title")) +
    '</h2><div class="card-desc">' +
    escapeHtml(t("admin.totp_desc")) +
    '</div></div><div class="card-actions"><span class="badge" id="admin-totp-state"></span></div></div>' +
    '<div id="admin-totp-body"></div>';
  return card;
}

function geoDatabaseCard() {
  const card = document.createElement("div");
  card.className = "geo-db-card";
  card.innerHTML =
    '<div class="field-label mb-1">' +
    escapeHtml(t("admin.geo_db_title")) +
    "</div>" +
    '<div class="row-between wrap gap-1"><div class="muted small" id="geo-db-status"></div>' +
    '<div class="row gap-1 wrap">' +
    '<button class="btn btn-ghost btn-sm" type="button" id="geo-db-download"></button>' +
    '<button class="btn btn-danger-ghost btn-sm hidden" type="button" id="geo-db-cancel"></button>' +
    '<button class="btn btn-danger-ghost btn-sm hidden" type="button" id="geo-db-delete"></button>' +
    "</div></div>" +
    '<div class="progress hidden" id="geo-db-progress"><div class="progress-bar" id="geo-db-bar"></div></div>' +
    '<p class="hint mt-2">' +
    escapeHtml(t("admin.geo_attribution")) +
    ' <a href="https://db-ip.com" target="_blank" rel="noopener">db-ip.com</a></p>';
  const button = card.querySelector("#geo-db-download");
  const cancel = card.querySelector("#geo-db-cancel");
  const remove = card.querySelector("#geo-db-delete");
  cancel.textContent = t("admin.geo_db_cancel");
  remove.textContent = t("admin.geo_db_delete");
  const status = card.querySelector("#geo-db-status");
  const progress = card.querySelector("#geo-db-progress");
  const bar = card.querySelector("#geo-db-bar");
  let info = null;
  let timer = null;

  const stopPolling = () => {
    if (timer) window.clearInterval(timer);
    timer = null;
  };

  const renderJob = (job) => {
    const state = (job && job.state) || "idle";
    const running = state === "downloading" || state === "verifying";
    progress.classList.toggle("hidden", !running);
    cancel.classList.toggle("hidden", !running);
    button.classList.toggle("hidden", running);
    if (running) {
      const percent = Number(job.percent || 0);
      bar.style.width = Math.min(100, Math.max(0, percent)) + "%";
      if (state === "verifying") {
        status.textContent = t("admin.geo_db_verifying");
      } else {
        const total = Number(job.total || 0);
        status.textContent = total
          ? t("admin.geo_db_progress", {
              done: formatBytes(job.downloaded || 0),
              total: formatBytes(total),
              percent: percent.toFixed(1),
            })
          : t("admin.geo_db_progress_unknown", {
              done: formatBytes(job.downloaded || 0),
            });
      }
    }
    return state;
  };

  const refresh = async () => {
    try {
      info = await api.get("/api/admin/geo/database");
      if (!info.available) {
        status.textContent = t("admin.geo_db_missing_package");
        button.disabled = true;
        remove.classList.add("hidden");
        return;
      }
      const job = info.job || {};
      const state = renderJob(job);
      if (state !== "downloading" && state !== "verifying") {
        if (state === "error") {
          status.textContent = t("admin.geo_db_failed", { reason: job.error || "" });
        } else if (state === "cancelled") {
          status.textContent = t("admin.geo_db_cancelled");
        } else {
          status.textContent = info.exists
            ? t("admin.geo_db_present", {
                size: formatBytes(info.size),
                date: formatDate(info.updated_at),
              })
            : t("admin.geo_db_absent");
        }
        button.textContent = info.exists ? t("admin.geo_db_update") : t("admin.geo_db_download");
        button.disabled = false;
        remove.classList.toggle("hidden", !info.exists);
      } else {
        button.textContent = t("admin.geo_db_update");
        remove.classList.add("hidden");
        if (!timer) {
          timer = window.setInterval(async () => {
            try {
              const job_now = await api.get("/api/admin/geo/database/status");
              if (renderJob(job_now) === "done") {
                stopPolling();
                toast(t("admin.geo_db_done"), "success");
                await refresh();
              } else if (["error", "cancelled"].includes(job_now.state)) {
                stopPolling();
                await refresh();
              }
            } catch (error) {
              stopPolling();
            }
          }, 800);
        }
      }
    } catch (error) {
      status.textContent = t("common.unknown_error");
    }
  };

  button.addEventListener("click", async () => {
    setBusy(button, true, t("admin.geo_db_downloading"));
    try {
      const job = await api.post("/api/admin/geo/database");
      renderJob(job);
      await refresh();
    } catch (error) {
      toastError(error);
    } finally {
      setBusy(button, false);
    }
  });
  cancel.addEventListener("click", async () => {
    setBusy(cancel, true, t("admin.geo_db_cancelling"));
    try {
      await api.post("/api/admin/geo/database/cancel");
      stopPolling();
      toast(t("admin.geo_db_cancelled"), "success");
      await refresh();
    } catch (error) {
      toastError(error);
    } finally {
      setBusy(cancel, false);
    }
  });
  remove.addEventListener("click", async () => {
    const password = await passwordPrompt({
      title: t("admin.geo_db_delete"),
      message: t("admin.geo_db_delete_confirm"),
      confirmText: t("common.delete"),
    });
    if (!password) return;
    try {
      await api.post("/api/admin/geo/database/delete", { password });
      toast(t("admin.geo_db_deleted"), "success");
      await refresh();
    } catch (error) {
      toastError(error);
    }
  });
  refresh();
  return card;
}

export function renderSecurityView(root, state) {
  if (!state.security || typeof state.security !== "object") {
    state.security = { csp_extra: [] };
  }
  const serverGroup = renderFormGroup({
    section: "server",
    title: "admin.sec_server",
    desc: "admin.sec_desc",
    data: state.server,
    fields: [
      textField("server.issuer", "admin.sec_issuer", { hint: "admin.sec_issuer_hint" }),
      textField("server.host", "admin.sec_host"),
      numberField("server.port", "admin.sec_port", { min: 1, max: 65535 }),
      switchField("server.cookie_secure", "admin.sec_cookie_secure", { hint: "admin.sec_cookie_hint" }),
      switchField("server.enforce_host", "admin.sec_enforce_host", {
        hint: "admin.sec_enforce_host_hint",
      }),
      { type: "heading", label: "admin.sec_ip" },
      selectField("server.ip.mode", "admin.sec_ip_mode", [
        { value: "auto", labelKey: "admin.sec_ip_auto" },
        { value: "header", labelKey: "admin.sec_ip_header" },
        { value: "remote", labelKey: "admin.sec_ip_remote" },
      ]),
      textField("server.ip.header", "admin.sec_ip_header_name"),
      numberField("server.ip.index", "admin.sec_ip_index", { min: -1, max: 10 }),
    ],
    render: (data) => {
      const fragment = document.createElement("div");
      const note = document.createElement("p");
      note.className = "form-note";
      note.textContent = t("admin.sec_ip_note");
      fragment.appendChild(note);
      fragment.appendChild(trustedProxiesEditor(data));

      const testRow = document.createElement("div");
      testRow.className = "row gap-1 items-center mt-2";
      const testButton = document.createElement("button");
      testButton.type = "button";
      testButton.className = "btn btn-ghost btn-sm";
      testButton.textContent = t("admin.sec_ip_test");
      const testHint = document.createElement("span");
      testHint.className = "hint";
      testHint.textContent = t("admin.sec_ip_test_hint");
      testRow.appendChild(testButton);
      testRow.appendChild(testHint);
      fragment.appendChild(testRow);

      const output = document.createElement("pre");
      output.className = "hidden mt-2";
      output.style.cssText =
        "white-space:pre-wrap;word-break:break-all;background:var(--bg-soft);" +
        "border:1px solid var(--border);border-radius:10px;padding:10px;" +
        "font-size:12px;overflow:auto;max-height:280px";
      fragment.appendChild(output);

      testButton.addEventListener("click", async () => {
        setBusy(testButton, true, t("common.loading"));
        try {
          const result = await api.post("/api/admin/network/ip-test");
          const cfg = result.configured || {};
          output.textContent =
            "peer: " + (result.peer || "—") + "\n" +
            "resolved: " + (result.resolved || "—") + "\n" +
            "mode: " + (cfg.mode || "") + " · header: " + (cfg.header || "") +
            " · index: " + cfg.index + "\n" +
            "trusted_proxies: " + ((cfg.trusted_proxies || []).join(", ") || "—") +
            "\n\n" + JSON.stringify(result.headers || {}, null, 2);
          output.classList.remove("hidden");
        } catch (error) {
          toastError(error);
        } finally {
          setBusy(testButton, false);
        }
      });
      return fragment;
    },
  });

  const registrationGroup = renderFormGroup({
    section: "registration",
    title: "admin.sec_registration",
    data: state.registration,
    fields: [
      switchField("registration.enabled", "admin.sec_registration_enabled"),
      switchField("registration.require_email", "admin.sec_require_email", {
        hint: "admin.sec_require_email_hint",
      }),
    ],
  });

  const passwordResetGroup = renderFormGroup({
    section: "password_reset",
    title: "admin.sec_password_reset",
    desc: "admin.sec_password_reset_desc",
    data: state.password_reset,
    fields: [
      switchField("password_reset.enabled", "admin.sec_password_reset_enabled", {
        hint: "admin.sec_password_reset_hint",
      }),
    ],
  });

  const passkeyGroup = renderFormGroup({
    section: "passkey",
    title: "admin.sec_passkey",
    desc: "admin.sec_passkey_desc",
    data: state.passkey,
    fields: [
      switchField("passkey.enabled", "admin.sec_passkey_enabled", {
        hint: "admin.sec_passkey_hint",
      }),
      switchField("passkey.skip_totp", "admin.sec_passkey_skip_totp", {
        hint: "admin.sec_passkey_skip_hint",
      }),
    ],
  });

  const passwordGroup = renderFormGroup({
    section: "password_policy",
    title: "admin.sec_password",
    data: state.password_policy,
    fields: [
      numberField("password_policy.min_length", "admin.sec_pw_min", { min: 6, max: 128 }),
      numberField("password_policy.max_length", "admin.sec_pw_max", { min: 6, max: 256 }),
      numberField("password_policy.min_classes", "admin.sec_pw_classes", {
        min: 0,
        max: 4,
        hint: "admin.sec_pw_classes_hint",
      }),
    ],
  });

  const usernameGroup = renderFormGroup({
    section: "username_policy",
    title: "admin.sec_username",
    data: state.username_policy,
    fields: [
      numberField("username_policy.min_length", "admin.sec_un_min", { min: 1, max: 64 }),
      numberField("username_policy.max_length", "admin.sec_un_max", { min: 1, max: 64 }),
      textField("username_policy.pattern", "admin.sec_un_pattern"),
    ],
  });

  const avatarGroup = renderFormGroup({
    section: "avatar",
    title: "admin.sec_avatar",
    data: state.avatar,
    fields: [
      numberField("avatar.max_size_kb", "admin.sec_avatar_size", { min: 32, max: 10240 }),
      numberField("avatar.size_px", "admin.sec_avatar_px", {
        min: 32,
        max: 512,
        hint: "admin.sec_avatar_px_hint",
      }),
    ],
  });

  const sessionGroup = renderFormGroup({
    section: "session",
    title: "admin.sec_session",
    data: state.session,
    fields: [
      numberField("session.ttl_hours", "admin.sec_session_ttl", { min: 1, max: 8760 }),
      numberField("session.remember_ttl_hours", "admin.sec_remember_ttl", { min: 1, max: 8760 }),
      numberField("session.idle_timeout_hours", "admin.sec_idle_ttl", {
        min: 0,
        max: 8760,
        hint: "admin.sec_idle_ttl_hint",
      }),
      textField("session.cookie_name", "admin.sec_cookie_name"),
      selectField("session.same_site", "admin.sec_samesite", [
        { value: "lax", label: "Lax" },
        { value: "strict", label: "Strict" },
        { value: "none", label: "None" },
      ]),
    ],
  });

  const tokenGroup = renderFormGroup({
    section: "tokens",
    title: "admin.sec_tokens",
    data: state.tokens,
    fields: [
      numberField("tokens.access_ttl", "admin.sec_access_ttl", { min: 60, max: 2592000 }),
      numberField("tokens.refresh_ttl", "admin.sec_refresh_ttl", { min: 300, max: 31536000 }),
      numberField("tokens.id_ttl", "admin.sec_id_ttl", { min: 60, max: 2592000 }),
      numberField("tokens.code_ttl", "admin.sec_code_ttl", { min: 30, max: 3600 }),
    ],
  });

  const rateGroup = renderFormGroup({
    section: "rate_limit",
    title: "admin.sec_rate",
    data: state.rate_limit,
    fields: [
      switchField("rate_limit.enabled", "common.enabled"),
      numberField("rate_limit.login_per_minute", "admin.sec_rate_login", { min: 0, max: 10000 }),
      numberField("rate_limit.register_per_hour", "admin.sec_rate_register", { min: 0, max: 10000 }),
      numberField("rate_limit.email_code_per_hour", "admin.sec_rate_email", { min: 0, max: 10000 }),
      numberField("rate_limit.email_code_per_email_hour", "admin.sec_rate_email_email", {
        min: 0,
        max: 10000,
      }),
      numberField("rate_limit.token_per_minute", "admin.sec_rate_token", { min: 0, max: 100000 }),
      numberField("rate_limit.token_ip_per_minute", "admin.sec_rate_token_ip", {
        min: 0,
        max: 200000,
        hint: "admin.sec_rate_token_ip_hint",
      }),
    ],
  });

  const auditGroup = renderFormGroup({
    section: "audit",
    title: "admin.sec_audit",
    data: state.audit,
    fields: [
      switchField("audit.enabled", "common.enabled"),
      numberField("audit.retention_days", "admin.sec_retention", { min: 0, max: 3650, hint: "admin.sec_retention_hint" }),
    ],
  });

  const geoGroup = renderFormGroup({
    section: "geo",
    title: "admin.sec_geo",
    desc: "admin.sec_geo_desc",
    data: state.geo,
    fields: [
      switchField("geo.enabled", "admin.sec_geo_enabled", { hint: "admin.sec_geo_enabled_hint" }),
      selectField("geo.mode", "admin.sec_geo_mode", [
        { value: "dbip", labelKey: "admin.sec_geo_dbip" },
        { value: "xxapi", labelKey: "admin.sec_geo_xxapi" },
        { value: "custom", labelKey: "admin.sec_geo_custom" },
      ]),
      numberField("geo.rate_per_second", "admin.sec_geo_rate", {
        min: 1,
        max: 50,
        showWhen: { path: "mode", equals: ["xxapi", "custom"] },
      }),
      textField("geo.endpoint", "admin.sec_geo_endpoint", {
        showWhen: { path: "mode", equals: ["custom"] },
        placeholder: "https://api.example.com/ip",
      }),
      textField("geo.expression", "admin.sec_geo_expression", {
        showWhen: { path: "mode", equals: ["custom"] },
        hint: "admin.sec_geo_expression_hint",
      }),
    ],
    render: () => {
      const wrapper = document.createElement("div");
      wrapper.dataset.showPath = "mode";
      wrapper.dataset.showValue = "dbip";
      wrapper.appendChild(geoDatabaseCard());
      return wrapper;
    },
  });

  const exportGroup = renderFormGroup({
    section: "export",
    title: "admin.sec_export",
    desc: "admin.sec_export_desc",
    data: state.export,
    fields: [
      switchField("export.enabled", "admin.sec_export_enabled", {
        hint: "admin.sec_export_hint",
      }),
    ],
  });

  const deletionGroup = renderFormGroup({
    section: "deletion",
    title: "admin.sec_deletion",
    desc: "admin.sec_deletion_desc",
    data: state.deletion,
    fields: [
      switchField("deletion.enabled", "admin.sec_deletion_enabled", {
        hint: "admin.sec_deletion_hint",
      }),
      numberField("deletion.grace_days", "admin.sec_deletion_grace", {
        min: 0,
        max: 365,
        hint: "admin.sec_deletion_grace_hint",
      }),
      switchField("deletion.allow_cancel", "admin.sec_deletion_cancel", {
        hint: "admin.sec_deletion_cancel_hint",
      }),
      switchField("deletion.purge_audit", "admin.sec_deletion_purge", {
        hint: "admin.sec_deletion_purge_hint",
      }),
    ],
  });

  const securityGroup = renderFormGroup({
    section: "security",
    title: "admin.sec_csp",
    desc: "admin.sec_csp_desc",
    data: state.security,
    fields: [
      switchField("security.allow_private_outbound", "admin.sec_allow_private", {
        hint: "admin.sec_allow_private_hint",
      }),
    ],
    render: cspEditor,
  });

  const localeOptions = getSupported().map((locale) => ({ value: locale, label: locale }));
  const i18nGroup = renderFormGroup({
    section: "i18n",
    title: "console.language",
    data: state.i18n,
    fields: [selectField("i18n.default", "common.language", localeOptions)],
  });

  renderSettingsPage(root, {
    title: "admin.sec_title",
    desc: "admin.sec_desc",
    groups: [
      serverGroup,
      registrationGroup,
      passwordResetGroup,
      passkeyGroup,
      passwordGroup,
      usernameGroup,
      avatarGroup,
      sessionGroup,
      tokenGroup,
      rateGroup,
      auditGroup,
      geoGroup,
      exportGroup,
      deletionGroup,
      securityGroup,
      i18nGroup,
    ],
    state,
  });
  root.appendChild(adminPasswordCard());
  root.appendChild(adminTotpCard());
  if (state.meta && state.meta.passkeys_available === false) {
    const note = document.createElement("div");
    note.className = "form-note mt-2";
    note.textContent = t("admin.sec_passkey_unavailable");
    root.appendChild(note);
  }
  loadAdminTotp();
}

/* ---------------------------------------------------------------- database */

function renderUpdateStatus(card, data) {
  const result = data.result || null;
  const latest = result && result.latest;
  const lines = [];
  lines.push(
    '<div class="metric-line"><span>' +
      escapeHtml(t("admin.update_current")) +
      "</span><span>" +
      escapeHtml(data.current) +
      "</span></div>"
  );
  lines.push(
    '<div class="metric-line"><span>' +
      escapeHtml(t("admin.update_last_check")) +
      "</span><span>" +
      (result && result.checked_at ? formatTime(result.checked_at) : escapeHtml(t("admin.update_never"))) +
      "</span></div>"
  );
  if (result && result.error) {
    lines.push(
      '<div class="metric-line"><span>' +
        escapeHtml(t("admin.update_result")) +
        '</span><span class="text-danger">' +
        escapeHtml(t("errors." + result.error) === "errors." + result.error
          ? result.error
          : t("errors." + result.error)) +
        "</span></div>"
    );
  } else if (latest) {
    const badge = latest.prerelease
      ? ' <span class="badge badge-warning">' + escapeHtml(t("admin.update_prerelease")) + "</span>"
      : "";
    lines.push(
      '<div class="metric-line"><span>' +
        escapeHtml(t("admin.update_latest")) +
        "</span><span>" +
        escapeHtml(latest.tag) +
        badge +
        "</span></div>"
    );
    lines.push(
      '<div class="metric-line"><span>' +
        escapeHtml(t("admin.update_published")) +
        "</span><span>" +
        (latest.published_at ? formatTime(latest.published_at) : "—") +
        "</span></div>"
    );
    lines.push(
      '<div class="metric-line"><span>' +
        escapeHtml(t("admin.update_state")) +
        "</span><span>" +
        escapeHtml(result.available ? t("admin.update_available") : t("admin.update_latest_version")) +
        "</span></div>"
    );
  }
  card.querySelector("#update-metrics").innerHTML = lines.join("");
  const link = card.querySelector("#update-open");
  if (link) {
    const target = latest && latest.url ? safeExternalUrl(latest.url) : "";
    if (target) {
      link.href = target;
      link.rel = "noopener noreferrer";
      link.classList.remove("hidden");
    } else {
      link.classList.add("hidden");
    }
  }
}

export async function renderUpdateView(root, state) {
  const data = await api.get("/api/admin/update");
  const group = renderFormGroup({
    section: "update",
    title: "admin.update_settings",
    desc: "admin.update_settings_desc",
    data: state.update,
    fields: [
      switchField("update.auto", "admin.update_auto", { hint: "admin.update_auto_hint" }),
      selectField("update.channel", "admin.update_channel", [
        { value: "all", labelKey: "admin.update_channel_all" },
        { value: "stable", labelKey: "admin.update_channel_stable" },
        { value: "none", labelKey: "admin.update_channel_none" },
      ]),
    ],
  });
  renderSettingsPage(root, {
    title: "admin.update_title",
    desc: "admin.update_desc",
    groups: [group],
    state,
  });
  const card = document.createElement("div");
  card.className = "card";
  card.innerHTML =
    '<div class="card-header"><div><h2>' +
    escapeHtml(t("admin.update_status")) +
    '</h2><div class="card-desc">' +
    escapeHtml(t("admin.update_status_desc")) +
    '</div></div><div class="card-actions"><button class="btn btn-ghost btn-sm" type="button" id="update-check">' +
    escapeHtml(t("admin.update_check_now")) +
    "</button></div></div>" +
    '<div class="metric-list" id="update-metrics"></div>' +
    '<div class="row gap-1 mt-2"><a class="btn btn-ghost btn-sm hidden" id="update-open" target="_blank" rel="noopener">' +
    escapeHtml(t("admin.update_view_release")) +
    "</a></div>";
  root.appendChild(card);
  // A rendering slip must not take the manual check button down with it.
  const paintStatus = () => {
    try {
      renderUpdateStatus(card, data);
    } catch (error) {
      console.error("[LynkAuth] update status render failed", error);
    }
  };
  paintStatus();
  const button = card.querySelector("#update-check");
  button.addEventListener("click", async () => {
    // A manual check may take a few seconds (official API, then mirrors), so
    // say right away that the click registered.
    setBusy(button, true, t("admin.update_checking"));
    toast(t("admin.update_checking"), "info", 3000);
    try {
      const result = await api.post("/api/admin/update/check");
      data.result = result;
      paintStatus();
      if (result && result.error) {
        toast(errorText(result.error), "error", 9000);
      } else if (result && result.available) {
        const version = (result.latest && result.latest.version) || "";
        toast(version ? t("admin.update_found") + " " + version : t("admin.update_found"), "success", 9000);
      } else {
        toast(t("admin.update_latest_version"), "success", 5000);
      }
    } catch (error) {
      toast(errorText(error.code, error.serverMessage, error.params), "error", 9000);
      const fresh = await api.get("/api/admin/update").catch(() => null);
      if (fresh) {
        data.result = fresh.result;
        paintStatus();
      }
    } finally {
      setBusy(button, false);
    }
  });
}

function databaseTestButton(getGroup, state) {
  const section = document.createElement("div");
  section.className = "form-section";
  const test = document.createElement("button");
  test.type = "button";
  test.className = "btn btn-ghost";
  test.textContent = t("admin.db_test");
  test.addEventListener("click", async () => {
    setBusy(test, true, t("common.loading"));
    try {
      const payload = collectGroup(getGroup(), state);
      await api.post("/api/admin/database/test", { database: payload });
      toast(t("admin.db_test_ok"), "success");
    } catch (error) {
      toastError(error);
    } finally {
      setBusy(test, false);
    }
  });
  section.appendChild(test);
  return section;
}

function redisTestButton(getGroup, state) {
  const section = document.createElement("div");
  section.className = "form-section";
  const test = document.createElement("button");
  test.type = "button";
  test.className = "btn btn-ghost";
  test.textContent = t("admin.redis_test");
  test.addEventListener("click", async () => {
    setBusy(test, true, t("common.loading"));
    try {
      const payload = collectGroup(getGroup(), state);
      const result = await api.post("/api/admin/redis/test", { redis: payload });
      toast(t("admin.redis_test_ok") + " (" + result.state + ")", "success");
    } catch (error) {
      toastError(error);
    } finally {
      setBusy(test, false);
    }
  });
  section.appendChild(test);
  return section;
}

export function renderDatabaseView(root, state) {
  const dbGroup = renderFormGroup({
    section: "database",
    title: "admin.db_current",
    desc: "admin.db_warning",
    data: state.database,
    fields: [
      selectField("database.type", "admin.db_type", [
        { value: "sqlite", labelKey: "admin.db_sqlite" },
        { value: "mysql", labelKey: "admin.db_mysql" },
      ]),
      {
        type: "custom",
        label: "admin.db_sqlite_path",
        showWhen: { path: "type", equals: ["sqlite"] },
        render: () => {
          const note = document.createElement("div");
          note.className = "form-note";
          const dir = (state.meta && state.meta.data_dir) || "/data";
          note.textContent = t("admin.db_sqlite_fixed", { path: dir + "/sqlite.db" });
          return note;
        },
      },
      { type: "heading", label: "admin.db_mysql", showWhen: { path: "type", equals: ["mysql"] } },
      textField("database.mysql.host", "admin.db_mysql_host", {
        showWhen: { path: "type", equals: ["mysql"] },
      }),
      numberField("database.mysql.port", "admin.db_mysql_port", {
        min: 1,
        max: 65535,
        showWhen: { path: "type", equals: ["mysql"] },
      }),
      textField("database.mysql.user", "admin.db_mysql_user", {
        showWhen: { path: "type", equals: ["mysql"] },
      }),
      {
        path: "database.mysql.password",
        type: "password",
        label: "admin.db_mysql_pass",
        showWhen: { path: "type", equals: ["mysql"] },
      },
      textField("database.mysql.database", "admin.db_mysql_name", {
        showWhen: { path: "type", equals: ["mysql"] },
      }),
      textField("database.mysql.charset", "admin.db_mysql_charset", {
        showWhen: { path: "type", equals: ["mysql"] },
      }),
    ],
  });
  dbGroup.appendChild(databaseTestButton(() => dbGroup, state));

  const redisGroup = renderFormGroup({
    section: "redis",
    title: "admin.redis_title",
    desc: "admin.redis_desc",
    data: state.redis,
    fields: [
      switchField("redis.enabled", "admin.redis_enabled"),
      textField("redis.host", "admin.redis_host", { showWhen: { path: "enabled", equals: ["true"] } }),
      numberField("redis.port", "admin.redis_port", {
        min: 1,
        max: 65535,
        showWhen: { path: "enabled", equals: ["true"] },
      }),
      {
        path: "redis.password",
        type: "password",
        label: "admin.redis_pass",
        showWhen: { path: "enabled", equals: ["true"] },
      },
      numberField("redis.db", "admin.redis_db", {
        min: 0,
        max: 15,
        showWhen: { path: "enabled", equals: ["true"] },
      }),
      textField("redis.prefix", "admin.redis_prefix", {
        showWhen: { path: "enabled", equals: ["true"] },
      }),
      numberField("redis.timeout", "admin.redis_timeout", {
        min: 1,
        max: 30,
        showWhen: { path: "enabled", equals: ["true"] },
      }),
    ],
  });
  redisGroup.appendChild(redisTestButton(() => redisGroup, state));

  renderSettingsPage(root, {
    title: "admin.db_title",
    desc: "admin.db_desc",
    groups: [dbGroup, redisGroup],
    state,
    beforeSave: async (payload) => {
      if (JSON.stringify(payload.database) === JSON.stringify(state.database)) return true;
      return confirmDialog({
        title: t("admin.db_title"),
        message: t("admin.db_warning"),
        confirmText: t("common.confirm"),
        danger: true,
      });
    },
  });
}
