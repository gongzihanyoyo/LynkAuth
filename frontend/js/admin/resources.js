import { api, setPendingCaptchaToken } from "../api.js";
import { errorText, getLocale, getSupported, t } from "../i18n/index.js";
import {
  avatarHtml,
  confirmDialog,
  copyText,
  escapeHtml,
  formatBytes,
  formatDate,
  formatTime,
  icons,
  openDialog,
  passwordPrompt,
  renderMarkdown,
  sensitiveCaptchaToken,
  sanitizeHtml,
  setBusy,
  showRecoveryCodes,
  toast,
  toastError,
} from "../ui.js";
import { announcementBadge } from "../announcements.js";
import { renderUpdateBanner } from "./update.js";

function pageHeader(root, titleKey, descKey, actions) {
  const header = document.createElement("div");
  header.className = "row-between mb-2";
  header.style.alignItems = "flex-start";
  header.innerHTML =
    '<div><h1 class="section-title">' +
    escapeHtml(t(titleKey)) +
    '</h1><p class="section-desc mb-0">' +
    escapeHtml(t(descKey)) +
    "</p></div>";
  if (actions && actions.length) {
    const box = document.createElement("div");
    box.className = "row gap-1 wrap";
    actions.forEach((action) => box.appendChild(action));
    header.appendChild(box);
  }
  root.appendChild(header);
}

function actionButton(labelKey, className, onClick) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "btn " + (className || "");
  button.textContent = t(labelKey);
  if (onClick) button.addEventListener("click", onClick);
  return button;
}

function emptyRow(colspan, textKey) {
  return (
    '<tr><td colspan="' +
    colspan +
    '"><div class="empty">' +
    escapeHtml(t(textKey)) +
    "</div></td></tr>"
  );
}

function pickLocalized(value) {
  if (!value || typeof value !== "object") return typeof value === "string" ? value : "";
  const locale = getLocale();
  if (value[locale]) return value[locale];
  if (value.en) return value.en;
  const first = Object.values(value).find((item) => typeof item === "string" && item);
  return first || "";
}

function loading(root) {
  root.innerHTML = '<div class="empty">' + escapeHtml(t("common.loading")) + "</div>";
}

/* ---------------------------------------------------------------- overview */
let overviewRange = { key: "24h", from: 0, to: 0 };

function rangeLabel(key) {
  const map = {
    today: "admin.range_today",
    "24h": "admin.range_24h",
    "3d": "admin.range_3d",
    "7d": "admin.range_7d",
    week: "admin.range_week",
    "30d": "admin.range_30d",
    month: "admin.range_month",
    custom: "admin.range_custom",
  };
  return t(map[key] || "admin.range_24h");
}

function plainTime(ts) {
  return new Date(Number(ts) * 1000).toLocaleString(undefined, {
    dateStyle: "short",
    timeStyle: "short",
  });
}

function statCard(label, value, sub) {
  return (
    '<div class="stat"><div class="label">' +
    escapeHtml(label) +
    '</div><div class="value">' +
    escapeHtml(String(value)) +
    "</div>" +
    (sub ? '<div class="sub">' + escapeHtml(sub) + "</div>" : "") +
    "</div>"
  );
}

function drawRequestsChart(container, series) {
  container.innerHTML = "";
  if (!series || !series.length) {
    container.innerHTML = '<div class="empty">' + escapeHtml(t("common.no_data")) + "</div>";
    return;
  }
  const width = 640;
  const height = 170;
  const padding = { left: 8, right: 8, top: 12, bottom: 22 };
  const max = Math.max(1, ...series.map((point) => Number(point.requests) || 0));
  const step = series.length > 1 ? (width - padding.left - padding.right) / (series.length - 1) : 0;
  const barWidth = Math.max(2, Math.min(18, step * 0.7));
  const scaleY = (value) =>
    height - padding.bottom - (Number(value || 0) / max) * (height - padding.top - padding.bottom);
  const bars = series
    .map((point, index) => {
      const x = padding.left + index * step - barWidth / 2;
      const y = scaleY(point.requests);
      return (
        '<rect x="' +
        Math.max(0, x).toFixed(1) +
        '" y="' +
        y.toFixed(1) +
        '" width="' +
        barWidth.toFixed(1) +
        '" height="' +
        Math.max(0, height - padding.bottom - y).toFixed(1) +
        '" rx="2" fill="var(--primary)"><title>' +
        escapeHtml(plainTime(point.ts) + " · " + point.requests) +
        "</title></rect>"
      );
    })
    .join("");
  const labels =
    '<text x="' +
    padding.left +
    '" y="' +
    (height - 4) +
    '" fill="var(--muted)" font-size="10">' +
    escapeHtml(plainTime(series[0].ts)) +
    "</text>" +
    '<text x="' +
    (width - padding.right) +
    '" y="' +
    (height - 4) +
    '" text-anchor="end" fill="var(--muted)" font-size="10">' +
    escapeHtml(plainTime(series[series.length - 1].ts)) +
    "</text>";
  container.innerHTML =
    '<svg class="overview-chart" viewBox="0 0 ' +
    width +
    " " +
    height +
    '" preserveAspectRatio="none" role="img">' +
    '<line x1="' +
    padding.left +
    '" y1="' +
    (height - padding.bottom) +
    '" x2="' +
    (width - padding.right) +
    '" y2="' +
    (height - padding.bottom) +
    '" stroke="var(--border)" stroke-width="1"/>' +
    bars +
    labels +
    "</svg>";
}

async function loadOverviewData(content) {
  content.innerHTML = '<div class="empty">' + escapeHtml(t("common.loading")) + "</div>";
  let query = "range=" + encodeURIComponent(overviewRange.key);
  if (overviewRange.key === "custom") {
    query += "&from_ts=" + overviewRange.from + "&to_ts=" + overviewRange.to;
  }
  const data = await api.get("/api/admin/overview?" + query);
  const stats = data.stats || {};
  content.innerHTML = "";
  const grid = document.createElement("div");
  grid.className = "grid-4 overview-gap";
  grid.innerHTML =
    statCard(t("admin.metric_logins"), stats.logins ?? 0, t("admin.metric_logins_sub")) +
    statCard(
      t("admin.metric_failures"),
      stats.login_failures ?? 0,
      t("admin.metric_failure_rate", { rate: stats.login_failure_rate ?? 0 })
    ) +
    statCard(t("admin.metric_oauth"), stats.oauth_requests ?? 0, t("admin.metric_oauth_sub")) +
    statCard(
      t("admin.metric_latency"),
      (stats.avg_latency_ms ?? 0) + " ms",
      t("admin.metric_latency_sub")
    ) +
    statCard(t("admin.sessions_active"), stats.sessions ?? 0, t("admin.metric_sessions_sub")) +
    statCard(t("admin.metric_requests"), stats.requests ?? 0, t("admin.metric_requests_sub")) +
    statCard(t("admin.users"), stats.users ?? 0, t("admin.new_users") + " " + (stats.users_new_7d ?? 0)) +
    statCard(
      t("admin.metric_range"),
      rangeLabel(data.range ? data.range.key : overviewRange.key),
      t("admin.metric_range_hint")
    );
  content.appendChild(grid);

  const chartCard = document.createElement("div");
  chartCard.className = "card";
  chartCard.innerHTML =
    '<div class="card-header"><div><h2>' +
    escapeHtml(t("admin.overview_chart")) +
    '</h2><div class="card-desc">' +
    escapeHtml(t("admin.overview_chart_desc")) +
    "</div></div></div>";
  const chart = document.createElement("div");
  chart.className = "overview-chart-wrap";
  chartCard.appendChild(chart);
  content.appendChild(chartCard);
  drawRequestsChart(chart, data.series || []);

  const two = document.createElement("div");
  two.className = "grid-2 mt-2 overview-gap";
  const locations = document.createElement("div");
  locations.className = "card mb-0";
  locations.innerHTML =
    '<div class="card-header"><div><h2>' +
    escapeHtml(t("admin.overview_locations")) +
    '</h2><div class="card-desc">' +
    escapeHtml(t("admin.overview_locations_desc")) +
    "</div></div></div>";
  const rows = data.locations || [];
  if (!rows.length) {
    locations.insertAdjacentHTML(
      "beforeend",
      '<div class="empty">' + escapeHtml(t("common.no_data")) + "</div>"
    );
  } else {
    const total = rows.reduce((sum, row) => sum + Number(row.count || 0), 0) || 1;
    const list = document.createElement("div");
    list.className = "location-list";
    list.innerHTML = rows
      .map(
        (row) =>
          '<div class="location-row"><div class="row-between"><span>' +
          escapeHtml(row.location || "—") +
          '</span><span class="muted small">' +
          escapeHtml(String(row.count)) +
          '</span></div><div class="location-bar"><span style="width:' +
          ((Number(row.count || 0) * 100) / total).toFixed(1) +
          '%"></span></div></div>'
      )
      .join("");
    locations.appendChild(list);
  }
  two.appendChild(locations);

  const system = document.createElement("div");
  system.className = "card mb-0";
  system.innerHTML =
    '<div class="card-header"><div><h2>' +
    escapeHtml(t("admin.system")) +
    "</h2></div></div>";
  const metrics = [
    ["admin.version_label", data.version],
    ["admin.database_label", data.system.database],
    ["admin.redis_label", data.system.redis + (data.system.redis_error ? " · " + data.system.redis_error : "")],
    ["admin.issuer_label", data.system.issuer],
    ["admin.email_label", data.system.email ? t("common.enabled") : t("common.disabled")],
    ["admin.registration_label", data.system.registration ? t("admin.registration_open") : t("admin.registration_closed")],
  ];
  system.insertAdjacentHTML(
    "beforeend",
    '<div class="metric-list">' +
      metrics
        .map(
          ([label, value]) =>
            '<div class="metric-line"><span>' +
            escapeHtml(t(label)) +
            "</span><span>" +
            escapeHtml(value === undefined ? "—" : String(value)) +
            "</span></div>"
        )
        .join("") +
      "</div>"
  );
  two.appendChild(system);
  content.appendChild(two);

  const recentCard = document.createElement("div");
  recentCard.className = "card";
  recentCard.innerHTML =
    '<div class="card-header"><div><h2>' +
    escapeHtml(t("admin.recent_activity")) +
    '</h2></div><div class="card-actions"><button class="btn btn-ghost btn-sm" type="button" data-jump-logs>' +
    escapeHtml(t("admin.view_logs")) +
    '</button></div></div><div class="table-wrap"><table class="data"><thead><tr><th>' +
    escapeHtml(t("admin.logs_actor")) +
    "</th><th>" +
    escapeHtml(t("admin.logs_action")) +
    "</th><th>" +
    escapeHtml(t("common.time")) +
    "</th><th>" +
    escapeHtml(t("common.ip")) +
    "</th></tr></thead><tbody>" +
    (data.recent_logs || [])
      .map(
        (row) =>
          "<tr><td>" +
          escapeHtml(row.actor_name || row.actor_type) +
          "</td><td><span class=\"mono\">" +
          escapeHtml(row.action) +
          '</span></td><td class="nowrap small">' +
          formatTime(row.created_at) +
          '</td><td class="small muted">' +
          escapeHtml(row.ip || "—") +
          (row.location ? "<br>" + escapeHtml(row.location) : "") +
          "</td></tr>"
      )
      .join("") +
    "</tbody></table></div>";
  content.appendChild(recentCard);
  const jump = recentCard.querySelector("[data-jump-logs]");
  if (jump) jump.addEventListener("click", () => (window.location.hash = "#/logs"));
}

export async function renderOverview(root) {
  loading(root);
  root.innerHTML = "";
  const header = document.createElement("div");
  header.className = "row-between mb-2";
  header.style.alignItems = "flex-start";
  header.innerHTML =
    '<div><h1 class="section-title">' +
    escapeHtml(t("admin.overview_title")) +
    '</h1><p class="section-desc mb-0">' +
    escapeHtml(t("admin.overview_desc")) +
    "</p></div>";
  const controls = document.createElement("div");
  controls.className = "row gap-1 wrap";
  const select = document.createElement("select");
  select.className = "select";
  ["today", "24h", "3d", "7d", "week", "30d", "month", "custom"].forEach((key) => {
    const option = document.createElement("option");
    option.value = key;
    option.textContent = rangeLabel(key);
    if (key === overviewRange.key) option.selected = true;
    select.appendChild(option);
  });
  controls.appendChild(select);
  const customBox = document.createElement("div");
  customBox.className = "row gap-1 wrap" + (overviewRange.key === "custom" ? "" : " hidden");
  const fromInput = document.createElement("input");
  fromInput.type = "datetime-local";
  fromInput.className = "input";
  fromInput.style.width = "190px";
  const toInput = document.createElement("input");
  toInput.type = "datetime-local";
  toInput.className = "input";
  toInput.style.width = "190px";
  const apply = actionButton("common.apply", "btn-ghost", () => {
    const from = fromInput.value ? Math.floor(new Date(fromInput.value).getTime() / 1000) : 0;
    const to = toInput.value ? Math.floor(new Date(toInput.value).getTime() / 1000) : 0;
    if (!from || !to || from >= to) {
      toast(t("admin.range_invalid"), "error");
      return;
    }
    overviewRange = { key: "custom", from, to };
    loadOverviewData(content).catch((error) => toastError(error));
  });
  customBox.appendChild(fromInput);
  customBox.appendChild(toInput);
  customBox.appendChild(apply);
  controls.appendChild(customBox);
  header.appendChild(controls);
  root.appendChild(header);
  renderUpdateBanner(root);

  const content = document.createElement("div");
  root.appendChild(content);
  select.addEventListener("change", () => {
    overviewRange = { key: select.value, from: 0, to: 0 };
    customBox.classList.toggle("hidden", select.value !== "custom");
    if (select.value !== "custom") {
      loadOverviewData(content).catch((error) => toastError(error));
    }
  });
  try {
    await loadOverviewData(content);
  } catch (error) {
    content.innerHTML =
      '<div class="card"><div class="empty">' +
      escapeHtml(errorText(error.code, error.serverMessage, error.params)) +
      "</div></div>";
    toastError(error);
  }
}

export async function renderAnnouncements(root) {
  loading(root);
  const data = await api.get("/api/admin/announcements");
  const items = data.announcements || [];
  root.innerHTML = "";
  pageHeader(root, "admin.ann_title", "admin.ann_desc", [
    actionButton("admin.ann_create", "", () => openAnnouncementEditor(null, () => renderAnnouncements(root))),
  ]);
  const card = document.createElement("div");
  card.className = "card";
  card.innerHTML =
    '<div class="table-wrap"><table class="data"><thead><tr><th>' +
    escapeHtml(t("admin.ann_title_field")) +
    "</th><th>" +
    escapeHtml(t("admin.ann_level")) +
    "</th><th>" +
    escapeHtml(t("admin.ann_status")) +
    "</th><th>" +
    escapeHtml(t("admin.ann_created")) +
    "</th><th></th></tr></thead><tbody>" +
    (items.length
      ? items
          .map(
            (item) =>
              "<tr><td><strong>" +
              escapeHtml(pickLocalized(item.title)) +
              "</strong></td><td>" +
              announcementBadge(item.level) +
              "</td><td>" +
              (item.enabled
                ? '<span class="badge badge-success">' + escapeHtml(t("common.enabled")) + "</span>"
                : '<span class="badge">' + escapeHtml(t("common.disabled")) + "</span>") +
              '</td><td class="nowrap">' +
              formatTime(item.created_at, { seconds: false }) +
              '</td><td class="actions"><button class="btn btn-ghost btn-sm" data-edit="' +
              escapeHtml(item.id) +
              '">' +
              escapeHtml(t("common.edit")) +
              '</button><button class="btn btn-danger-ghost btn-sm" data-delete="' +
              escapeHtml(item.id) +
              '">' +
              escapeHtml(t("common.delete")) +
              "</button></td></tr>"
          )
          .join("")
      : emptyRow(5, "admin.ann_empty")) +
    "</tbody></table></div>";
  root.appendChild(card);
  card.querySelectorAll("[data-edit]").forEach((button) => {
    button.addEventListener("click", () => {
      const item = items.find((entry) => entry.id === button.dataset.edit);
      openAnnouncementEditor(item, () => renderAnnouncements(root));
    });
  });
  card.querySelectorAll("[data-delete]").forEach((button) => {
    button.addEventListener("click", async () => {
      const confirmed = await confirmDialog({
        title: t("common.delete"),
        message: t("admin.ann_delete_confirm"),
        confirmText: t("common.delete"),
        danger: true,
      });
      if (!confirmed) return;
      try {
        await api.del("/api/admin/announcements/" + encodeURIComponent(button.dataset.delete));
        toast(t("admin.ann_deleted"), "success");
        renderAnnouncements(root);
      } catch (error) {
        toastError(error);
      }
    });
  });
}

function openAnnouncementEditor(item, onSaved) {
  const editing = Boolean(item);
  const model = editing
    ? JSON.parse(JSON.stringify(item))
    : {
        title: { en: "", "zh-CN": "" },
        content: { en: "", "zh-CN": "" },
        level: "info",
        enabled: true,
        dismissible: true,
        allow_html: false,
      };
  if (!model.title) model.title = {};
  if (!model.content) model.content = {};

  const form = document.createElement("form");
  form.className = "stack";
  const switches = document.createElement("div");
  switches.className = "switch-grid";
  const makeSwitch = (key, labelKey) => {
    const label = document.createElement("label");
    label.className = "switch";
    const input = document.createElement("input");
    input.type = "checkbox";
    input.checked = Boolean(model[key]);
    input.addEventListener("change", () => {
      model[key] = input.checked;
    });
    const track = document.createElement("span");
    track.className = "track";
    const text = document.createElement("span");
    text.textContent = t(labelKey);
    label.appendChild(input);
    label.appendChild(track);
    label.appendChild(text);
    switches.appendChild(label);
  };
  makeSwitch("enabled", "admin.ann_enabled");
  makeSwitch("dismissible", "admin.ann_dismissible");
  makeSwitch("allow_html", "admin.ann_allow_html");
  form.appendChild(switches);

  const levelField = document.createElement("div");
  levelField.className = "field";
  levelField.innerHTML = "<label>" + escapeHtml(t("admin.ann_level")) + "</label>";
  const level = document.createElement("select");
  level.className = "select";
  [
    ["info", t("admin.ann_level_info")],
    ["warning", t("admin.ann_level_warning")],
    ["critical", t("admin.ann_level_critical")],
  ].forEach(([value, label]) => {
    const option = document.createElement("option");
    option.value = value;
    option.textContent = label;
    if ((model.level || "info") === value) option.selected = true;
    level.appendChild(option);
  });
  level.addEventListener("change", () => {
    model.level = level.value;
  });
  levelField.appendChild(level);
  form.appendChild(levelField);

  const titleGroup = document.createElement("div");
  titleGroup.className = "field";
  titleGroup.innerHTML = "<label>" + escapeHtml(t("admin.ann_title_field")) + "</label>";
  getSupported().forEach((locale) => {
    const row = document.createElement("div");
    row.className = "inline-field";
    row.innerHTML = '<span class="badge" style="min-width:54px;justify-content:center">' + escapeHtml(locale) + "</span>";
    const input = document.createElement("input");
    input.className = "input";
    input.value = model.title[locale] || "";
    input.addEventListener("input", () => {
      model.title[locale] = input.value;
    });
    row.appendChild(input);
    titleGroup.appendChild(row);
  });
  form.appendChild(titleGroup);

  let active = getSupported().includes(getLocale()) ? getLocale() : getSupported()[0];
  const contentGroup = document.createElement("div");
  contentGroup.className = "field";
  contentGroup.innerHTML =
    "<label>" +
    escapeHtml(t("admin.ann_content")) +
    '</label><span class="hint">' +
    escapeHtml(t("admin.markdown_hint")) +
    "</span>";
  const tabs = document.createElement("div");
  tabs.className = "locale-tabs";
  const textarea = document.createElement("textarea");
  textarea.className = "textarea";
  textarea.style.minHeight = "200px";
  const buttons = {};
  const sync = () => {
    textarea.value = model.content[active] || "";
    Object.entries(buttons).forEach(([locale, button]) => {
      button.classList.toggle("is-active", locale === active);
    });
  };
  getSupported().forEach((locale) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "locale-tab";
    button.textContent = locale;
    button.addEventListener("click", () => {
      model.content[active] = textarea.value;
      active = locale;
      sync();
    });
    buttons[locale] = button;
    tabs.appendChild(button);
  });
  textarea.addEventListener("input", () => {
    model.content[active] = textarea.value;
  });
  sync();
  const preview = document.createElement("button");
  preview.type = "button";
  preview.className = "btn btn-ghost btn-sm";
  preview.textContent = t("admin.ann_preview");
  preview.addEventListener("click", () => {
    model.content[active] = textarea.value;
    const body = document.createElement("div");
    body.className = "md-body";
    body.innerHTML = renderMarkdown(model.content[active] || "");
    openDialog({ title: t("admin.ann_preview"), body, size: "lg" });
  });
  const tabRow = document.createElement("div");
  tabRow.className = "row gap-1 items-center";
  tabRow.appendChild(tabs);
  tabRow.appendChild(preview);
  contentGroup.appendChild(tabRow);
  contentGroup.appendChild(textarea);
  form.appendChild(contentGroup);

  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.className = "btn btn-ghost";
  cancel.textContent = t("common.cancel");
  const save = document.createElement("button");
  save.type = "button";
  save.className = "btn";
  save.textContent = t("common.save");

  const dialog = openDialog({
    title: editing ? t("admin.ann_edit") : t("admin.ann_create"),
    body: form,
    footer: [cancel, save],
    size: "lg",
  });
  cancel.addEventListener("click", () => dialog.close());
  save.addEventListener("click", async () => {
    model.content[active] = textarea.value;
    if (!getSupported().some((locale) => (model.title[locale] || "").trim())) {
      toast(t("errors.validation_failed"), "error");
      return;
    }
    if (!getSupported().some((locale) => (model.content[locale] || "").trim())) {
      toast(t("errors.validation_failed"), "error");
      return;
    }
    if (model.allow_html) {
      // Raw HTML announcements reach every user; publish them only after a
      // fresh administrator password confirmation.
      const password = await passwordPrompt({
        title: t("admin.confirm_password_title"),
        message: t("admin.ann_allow_html_confirm"),
        confirmText: t("common.confirm"),
      });
      if (!password) return;
      model.admin_password = password;
    }
    setBusy(save, true, t("common.saving"));
    try {
      if (editing) {
        await api.put("/api/admin/announcements/" + encodeURIComponent(item.id), model);
      } else {
        await api.post("/api/admin/announcements", model);
      }
      toast(t("admin.ann_saved"), "success");
      dialog.close();
      onSaved();
    } catch (error) {
      toastError(error);
    } finally {
      setBusy(save, false);
    }
  });
}

/* ---------------------------------------------------------------- upstreams */
function inputField(labelKey, value, options = {}) {
  const wrapper = document.createElement("div");
  wrapper.className = "field";
  wrapper.innerHTML = "<label>" + escapeHtml(t(labelKey)) + "</label>";
  const input = document.createElement("input");
  input.className = "input";
  input.type = options.type || "text";
  input.value = value === undefined || value === null ? "" : String(value);
  if (options.placeholder) input.placeholder = options.placeholder;
  if (options.disabled) input.disabled = true;
  wrapper.appendChild(input);
  if (options.hint) {
    const hint = document.createElement("span");
    hint.className = "hint";
    hint.textContent = t(options.hint);
    wrapper.appendChild(hint);
  }
  return { wrapper, input };
}

function selectFieldDom(labelKey, value, choices) {
  const wrapper = document.createElement("div");
  wrapper.className = "field";
  wrapper.innerHTML = "<label>" + escapeHtml(t(labelKey)) + "</label>";
  const select = document.createElement("select");
  select.className = "select";
  choices.forEach(([optionValue, label]) => {
    const option = document.createElement("option");
    option.value = optionValue;
    option.textContent = label;
    if (String(value || "") === optionValue) option.selected = true;
    select.appendChild(option);
  });
  wrapper.appendChild(select);
  return { wrapper, select };
}

function switchDom(labelKey, checked) {
  const label = document.createElement("label");
  label.className = "switch";
  const input = document.createElement("input");
  input.type = "checkbox";
  input.checked = Boolean(checked);
  const track = document.createElement("span");
  track.className = "track";
  const text = document.createElement("span");
  text.textContent = t(labelKey);
  label.appendChild(input);
  label.appendChild(track);
  label.appendChild(text);
  return { label, input };
}

export async function renderUpstreams(root) {
  loading(root);
  const data = await api.get("/api/admin/upstreams");
  const items = data.upstreams || [];
  root.innerHTML = "";
  pageHeader(root, "admin.up_title", "admin.up_desc", [
    actionButton("admin.up_add", "", () => openUpstreamEditor(null, data, () => renderUpstreams(root))),
  ]);
  const card = document.createElement("div");
  card.className = "card";
  card.innerHTML =
    '<div class="table-wrap"><table class="data"><thead><tr><th>' +
    escapeHtml(t("common.name")) +
    "</th><th>" +
    escapeHtml(t("admin.up_key")) +
    "</th><th>" +
    escapeHtml(t("admin.up_configured")) +
    "</th><th>" +
    escapeHtml(t("common.status")) +
    "</th><th></th></tr></thead><tbody>" +
    (items.length
      ? items
          .map((item) => {
            const configured = item.client_id && item.authorization_url && item.token_url && item.userinfo_url;
            return (
              '<tr><td><div class="row items-center gap-1 upstream-cell">' +
              iconMarkup(item.icon, "channel-icon") +
              '<div class="upstream-text"><strong class="upstream-name">' +
              escapeHtml(item.name || t("admin.up_untitled")) +
              '</strong><div class="small muted upstream-meta">' +
              escapeHtml(item.scopes || "") +
              '</div></div></div></td><td><span class="mono truncate" style="max-width:150px">' +
              escapeHtml(item.key) +
              "</span></td><td>" +
              (configured
                ? '<span class="badge badge-success">' + escapeHtml(t("admin.up_configured")) + "</span>"
                : '<span class="badge badge-warning">' + escapeHtml(t("admin.up_not_configured")) + "</span>") +
              '</td><td><label class="switch"><input type="checkbox" data-upstream-toggle="' +
              escapeHtml(item.id) +
              '"' +
              (item.enabled ? " checked" : "") +
              '><span class="track"></span><span class="small">' +
              escapeHtml(item.enabled ? t("common.enabled") : t("common.disabled")) +
              '</span></label></td><td class="actions"><button class="btn btn-ghost btn-sm" data-edit="' +
              escapeHtml(item.id) +
              '">' +
              escapeHtml(t("common.edit")) +
              '</button><button class="btn btn-danger-ghost btn-sm" data-delete="' +
              escapeHtml(item.id) +
              '">' +
              escapeHtml(t("common.delete")) +
              "</button></td></tr>"
            );
          })
          .join("")
      : emptyRow(5, "admin.up_empty")) +
    "</tbody></table></div>";
  root.appendChild(card);
  card.querySelectorAll("[data-edit]").forEach((button) => {
    button.addEventListener("click", () => {
      const item = items.find((entry) => entry.id === button.dataset.edit);
      openUpstreamEditor(item, data, () => renderUpstreams(root));
    });
  });

  card.querySelectorAll("[data-upstream-toggle]").forEach((input) => {
    input.addEventListener("change", async () => {
      const enabled = input.checked;
      input.disabled = true;
      try {
        await api.post(
          "/api/admin/upstreams/" + encodeURIComponent(input.dataset.upstreamToggle) + "/enabled",
          { enabled }
        );
        toast(t("common.success"), "success");
        renderUpstreams(root);
      } catch (error) {
        input.checked = !enabled;
        toastError(error);
      } finally {
        input.disabled = false;
      }
    });
  });

  card.querySelectorAll("[data-delete]").forEach((button) => {
    button.addEventListener("click", async () => {
      const confirmed = await confirmDialog({
        title: t("common.delete"),
        message: t("admin.up_delete_confirm"),
        confirmText: t("common.delete"),
        danger: true,
      });
      if (!confirmed) return;
      const password = await passwordPrompt({
        title: t("admin.up_delete"),
        message: t("admin.up_delete_confirm"),
        confirmText: t("common.delete"),
      });
      if (!password) return;
      try {
        await api.del("/api/admin/upstreams/" + encodeURIComponent(button.dataset.delete), {
          json: { password },
        });
        toast(t("admin.up_deleted"), "success");
        renderUpstreams(root);
      } catch (error) {
        toastError(error);
      }
    });
  });
}

function iconMarkup(icon, className) {
  const cls = className || "channel-icon";
  if (icon === "github") return '<span class="' + cls + '">' + icons.github + "</span>";
  if (icon === "microsoft") return '<span class="' + cls + '">' + icons.microsoft + "</span>";
  if (typeof icon === "string" && (/^https?:\/\//i.test(icon) || icon.startsWith("/"))) {
    return '<span class="' + cls + '"><img src="' + escapeHtml(icon) + '" alt=""></span>';
  }
  return '<span class="' + cls + '">' + icons.globe + "</span>";
}

function channelIconEditor(model, refresh) {
  const wrapper = document.createElement("div");
  wrapper.className = "field";
  const label = document.createElement("label");
  label.textContent = t("admin.up_icon");
  wrapper.appendChild(label);

  const row = document.createElement("div");
  row.className = "icon-editor";
  const preview = document.createElement("div");
  preview.className = "icon-preview";
  preview.innerHTML = iconMarkup(model.icon, "icon-preview-inner");
  row.appendChild(preview);

  const side = document.createElement("div");
  side.className = "icon-editor-fields";
  const presets = ["generic", "github", "microsoft"];
  const isCustomIcon = () => model.icon === "" || !presets.includes(model.icon);
  const preset = document.createElement("select");
  preset.className = "select";
  [
    ["generic", "Generic"],
    ["github", "GitHub"],
    ["microsoft", "Microsoft"],
    ["custom", t("admin.up_icon_custom")],
  ].forEach(([value, text]) => {
    const option = document.createElement("option");
    option.value = value;
    option.textContent = text;
    const custom = isCustomIcon();
    if ((value === "custom" && custom) || (value !== "custom" && value === model.icon)) {
      option.selected = true;
    }
    preset.appendChild(option);
  });
  preset.addEventListener("change", () => {
    if (preset.value === "custom") {
      model.icon = "";
    } else {
      model.icon = preset.value;
    }
    refresh();
  });
  side.appendChild(preset);

  if (isCustomIcon()) {
    const urlInput = document.createElement("input");
    urlInput.className = "input mt-1";
    urlInput.placeholder = t("admin.up_icon_url");
    urlInput.value = /^(https?:\/\/|\/)/i.test(model.icon) ? model.icon : "";
    urlInput.addEventListener("input", () => {
      model.icon = urlInput.value.trim();
      preview.innerHTML = iconMarkup(model.icon, "icon-preview-inner");
    });
    side.appendChild(urlInput);

    const actions = document.createElement("div");
    actions.className = "row gap-1 mt-1";
    const upload = document.createElement("button");
    upload.type = "button";
    upload.className = "btn btn-ghost btn-sm";
    upload.textContent = t("admin.up_icon_upload");
    const clear = document.createElement("button");
    clear.type = "button";
    clear.className = "btn btn-ghost btn-sm";
    clear.textContent = t("admin.up_icon_clear");
    clear.addEventListener("click", () => {
      model.icon = "generic";
      refresh();
    });
    const file = document.createElement("input");
    file.type = "file";
    file.accept = "image/png,image/jpeg,image/webp,image/gif";
    file.className = "hidden";
    upload.addEventListener("click", () => file.click());
    file.addEventListener("change", async () => {
      const selected = file.files && file.files[0];
      if (!selected) return;
      if (selected.size > 1024 * 1024) {
        toast(t("errors.file_too_large"), "error");
        file.value = "";
        return;
      }
      const form = new FormData();
      form.append("file", selected);
      setBusy(upload, true, t("common.loading"));
      try {
        const result = await api.upload("/api/admin/upstreams/icon", form);
        model.icon = result.url;
        toast(t("admin.up_icon_uploaded"), "success");
        refresh();
      } catch (error) {
        toastError(error);
      } finally {
        setBusy(upload, false);
        file.value = "";
      }
    });
    actions.appendChild(upload);
    actions.appendChild(clear);
    side.appendChild(actions);
    side.appendChild(file);
  }
  row.appendChild(side);
  wrapper.appendChild(row);
  const hint = document.createElement("span");
  hint.className = "hint";
  hint.textContent = t("admin.up_icon_hint");
  wrapper.appendChild(hint);
  return wrapper;
}

function openUpstreamEditor(item, data, onSaved) {
  const editing = Boolean(item);
  const model = editing
    ? JSON.parse(JSON.stringify(item))
    : {
        key: "",
        name: "",
        preset: "custom",
        icon: "generic",
        enabled: false,
        client_id: "",
        client_secret: "",
        client_secret_clear: false,
        authorization_url: "",
        token_url: "",
        userinfo_url: "",
        email_url: "",
        scopes: "",
        auth_style: "post",
        pkce: false,
        auto_register: true,
        trust_email: false,
        extra_authorize_params: "",
        mapping: { id: "sub", username: "preferred_username", name: "name", email: "email", email_verified: "email_verified", avatar: "picture" },
      };

  const form = document.createElement("div");
  form.className = "stack";

  if (!editing) {
    const presetField = selectFieldDom("admin.up_preset", "github", [
      ["github", "GitHub"],
      ["microsoft", "Microsoft"],
      ["custom", t("admin.up_preset_custom")],
    ]);
    presetField.select.addEventListener("change", () => {
      const preset = data.presets[presetField.select.value];
      if (preset) {
        Object.keys(preset).forEach((key) => {
          if (key !== "id" && key !== "created_at" && key !== "updated_at") model[key] = preset[key];
        });
        model.preset = presetField.select.value;
        if (!model.key) model.key = presetField.select.value;
        if (!model.name) model.name = preset.name;
      }
      fill();
    });
    form.appendChild(presetField.wrapper);
    const presetHint = document.createElement("div");
    presetHint.className = "help-block";
    presetHint.textContent = t("admin.up_preset_hint");
    form.appendChild(presetHint);
  }

  const container = document.createElement("div");
  form.appendChild(container);

  const fill = () => {
    container.innerHTML = "";
    const keyField = inputField("admin.up_key", model.key, {
      disabled: editing,
      hint: editing ? undefined : "admin.up_key_hint",
    });
    keyField.input.addEventListener("input", () => {
      model.key = keyField.input.value;
    });
    container.appendChild(keyField.wrapper);
    const nameField = inputField("admin.up_name", model.name);
    nameField.input.addEventListener("input", () => {
      model.name = nameField.input.value;
    });
    container.appendChild(nameField.wrapper);
    container.appendChild(channelIconEditor(model, fill));

    const toggles = document.createElement("div");
    toggles.className = "switch-grid";
    [
      ["enabled", "admin.up_enabled"],
      ["pkce", "admin.up_pkce"],
      ["auto_register", "admin.up_auto_register"],
      ["trust_email", "admin.up_trust_email"],
    ].forEach(([key, labelKey]) => {
      const control = switchDom(labelKey, model[key]);
      control.input.addEventListener("change", () => {
        model[key] = control.input.checked;
      });
      toggles.appendChild(control.label);
    });
    container.appendChild(toggles);

    const idField = inputField("admin.up_client_id", model.client_id);
    idField.input.addEventListener("input", () => {
      model.client_id = idField.input.value;
    });
    container.appendChild(idField.wrapper);
    // Client secret: a regular password field with the same eye toggle used on
    // the login page, so the stored value can actually be inspected.
    const secretWrapper = document.createElement("div");
    secretWrapper.className = "field";
    secretWrapper.innerHTML =
      "<label>" + escapeHtml(t("admin.up_client_secret")) + "</label>";
    const secretWrap = document.createElement("div");
    secretWrap.className = "password-wrap";
    const secretInput = document.createElement("input");
    secretInput.className = "input";
    secretInput.type = "password";
    secretInput.autocomplete = "off";
    secretInput.value = model.client_secret || "";
    secretWrap.appendChild(secretInput);
    const secretEye = document.createElement("button");
    secretEye.type = "button";
    secretEye.className = "password-toggle";
    secretEye.setAttribute("aria-label", t("admin.up_secret_show"));
    secretEye.innerHTML = icons.eye;
    secretEye.addEventListener("click", (event) => {
      event.preventDefault();
      const show = secretInput.type === "password";
      secretInput.type = show ? "text" : "password";
      secretEye.innerHTML = show ? icons.eyeOff : icons.eye;
    });
    secretWrap.appendChild(secretEye);
    secretWrapper.appendChild(secretWrap);
    const secretHint = document.createElement("span");
    secretHint.className = "hint";
    secretHint.textContent = "";
    secretWrapper.appendChild(secretHint);
    container.appendChild(secretWrapper);
    let secretLoaded = false;
    secretInput.addEventListener("input", () => {
      model.client_secret = secretInput.value;
      if (!secretLoaded) {
        // Typing a replacement hides the "unlock to view" hint.
        if (secretInput.value) secretHint.textContent = "";
        return;
      }
      // An unlocked field that is emptied really deletes the stored secret,
      // instead of silently keeping the old one.
      if (!secretInput.value) {
        model.client_secret_clear = true;
        secretHint.textContent = t("admin.up_secret_will_clear");
      } else {
        model.client_secret_clear = false;
        secretHint.textContent = "";
      }
    });

    if (editing && model.client_secret_set) {
      // The list endpoint never returns secrets; once the administrator has
      // unlocked sensitive settings, load the stored value into the editor.
      secretHint.textContent = t("admin.up_secret_locked");
      api
        .post("/api/admin/upstreams/" + encodeURIComponent(item.id) + "/secret")
        .then((result) => {
          const value =
            result && typeof result.client_secret === "string" ? result.client_secret : "";
          if (!value) return;
          model.client_secret = value;
          model.client_secret_clear = false;
          secretLoaded = true;
          secretInput.value = value;
          secretHint.textContent = "";
        })
        .catch((error) => {
          if (error && error.code === "unlock_required") {
            secretHint.textContent = t("admin.up_secret_locked");
          }
        });
    }

    const discovery = document.createElement("div");
    discovery.className = "form-section";
    discovery.innerHTML =
      '<div class="form-section-title">' +
      escapeHtml(t("admin.up_discover")) +
      '</div><div class="form-section-desc">' +
      escapeHtml(t("admin.up_discover_issuer")) +
      "</div>";
    const discoveryRow = document.createElement("div");
    discoveryRow.className = "row gap-1";
    const issuerInput = document.createElement("input");
    issuerInput.className = "input";
    issuerInput.placeholder = "https://login.microsoftonline.com/common/v2.0";
    issuerInput.style.flex = "1 1 260px";
    const discoverButton = document.createElement("button");
    discoverButton.type = "button";
    discoverButton.className = "btn btn-ghost";
    discoverButton.textContent = t("admin.up_discover_btn");
    discoverButton.addEventListener("click", async () => {
      if (!issuerInput.value.trim()) {
        toast(t("errors.validation_failed"), "error");
        return;
      }
      setBusy(discoverButton, true, t("common.loading"));
      try {
        const result = await api.post("/api/admin/upstreams/discover", { issuer: issuerInput.value.trim() });
        model.authorization_url = result.authorization_endpoint || model.authorization_url;
        model.token_url = result.token_endpoint || model.token_url;
        model.userinfo_url = result.userinfo_endpoint || model.userinfo_url;
        if (Array.isArray(result.scopes_supported) && result.scopes_supported.length) {
          model.scopes = result.scopes_supported.join(" ");
        }
        fill();
        toast(t("admin.up_discovered"), "success");
      } catch (error) {
        toastError(error);
      } finally {
        setBusy(discoverButton, false);
      }
    });
    discoveryRow.appendChild(issuerInput);
    discoveryRow.appendChild(discoverButton);
    discovery.appendChild(discoveryRow);
    container.appendChild(discovery);

    [
      ["authorization_url", "admin.up_auth_url"],
      ["token_url", "admin.up_token_url"],
      ["userinfo_url", "admin.up_userinfo_url"],
      ["email_url", "admin.up_email_url"],
      ["scopes", "admin.up_scopes"],
      ["extra_authorize_params", "admin.up_extra"],
    ].forEach(([key, labelKey]) => {
      const field = inputField(labelKey, model[key], key === "extra_authorize_params" ? { hint: "admin.up_extra_hint" } : {});
      field.input.addEventListener("input", () => {
        model[key] = field.input.value;
      });
      container.appendChild(field.wrapper);
    });

    const styleField = selectFieldDom("admin.up_auth_style", model.auth_style, [
      ["post", "client_secret_post"],
      ["basic", "client_secret_basic"],
    ]);
    styleField.select.addEventListener("change", () => {
      model.auth_style = styleField.select.value;
    });
    container.appendChild(styleField.wrapper);

    const mappingTitle = document.createElement("div");
    mappingTitle.className = "form-section-title mt-2";
    mappingTitle.textContent = t("admin.up_mapping");
    container.appendChild(mappingTitle);
    const mappingHint = document.createElement("div");
    mappingHint.className = "form-section-desc";
    mappingHint.textContent = t("admin.up_mapping_hint");
    container.appendChild(mappingHint);
    if (!model.mapping || typeof model.mapping !== "object") model.mapping = {};
    [
      ["id", "admin.up_mapping_id"],
      ["username", "admin.up_mapping_username"],
      ["name", "admin.up_mapping_name"],
      ["email", "admin.up_mapping_email"],
      ["email_verified", "admin.up_mapping_verified"],
      ["avatar", "admin.up_mapping_avatar"],
    ].forEach(([key, labelKey]) => {
      const field = inputField(labelKey, model.mapping[key]);
      field.input.addEventListener("input", () => {
        model.mapping[key] = field.input.value;
      });
      container.appendChild(field.wrapper);
    });
  };

  fill();

  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.className = "btn btn-ghost";
  cancel.textContent = t("common.cancel");
  const save = document.createElement("button");
  save.type = "button";
  save.className = "btn";
  save.textContent = t("common.save");
  const dialog = openDialog({
    title: editing ? t("admin.up_edit") : t("admin.up_add"),
    body: form,
    footer: [cancel, save],
    size: "xl",
  });
  cancel.addEventListener("click", () => dialog.close());
  save.addEventListener("click", async () => {
    // Incomplete entries may be stored as drafts, but never enabled: enabling
    // is what would break sign-in for users.
    const complete = Boolean(
      model.client_id &&
        model.authorization_url &&
        model.token_url &&
        model.userinfo_url &&
        model.scopes
    );
    let draft = false;
    if (!complete && model.enabled) {
      model.enabled = false;
      draft = true;
    }
    setBusy(save, true, t("common.saving"));
    try {
      if (editing) {
        await api.put("/api/admin/upstreams/" + encodeURIComponent(item.id), model);
      } else {
        await api.post("/api/admin/upstreams", model);
      }
      toast(draft ? t("admin.saved_draft") : t("admin.up_saved"), "success");
      dialog.close();
      onSaved();
    } catch (error) {
      toastError(error);
    } finally {
      setBusy(save, false);
    }
  });
}

/* ------------------------------------------------------------------ clients */
export async function renderClients(root, sections) {
  loading(root);
  const settings = (sections && sections.applications) || {};
  const data = await api.get("/api/admin/clients");
  const items = data.clients || [];
  root.innerHTML = "";
  pageHeader(root, "admin.cl_title", "admin.cl_desc", [
    actionButton("admin.cl_create", "", () => openClientEditor(null, () => renderClients(root, sections))),
  ]);
  root.appendChild(renderApplicationSettings(settings, root, sections));

  const filters = [
    ["all", "admin.cl_filter_all"],
    ["enabled", "admin.cl_filter_enabled"],
    ["disabled", "admin.cl_filter_disabled"],
    ["pending", "admin.cl_filter_pending"],
    ["rejected", "admin.cl_filter_rejected"],
  ];
  const toolbar = document.createElement("div");
  toolbar.className = "tabs tabs-scroll mb-2";
  const listCard = document.createElement("div");
  listCard.className = "card";
  root.appendChild(toolbar);
  root.appendChild(listCard);
  let active = "all";

  const renderTable = (rows) => {
    listCard.innerHTML =
      '<div class="batch-bar hidden" id="clients-batch"><span id="clients-batch-count"></span>' +
      '<button class="btn btn-ghost btn-sm" type="button" data-client-batch="approve">' +
      escapeHtml(t("admin.cl_approve")) +
      '</button><button class="btn btn-ghost btn-sm" type="button" data-client-batch="reject">' +
      escapeHtml(t("admin.cl_reject")) +
      '</button><button class="btn btn-ghost btn-sm" type="button" data-client-batch="enable">' +
      escapeHtml(t("common.enable")) +
      '</button><button class="btn btn-ghost btn-sm" type="button" data-client-batch="disable">' +
      escapeHtml(t("common.disable")) +
      '</button><button class="btn btn-danger-ghost btn-sm" type="button" data-client-batch="delete">' +
      escapeHtml(t("common.delete")) +
      "</button></div>" +
      '<div class="table-wrap"><table class="data"><thead><tr><th class="select-col"><input type="checkbox" data-client-all></th><th>' +
      escapeHtml(t("admin.cl_name")) +
      "</th><th>" +
      escapeHtml(t("admin.cl_id")) +
      "</th><th>" +
      escapeHtml(t("admin.cl_scopes")) +
      "</th><th>" +
      escapeHtml(t("common.status")) +
      "</th><th></th></tr></thead><tbody>" +
      (rows.length
        ? rows
            .map((item) => {
              const review = item.review_status || "approved";
              const badges = [];
              if (review === "pending") {
                badges.push(
                  '<span class="badge badge-warning">' + escapeHtml(t("admin.cl_pending")) + "</span>"
                );
              } else if (review === "rejected") {
                badges.push(
                  '<span class="badge badge-danger">' + escapeHtml(t("admin.cl_rejected")) + "</span>"
                );
              } else if (item.enabled) {
                badges.push(
                  '<span class="badge badge-success">' + escapeHtml(t("common.enabled")) + "</span>"
                );
              } else {
                badges.push(
                  '<span class="badge">' + escapeHtml(t("common.disabled")) + "</span>"
                );
              }
              if (item.certification) {
                badges.push(
                  '<span class="badge badge-primary">' +
                    escapeHtml(t("admin.cl_certified_badge", { label: item.certification })) +
                    "</span>"
                );
              }
              if (item.owner_user_id) {
                badges.push(
                  '<span class="badge">' +
                    escapeHtml(t("admin.cl_owner", { name: item.owner_username || item.owner_user_id })) +
                    "</span>"
                );
              }
              const actions = [];
              if (review === "pending") {
                actions.push(
                  '<button class="btn btn-ghost btn-sm" data-approve="' +
                    escapeHtml(String(item.id)) +
                    '">' +
                    escapeHtml(t("admin.cl_approve")) +
                    "</button>",
                  '<button class="btn btn-danger-ghost btn-sm" data-reject="' +
                    escapeHtml(String(item.id)) +
                    '">' +
                    escapeHtml(t("admin.cl_reject")) +
                    "</button>"
                );
              } else {
                if (review === "rejected") {
                  actions.push(
                    '<button class="btn btn-ghost btn-sm" data-approve="' +
                      escapeHtml(String(item.id)) +
                      '">' +
                      escapeHtml(t("admin.cl_approve")) +
                      "</button>"
                  );
                }
                actions.push(
                  '<button class="btn btn-ghost btn-sm" data-edit="' +
                    escapeHtml(String(item.id)) +
                    '">' +
                    escapeHtml(t("common.edit")) +
                    "</button>",
                  '<button class="btn btn-ghost btn-sm" data-rotate="' +
                    escapeHtml(String(item.id)) +
                    '">' +
                    escapeHtml(t("admin.cl_rotate")) +
                    "</button>",
                  '<button class="btn btn-danger-ghost btn-sm" data-delete="' +
                    escapeHtml(String(item.id)) +
                    '">' +
                    escapeHtml(t("common.delete")) +
                    "</button>"
                );
              }
              const logo = item.logo ? String(item.logo) : "";
              const initial = String(item.name || "?").trim().charAt(0).toUpperCase() || "?";
              const appIcon = logo
                ? '<img class="channel-icon" src="' + escapeHtml(logo) + '" alt="">'
                : '<span class="client-icon">' + escapeHtml(initial) + "</span>";
              return (
                '<tr><td class="select-col"><input type="checkbox" data-client-pick value="' +
                escapeHtml(String(item.id)) +
                '"></td><td class="client-cell"><div class="client-inline">' +
                appIcon +
                '<div class="client-text"><strong class="client-name">' +
                escapeHtml(item.name || t("admin.cl_untitled")) +
                '</strong><div class="small muted client-desc">' +
                escapeHtml(item.description || "") +
                '</div></div></div></td><td><span class="mono truncate" style="max-width:180px">' +
                escapeHtml(item.client_id) +
                '</span></td><td class="small"><span class="client-scopes">' +
                escapeHtml((item.scopes || []).join(" ")) +
                '</span></td><td class="small"><div class="row gap-1 wrap">' +
                badges.join("") +
                '</div>' +
                (item.review_note
                  ? '<div class="muted mt-1">' + escapeHtml(item.review_note) + "</div>"
                  : "") +
                '</td><td class="actions">' +
                actions.join("") +
                "</td></tr>"
              );
            })
            .join("")
        : emptyRow(6, "admin.cl_empty")) +
      "</tbody></table></div>";

    listCard.querySelectorAll("[data-edit]").forEach((button) => {
      button.addEventListener("click", () => {
        const item = rows.find((entry) => String(entry.id) === button.dataset.edit);
        openClientEditor(item, () => renderClients(root, sections));
      });
    });
    listCard.querySelectorAll("[data-approve]").forEach((button) => {
      button.addEventListener("click", () => openReviewDialog(button.dataset.approve, "approved", () => renderClients(root, sections)));
    });
    listCard.querySelectorAll("[data-reject]").forEach((button) => {
      button.addEventListener("click", () => openReviewDialog(button.dataset.reject, "rejected", () => renderClients(root, sections)));
    });
    listCard.querySelectorAll("[data-rotate]").forEach((button) => {
      button.addEventListener("click", async () => {
        const confirmed = await confirmDialog({
          title: t("admin.cl_rotate"),
          message: t("admin.cl_rotate_confirm"),
          confirmText: t("admin.cl_rotate"),
          danger: true,
        });
        if (!confirmed) return;
        try {
          const result = await api.post(
            "/api/admin/clients/" + encodeURIComponent(button.dataset.rotate) + "/secret"
          );
          showClientSecret(result.secret);
          renderClients(root, sections);
        } catch (error) {
          toastError(error);
        }
      });
    });
    listCard.querySelectorAll("[data-delete]").forEach((button) => {
      button.addEventListener("click", async () => {
        const confirmed = await confirmDialog({
          title: t("common.delete"),
          message: t("admin.cl_delete_confirm"),
          confirmText: t("common.delete"),
          danger: true,
        });
        if (!confirmed) return;
        const password = await passwordPrompt({
          title: t("admin.cl_delete"),
          message: t("admin.cl_delete_confirm"),
          confirmText: t("common.delete"),
        });
        if (!password) return;
        try {
          await api.del("/api/admin/clients/" + encodeURIComponent(button.dataset.delete), {
            json: { password },
          });
          toast(t("admin.cl_deleted"), "success");
          renderClients(root, sections);
        } catch (error) {
          toastError(error);
        }
      });
    });

    // Multi-select, mirroring the users list.
    const selected = new Set();
    const batchBar = listCard.querySelector("#clients-batch");
    const batchCount = listCard.querySelector("#clients-batch-count");
    const updateBatch = () => {
      batchBar.classList.toggle("hidden", selected.size === 0);
      batchCount.textContent = t("admin.batch_selected", { count: selected.size });
    };
    listCard.querySelectorAll("[data-client-pick]").forEach((box) => {
      box.addEventListener("change", () => {
        if (box.checked) selected.add(box.value);
        else selected.delete(box.value);
        updateBatch();
      });
    });
    const allBox = listCard.querySelector("[data-client-all]");
    if (allBox) {
      allBox.addEventListener("change", () => {
        listCard.querySelectorAll("[data-client-pick]").forEach((box) => {
          box.checked = allBox.checked;
          if (box.checked) selected.add(box.value);
          else selected.delete(box.value);
        });
        updateBatch();
      });
    }
    listCard.querySelectorAll("[data-client-batch]").forEach((button) => {
      button.addEventListener("click", async () => {
        if (!selected.size) return;
        const action = button.dataset.clientBatch;
        if (action === "delete") {
          const confirmed = await confirmDialog({
            title: t("admin.cl_batch_delete"),
            message: t("admin.cl_batch_delete_confirm", { count: selected.size }),
            confirmText: t("common.delete"),
            danger: true,
          });
          if (!confirmed) return;
        }
        const password = await passwordPrompt({
          title: t("admin.cl_batch_title"),
          message: t("admin.cl_batch_confirm", { count: selected.size }),
          confirmText: t("common.confirm"),
        });
        if (!password) return;
        setBusy(button, true, t("common.loading"));
        try {
          const result = await api.post("/api/admin/clients/batch", {
            ids: [...selected].map((item) => Number(item)),
            action,
            password,
          });
          toast(t("admin.batch_done", { count: result.affected || 0 }), "success");
          renderClients(root, sections);
        } catch (error) {
          toastError(error);
          setBusy(button, false);
        }
      });
    });
  };

  const applyFilter = () => {
    toolbar.querySelectorAll("button").forEach((button) => {
      button.classList.toggle("is-active", button.dataset.filter === active);
    });
    renderTable(active === "all" ? items : items.filter((item) => {
      const review = item.review_status || "approved";
      if (active === "pending" || active === "rejected") return review === active;
      if (review !== "approved") return false;
      return active === "enabled" ? item.enabled : !item.enabled;
    }));
  };
  filters.forEach(([value, labelKey]) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "tab";
    button.dataset.filter = value;
    button.textContent = t(labelKey);
    button.addEventListener("click", () => {
      active = value;
      applyFilter();
    });
    toolbar.appendChild(button);
  });
  applyFilter();
}

function renderApplicationSettings(settings, root, sections) {
  const card = document.createElement("div");
  card.className = "card";
  card.innerHTML =
    '<div class="card-header"><div><h2>' +
    escapeHtml(t("admin.apps_settings_title")) +
    '</h2><div class="card-desc">' +
    escapeHtml(t("admin.apps_settings_desc")) +
    "</div></div></div>";
  const form = document.createElement("div");
  form.className = "stack";
  const enabled = switchDom("admin.apps_self_service", Boolean(settings.enabled));
  enabled.input.addEventListener("change", () => {
    settings.enabled = enabled.input.checked;
  });
  form.appendChild(enabled.label);
  const approval = switchDom("admin.apps_require_approval", settings.require_approval !== false);
  approval.input.addEventListener("change", () => {
    settings.require_approval = approval.input.checked;
  });
  form.appendChild(approval.label);
  const limit = inputField("admin.apps_max_per_user", String(settings.max_per_user ?? 5), {
    type: "number",
    hint: "admin.apps_max_per_user_hint",
  });
  limit.input.min = "0";
  limit.input.max = "1000";
  limit.input.addEventListener("input", () => {
    settings.max_per_user = Math.max(0, Math.min(1000, Number(limit.input.value) || 0));
  });
  form.appendChild(limit.wrapper);
  const save = document.createElement("button");
  save.type = "button";
  save.className = "btn";
  save.textContent = t("common.save");
  save.addEventListener("click", async () => {
    setBusy(save, true, t("common.saving"));
    try {
      await api.put("/api/admin/settings/applications", settings);
      toast(t("common.success"), "success");
      renderClients(root, sections);
    } catch (error) {
      toastError(error);
    } finally {
      setBusy(save, false);
    }
  });
  const row = document.createElement("div");
  row.className = "row-end mt-2";
  row.appendChild(save);
  form.appendChild(row);
  card.appendChild(form);
  return card;
}

function openReviewDialog(clientId, status, onDone) {
  const body = document.createElement("div");
  const note = document.createElement("div");
  note.className = "field";
  note.innerHTML = "<label>" + escapeHtml(t("admin.cl_review_note")) + "</label>";
  const textarea = document.createElement("textarea");
  textarea.className = "textarea";
  textarea.style.minHeight = "80px";
  textarea.placeholder = t("admin.cl_review_note_placeholder");
  note.appendChild(textarea);
  body.appendChild(note);
  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.className = "btn btn-ghost";
  cancel.textContent = t("common.cancel");
  const confirm = document.createElement("button");
  confirm.type = "button";
  confirm.className = status === "approved" ? "btn" : "btn btn-danger";
  confirm.textContent = status === "approved" ? t("admin.cl_approve") : t("admin.cl_reject");
  const dlg = openDialog({
    title: status === "approved" ? t("admin.cl_approve") : t("admin.cl_reject"),
    body,
    footer: [cancel, confirm],
  });
  cancel.addEventListener("click", () => dlg.close());
  confirm.addEventListener("click", async () => {
    setBusy(confirm, true, t("common.saving"));
    try {
      await api.post("/api/admin/clients/" + encodeURIComponent(clientId) + "/review", {
        status,
        note: textarea.value.trim(),
      });
      toast(t("common.success"), "success");
      dlg.close();
      onDone();
    } catch (error) {
      toastError(error);
      setBusy(confirm, false);
    }
  });
}

function showClientSecret(secret) {
  const body = document.createElement("div");
  body.innerHTML =
    '<p class="muted">' +
    escapeHtml(t("admin.cl_secret_once")) +
    '</p><div class="secret-box" id="secret-value"></div>';
  body.querySelector("#secret-value").textContent = secret;
  const copy = document.createElement("button");
  copy.type = "button";
  copy.className = "btn";
  copy.textContent = t("admin.cl_copy_secret");
  copy.addEventListener("click", () => copyText(secret));
  openDialog({ title: t("admin.cl_secret"), body, footer: [copy] });
}

function openClientEditor(item, onSaved) {
  const editing = Boolean(item);
  const model = editing
    ? {
        ...item,
        redirect_uris: [...(item.redirect_uris || [])],
        post_logout_redirect_uris: [...(item.post_logout_redirect_uris || [])],
        scopes: [...(item.scopes || [])],
      }
    : {
        name: "",
        description: "",
        logo: "",
        certification: "",
        redirect_uris: [""],
        post_logout_redirect_uris: [],
        frontchannel_logout_uri: "",
        backchannel_logout_uri: "",
        scopes: ["openid", "profile", "email"],
        auth_method: "client_secret_post",
        pkce_required: true,
        enabled: true,
      };
  const form = document.createElement("form");
  form.className = "stack";
  const nameField = inputField("admin.cl_name", model.name);
  nameField.input.addEventListener("input", () => {
    model.name = nameField.input.value;
  });
  form.appendChild(nameField.wrapper);
  const descField = inputField("admin.cl_description", model.description);
  descField.input.addEventListener("input", () => {
    model.description = descField.input.value;
  });
  form.appendChild(descField.wrapper);
  const logoField = inputField("admin.cl_logo", model.logo, {
    hint: "admin.cl_logo_hint",
  });
  logoField.input.placeholder = "https://example.com/logo.png";
  logoField.input.addEventListener("input", () => {
    model.logo = logoField.input.value.trim();
  });
  const logoRow = document.createElement("div");
  logoRow.className = "row gap-1 wrap mt-1";
  const uploadLogo = document.createElement("button");
  uploadLogo.type = "button";
  uploadLogo.className = "btn btn-ghost btn-sm";
  uploadLogo.textContent = t("admin.cl_logo_upload");
  const logoFile = document.createElement("input");
  logoFile.type = "file";
  logoFile.accept = "image/png,image/jpeg,image/webp,image/gif";
  logoFile.className = "hidden";
  uploadLogo.addEventListener("click", () => logoFile.click());
  logoFile.addEventListener("change", async () => {
    if (!logoFile.files || !logoFile.files[0]) return;
    const formData = new FormData();
    formData.append("file", logoFile.files[0]);
    setBusy(uploadLogo, true, t("common.loading"));
    try {
      const result = await api.upload("/api/admin/clients/logo", formData);
      model.logo = result.url;
      logoField.input.value = result.url;
      toast(t("common.success"), "success");
    } catch (error) {
      toastError(error);
    } finally {
      setBusy(uploadLogo, false);
      logoFile.value = "";
    }
  });
  logoRow.appendChild(uploadLogo);
  logoRow.appendChild(logoFile);
  logoField.wrapper.appendChild(logoRow);
  form.appendChild(logoField.wrapper);

  const certField = inputField("admin.cl_certification", model.certification || "", {
    hint: "admin.cl_certification_hint",
  });
  certField.input.maxLength = 40;
  certField.input.placeholder = t("admin.cl_certification_placeholder");
  certField.input.addEventListener("input", () => {
    model.certification = certField.input.value;
  });
  form.appendChild(certField.wrapper);

  const redirectGroup = document.createElement("div");
  redirectGroup.className = "field";
  redirectGroup.innerHTML =
    "<label>" +
    escapeHtml(t("admin.cl_redirects")) +
    '</label><span class="hint">' +
    escapeHtml(t("admin.cl_redirects_hint")) +
    "</span>";
  const redirectArea = document.createElement("textarea");
  redirectArea.className = "textarea";
  redirectArea.style.minHeight = "90px";
  redirectArea.value = model.redirect_uris.join("\n");
  redirectArea.addEventListener("input", () => {
    model.redirect_uris = redirectArea.value.split("\n").map((line) => line.trim()).filter(Boolean);
  });
  redirectGroup.appendChild(redirectArea);
  form.appendChild(redirectGroup);

  const logoutGroup = document.createElement("div");
  logoutGroup.className = "field";
  logoutGroup.innerHTML =
    "<label>" +
    escapeHtml(t("admin.cl_logout_redirects")) +
    '</label><span class="hint">' +
    escapeHtml(t("admin.cl_one_per_line")) +
    "</span>";
  const logoutArea = document.createElement("textarea");
  logoutArea.className = "textarea";
  logoutArea.style.minHeight = "70px";
  logoutArea.value = model.post_logout_redirect_uris.join("\n");
  logoutArea.addEventListener("input", () => {
    model.post_logout_redirect_uris = logoutArea.value.split("\n").map((line) => line.trim()).filter(Boolean);
  });
  logoutGroup.appendChild(logoutArea);
  form.appendChild(logoutGroup);

  const frontField = inputField(
    "admin.cl_frontchannel",
    model.frontchannel_logout_uri || "",
    { hint: "admin.cl_frontchannel_hint", placeholder: "https://app.example.com/frontchannel-logout" }
  );
  frontField.input.addEventListener("input", () => {
    model.frontchannel_logout_uri = frontField.input.value.trim();
  });
  form.appendChild(frontField.wrapper);

  const backField = inputField(
    "admin.cl_backchannel",
    model.backchannel_logout_uri || "",
    { hint: "admin.cl_backchannel_hint", placeholder: "https://app.example.com/backchannel-logout" }
  );
  backField.input.addEventListener("input", () => {
    model.backchannel_logout_uri = backField.input.value.trim();
  });
  form.appendChild(backField.wrapper);

  const scopesGroup = document.createElement("div");
  scopesGroup.className = "field";
  scopesGroup.innerHTML =
    "<label>" +
    escapeHtml(t("admin.cl_scopes")) +
    '</label><span class="hint">' +
    escapeHtml(t("admin.cl_scope_hint")) +
    "</span>";
  const scopeBox = document.createElement("div");
  scopeBox.className = "switch-grid";
  ["openid", "profile", "email", "offline_access"].forEach((scope) => {
    const label = document.createElement("label");
    label.className = "checkbox";
    const input = document.createElement("input");
    input.type = "checkbox";
    input.checked = model.scopes.includes(scope);
    input.addEventListener("change", () => {
      if (input.checked) {
        if (!model.scopes.includes(scope)) model.scopes.push(scope);
      } else {
        model.scopes = model.scopes.filter((value) => value !== scope);
      }
    });
    const text = document.createElement("span");
    text.textContent = scope;
    label.appendChild(input);
    label.appendChild(text);
    scopeBox.appendChild(label);
  });
  scopesGroup.appendChild(scopeBox);
  form.appendChild(scopesGroup);

  const method = selectFieldDom("admin.cl_auth_method", model.auth_method, [
    ["client_secret_post", "client_secret_post"],
    ["client_secret_basic", "client_secret_basic"],
    ["none", "none (public client)"],
  ]);
  method.select.addEventListener("change", () => {
    model.auth_method = method.select.value;
  });
  form.appendChild(method.wrapper);

  const toggles = document.createElement("div");
  toggles.className = "switch-grid";
  const pkce = switchDom("admin.cl_pkce", model.pkce_required || model.auth_method === "none");
  pkce.input.disabled = model.auth_method === "none";
  pkce.input.addEventListener("change", () => {
    model.pkce_required = pkce.input.checked;
  });
  toggles.appendChild(pkce.label);
  const enabled = switchDom("admin.cl_enabled", model.enabled);
  enabled.input.addEventListener("change", () => {
    model.enabled = enabled.input.checked;
  });
  toggles.appendChild(enabled.label);
  form.appendChild(toggles);

  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.className = "btn btn-ghost";
  cancel.textContent = t("common.cancel");
  const save = document.createElement("button");
  save.type = "button";
  save.className = "btn";
  save.textContent = t("common.save");
  const dialog = openDialog({
    title: editing ? t("admin.cl_edit") : t("admin.cl_create"),
    body: form,
    footer: [cancel, save],
    size: "lg",
  });
  cancel.addEventListener("click", () => dialog.close());
  save.addEventListener("click", async () => {
    const complete =
      Boolean(model.name) &&
      (model.redirect_uris || []).length > 0 &&
      (model.scopes || []).length > 0;
    let draft = false;
    if (!complete && model.enabled) {
      model.enabled = false;
      draft = true;
    }
    setBusy(save, true, t("common.saving"));
    try {
      if (editing) {
        await api.put("/api/admin/clients/" + encodeURIComponent(item.id), model);
        toast(draft ? t("admin.saved_draft") : t("admin.cl_saved"), "success");
      } else {
        const result = await api.post("/api/admin/clients", model);
        toast(draft ? t("admin.saved_draft") : t("admin.cl_created"), "success");
        if (result.secret) showClientSecret(result.secret);
      }
      dialog.close();
      onSaved();
    } catch (error) {
      toastError(error);
    } finally {
      setBusy(save, false);
    }
  });
}

/* -------------------------------------------------------------------- users */
export async function renderUsers(root) {
  loading(root);
  const data = await api.get("/api/admin/users?page=1&page_size=20");
  root.innerHTML = "";
  const search = document.createElement("input");
  search.className = "input";
  search.style.maxWidth = "320px";
  search.style.width = "260px";
  search.placeholder = t("admin.users_search");
  const searchButton = actionButton("common.search", "btn-ghost", () => {
    loadUsers(root, 1, search.value.trim());
  });
  search.addEventListener("keydown", (event) => {
    if (event.key === "Enter") loadUsers(root, 1, search.value.trim());
  });
  pageHeader(root, "admin.users_title", "admin.users_desc", [search, searchButton]);
  const container = document.createElement("div");
  container.className = "card";
  container.id = "users-card";
  root.appendChild(container);
  renderUsersTable(container, data, 1, "");
}

async function loadUsers(root, page, query) {
  const card = root.querySelector("#users-card");
  if (!card) return;
  card.innerHTML = '<div class="empty">' + escapeHtml(t("common.loading")) + "</div>";
  try {
    const data = await api.get(
      "/api/admin/users?page=" + page + "&page_size=20&q=" + encodeURIComponent(query || "")
    );
    renderUsersTable(card, data, page, query || "");
  } catch (error) {
    card.innerHTML = '<div class="empty">' + escapeHtml(t("common.error")) + "</div>";
    toastError(error);
  }
}

export async function renderSessions(root) {
  loading(root);
  const data = await api.get("/api/admin/sessions?page=1&page_size=50");
  root.innerHTML = "";
  const search = document.createElement("input");
  search.className = "input";
  search.style.maxWidth = "320px";
  search.style.width = "260px";
  search.placeholder = t("admin.sessions_search");
  const searchButton = actionButton("common.search", "btn-ghost", () => {
    loadSessions(root, 1, search.value.trim());
  });
  search.addEventListener("keydown", (event) => {
    if (event.key === "Enter") loadSessions(root, 1, search.value.trim());
  });
  pageHeader(root, "admin.sessions_title", "admin.sessions_desc", [search, searchButton]);
  const container = document.createElement("div");
  container.className = "card";
  container.id = "sessions-card";
  root.appendChild(container);
  renderSessionsTable(container, data, 1, "");
}

async function loadSessions(root, page, query) {
  const card = root.querySelector("#sessions-card");
  if (!card) return;
  card.innerHTML = '<div class="empty">' + escapeHtml(t("common.loading")) + "</div>";
  try {
    const data = await api.get(
      "/api/admin/sessions?page=" + page + "&page_size=50&q=" + encodeURIComponent(query || "")
    );
    renderSessionsTable(card, data, page, query || "");
  } catch (error) {
    card.innerHTML = '<div class="empty">' + escapeHtml(t("common.error")) + "</div>";
    toastError(error);
  }
}

function renderSessionsTable(card, data, page, query) {
  const rows = data.sessions || [];
  const pages = Math.max(1, Math.ceil((data.total || 0) / (data.page_size || 50)));
  card.innerHTML = "";
  const head = document.createElement("div");
  head.className = "card-header";
  head.innerHTML =
    "<div><h2>" +
    escapeHtml(t("admin.sessions_active")) +
    '</h2><div class="card-desc">' +
    escapeHtml(t("admin.sessions_summary", { sessions: data.total || 0, users: data.users || 0 })) +
    "</div></div>";
  card.appendChild(head);

  const batchBar = document.createElement("div");
  batchBar.className = "batch-bar hidden";
  batchBar.innerHTML =
    '<span id="sessions-batch-count"></span><button class="btn btn-danger-ghost btn-sm" type="button" id="sessions-batch-revoke">' +
    escapeHtml(t("admin.sessions_kick")) +
    "</button>";
  card.appendChild(batchBar);
  const wrap = document.createElement("div");
  wrap.className = "table-wrap";
  const table = document.createElement("table");
  table.className = "data";
  table.innerHTML =
    '<thead><tr><th class="select-col"><input type="checkbox" data-session-all></th><th>' +
    escapeHtml(t("admin.logs_actor")) +
    "</th><th>" +
    escapeHtml(t("console.sessions_device")) +
    "</th><th>" +
    escapeHtml(t("common.ip")) +
    "</th><th>" +
    escapeHtml(t("console.sessions_signed_in")) +
    "</th><th>" +
    escapeHtml(t("console.sessions_last_seen")) +
    "</th><th></th></tr></thead>";
  const body = document.createElement("tbody");
  if (!rows.length) {
    body.innerHTML = emptyRow(7, "common.no_data");
  } else {
    rows.forEach((row) => {
      const tr = document.createElement("tr");
      const actor = row.actor_type === "admin"
        ? escapeHtml(t("admin.sessions_admin"))
        : escapeHtml(row.nickname || row.username || "#" + (row.user_id || ""));
      const current = row.current
        ? ' <span class="badge badge-success">' + escapeHtml(t("console.session_current")) + "</span>"
        : "";
      tr.innerHTML =
        '<td class="select-col"><input type="checkbox" data-session-pick value="' +
        escapeHtml(String(row.id)) +
        '"' +
        (row.current ? " disabled" : "") +
        "></td><td><div style=\"font-weight:600\">" +
        actor +
        current +
        '</div><div class="faint small">' +
        escapeHtml(row.username ? "@" + row.username : row.actor_type) +
        "</div></td><td><div>" +
        escapeHtml(row.device) +
        '</div><div class="faint small">' +
        escapeHtml(row.user_agent || "") +
        '</div></td><td class="small muted">' +
        escapeHtml(row.ip || "—") +
        '</td><td class="nowrap small">' +
        formatTime(row.created_at) +
        '</td><td class="nowrap small">' +
        formatTime(row.last_seen) +
        "</td>";
      const cell = document.createElement("td");
      const button = document.createElement("button");
      button.type = "button";
      button.className = "btn btn-danger-ghost btn-sm";
      button.textContent = t("admin.sessions_kick");
      button.disabled = Boolean(row.current);
      button.addEventListener("click", async () => {
        const confirmed = await confirmDialog({
          title: t("admin.sessions_kick"),
          message: t("admin.sessions_kick_confirm", { name: row.username || row.actor_type }),
          confirmText: t("admin.sessions_kick"),
          danger: true,
        });
        if (!confirmed) return;
        const password = await passwordPrompt({
          title: t("admin.sessions_kick"),
          message: t("admin.sessions_kick_confirm", { name: row.username || row.actor_type }),
          confirmText: t("admin.sessions_kick"),
        });
        if (!password) return;
        try {
          await api.post("/api/admin/sessions/" + row.id + "/revoke", { password });
          toast(t("admin.sessions_kicked"), "success");
          loadSessions(card.parentElement, page, query);
        } catch (error) {
          toastError(error);
        }
      });
      cell.appendChild(button);
      tr.appendChild(cell);
      body.appendChild(tr);
    });
  }
  table.appendChild(body);
  wrap.appendChild(table);
  card.appendChild(wrap);
  const selectedSessions = new Set();
  const batchCount = batchBar.querySelector("#sessions-batch-count");
  const updateBatch = () => {
    batchBar.classList.toggle("hidden", selectedSessions.size === 0);
    batchCount.textContent = t("admin.batch_selected", { count: selectedSessions.size });
  };
  body.querySelectorAll("[data-session-pick]").forEach((box) => {
    box.addEventListener("change", () => {
      if (box.checked) selectedSessions.add(box.value);
      else selectedSessions.delete(box.value);
      updateBatch();
    });
  });
  const allSessions = table.querySelector("[data-session-all]");
  if (allSessions) {
    allSessions.addEventListener("change", () => {
      body.querySelectorAll("[data-session-pick]").forEach((box) => {
        if (box.disabled) return;
        box.checked = allSessions.checked;
        if (box.checked) selectedSessions.add(box.value);
        else selectedSessions.delete(box.value);
      });
      updateBatch();
    });
  }
  const batchRevoke = batchBar.querySelector("#sessions-batch-revoke");
  batchRevoke.addEventListener("click", async () => {
    if (!selectedSessions.size) return;
    const password = await passwordPrompt({
      title: t("admin.sessions_kick"),
      message: t("admin.sessions_batch_confirm", { count: selectedSessions.size }),
      confirmText: t("admin.sessions_kick"),
    });
    if (!password) return;
    setBusy(batchRevoke, true, t("common.loading"));
    try {
      const result = await api.post("/api/admin/sessions/batch", {
        ids: [...selectedSessions].map((item) => Number(item)),
        action: "revoke",
        password,
      });
      toast(t("admin.batch_done", { count: result.affected || 0 }), "success");
      loadSessions(card.parentElement, page, query);
    } catch (error) {
      toastError(error);
      setBusy(batchRevoke, false);
    }
  });

  const pager = document.createElement("div");
  pager.className = "pagination";
  const prev = actionButton("common.previous", "btn-ghost btn-sm");
  prev.disabled = page <= 1;
  prev.addEventListener("click", () => loadSessions(card.parentElement, page - 1, query));
  const info = document.createElement("span");
  info.textContent = page + " / " + pages + " · " + (data.total || 0);
  const next = actionButton("common.next", "btn-ghost btn-sm");
  next.disabled = page >= pages;
  next.addEventListener("click", () => loadSessions(card.parentElement, page + 1, query));
  pager.appendChild(prev);
  pager.appendChild(info);
  pager.appendChild(next);
  card.appendChild(pager);
}

function detailList(titleKey, rows, emptyKey) {
  const section = document.createElement("div");
  section.className = "detail-section";
  const title = document.createElement("h3");
  title.textContent = t(titleKey);
  section.appendChild(title);
  if (!rows.length) {
    const empty = document.createElement("div");
    empty.className = "muted small";
    empty.textContent = t(emptyKey);
    section.appendChild(empty);
    return { section, wrap: null, rows };
  }
  const wrap = document.createElement("div");
  wrap.className = "table-wrap";
  section.appendChild(wrap);
  return { section, wrap, rows };
}

function openUserDetail(userId, onChanged) {
  api
    .get("/api/admin/users/" + encodeURIComponent(userId))
    .then((raw) => {
      // Never let one missing field abort the whole dialog: normalise first so
      // older rows (or a partially populated response) still render.
      const data = raw || {};
      data.user = data.user || {};
      data.totp = data.totp || {};
      data.recovery = data.recovery || {};
      data.passkeys = Array.isArray(data.passkeys) ? data.passkeys : [];
      data.identities = Array.isArray(data.identities) ? data.identities : [];
      data.authorizations = Array.isArray(data.authorizations) ? data.authorizations : [];
      data.devices = Array.isArray(data.devices) ? data.devices : [];
      data.recent_logs = Array.isArray(data.recent_logs) ? data.recent_logs : [];
      const body = document.createElement("div");
      body.className = "user-detail";

      const head = document.createElement("div");
      head.className = "user-detail-head";
      head.innerHTML =
        avatarHtml(data.user, "avatar-lg") +
        "<div><div class=\"user-detail-name\">" +
        escapeHtml(data.user.nickname || data.user.username) +
        '</div><div class="muted small">@' +
        escapeHtml(data.user.username) +
        "</div></div>" +
        '<span class="badge ' +
        (data.user.status === "active" ? "badge-success" : "badge-danger") +
        '">' +
        escapeHtml(data.user.status === "active" ? t("common.enabled") : t("common.disabled")) +
        "</span>";
      body.appendChild(head);

      const metrics = document.createElement("div");
      metrics.className = "metric-list";
      metrics.innerHTML =
        '<div class="metric-line"><span>' +
        escapeHtml(t("common.email")) +
        "</span><span>" +
        escapeHtml(data.user.email || "—") +
        "</span></div>" +
        '<div class="metric-line"><span>' +
        escapeHtml(t("admin.users_created")) +
        "</span><span>" +
        formatTime(data.user.created_at, { seconds: false }) +
        "</span></div>" +
        '<div class="metric-line"><span>' +
        escapeHtml(t("admin.ud_sessions")) +
        "</span><span>" +
        escapeHtml(String(data.active_sessions)) +
        "</span></div>";
      body.appendChild(metrics);

      const totpSection = document.createElement("div");
      totpSection.className = "detail-section";
      totpSection.innerHTML =
        "<h3>" +
        escapeHtml(t("console.totp_title")) +
        '</h3><div class="row-between"><span class="badge ' +
        (data.totp.enabled ? "badge-success" : "badge-warning") +
        '">' +
        escapeHtml(data.totp.enabled ? t("console.totp_on") : t("console.totp_off")) +
        "</span></div>";
      if (data.totp.enabled) {
        const reset = document.createElement("button");
        reset.type = "button";
        reset.className = "btn btn-danger-ghost btn-sm mt-1";
        reset.textContent = t("admin.ud_totp_reset");
        reset.addEventListener("click", async () => {
          const confirmed = await confirmDialog({
            title: t("admin.ud_totp_reset"),
            message: t("admin.ud_totp_reset_confirm"),
            confirmText: t("admin.ud_totp_reset"),
            danger: true,
          });
          if (!confirmed) return;
          const password = await passwordPrompt({
            title: t("admin.ud_totp_reset"),
            message: t("admin.ud_totp_reset_confirm"),
            confirmText: t("admin.ud_totp_reset"),
          });
          if (!password) return;
          try {
            await api.del("/api/admin/users/" + encodeURIComponent(userId) + "/totp", {
              json: { password },
            });
            toast(t("admin.ud_totp_reset_done"), "success");
            dlg.close();
            onChanged();
          } catch (error) {
            toastError(error);
          }
        });
        totpSection.appendChild(reset);
      }
      body.appendChild(totpSection);

      const recoverySection = document.createElement("div");
      recoverySection.className = "detail-section";
      let remainingCodes = (data.recovery && data.recovery.remaining) || 0;
      recoverySection.innerHTML =
        "<h3>" +
        escapeHtml(t("console.recovery_title")) +
        '</h3><div class="row-between"><span class="muted small">' +
        escapeHtml(t("console.recovery_remaining", { count: remainingCodes })) +
        "</span></div>";
      if (data.totp && data.totp.enabled) {
        const resetCodes = document.createElement("button");
        resetCodes.type = "button";
        resetCodes.className = "btn btn-ghost btn-sm mt-1";
        resetCodes.textContent = t("console.recovery_reset");
        resetCodes.addEventListener("click", async () => {
          const confirmed = await confirmDialog({
            title: t("console.recovery_reset"),
            message: t("admin.ud_recovery_reset_confirm"),
            confirmText: t("console.recovery_reset"),
          });
          if (!confirmed) return;
          const password = await passwordPrompt({
            title: t("console.recovery_reset"),
            message: t("admin.ud_recovery_reset_confirm"),
            confirmText: t("console.recovery_reset"),
          });
          if (!password) return;
          try {
            const result = await api.post(
              "/api/admin/users/" + encodeURIComponent(userId) + "/recovery",
              { password }
            );
            if (result && Array.isArray(result.recovery_codes)) {
              await showRecoveryCodes(result.recovery_codes);
            }
            remainingCodes = (result.recovery && result.recovery.remaining) || 0;
            toast(t("admin.ud_recovery_reset_done"), "success");
          } catch (error) {
            toastError(error);
          }
        });
        recoverySection.appendChild(resetCodes);
      }
      body.appendChild(recoverySection);

      if (data.user.deletion_due_at) {
        const deletionSection = document.createElement("div");
        deletionSection.className = "detail-section";
        deletionSection.innerHTML =
          "<h3>" +
          escapeHtml(t("console.delete_title")) +
          '</h3><div class="row-between"><span class="badge badge-warning">' +
          escapeHtml(t("admin.ud_deletion_due", { date: formatDate(data.user.deletion_due_at) })) +
          "</span></div>";
        const cancelDeletion = document.createElement("button");
        cancelDeletion.type = "button";
        cancelDeletion.className = "btn btn-ghost btn-sm mt-1";
        cancelDeletion.textContent = t("admin.ud_deletion_cancel");
        cancelDeletion.addEventListener("click", async () => {
          const confirmed = await confirmDialog({
            title: t("admin.ud_deletion_cancel"),
            message: t("admin.ud_deletion_cancel_confirm"),
            confirmText: t("admin.ud_deletion_cancel"),
          });
          if (!confirmed) return;
          const password = await passwordPrompt({
            title: t("admin.ud_deletion_cancel"),
            message: t("admin.ud_deletion_cancel_confirm"),
            confirmText: t("admin.ud_deletion_cancel"),
          });
          if (!password) return;
          try {
            await api.post(
              "/api/admin/users/" + encodeURIComponent(userId) + "/deletion/cancel",
              { password }
            );
            toast(t("common.success"), "success");
            dlg.close();
            onChanged();
          } catch (error) {
            toastError(error);
          }
        });
        deletionSection.appendChild(cancelDeletion);
        body.appendChild(deletionSection);
      }

      const passkeySection = document.createElement("div");
      passkeySection.className = "detail-section";
      const passkeyRows = data.passkeys || [];
      passkeySection.innerHTML =
        "<h3>" +
        escapeHtml(t("console.passkey_title")) +
        "</h3>" +
        (passkeyRows.length
          ? passkeyRows
              .map(
                (item) =>
                  '<div class="row-between" style="padding:6px 0"><span>' +
                  escapeHtml(item.label || t("console.passkey_default_label")) +
                  '</span><span class="muted small">' +
                  formatDate(item.created_at) +
                  "</span></div>"
              )
              .join("")
          : '<div class="muted small">' + escapeHtml(t("console.passkey_none")) + "</div>");
      body.appendChild(passkeySection);

      const identities = detailList(
        "admin.ud_identities",
        data.identities || [],
        "admin.ud_none"
      );
      if (!identities.rows.length) {
        body.appendChild(identities.section);
      } else {
        identities.wrap.innerHTML =
          '<table class="data"><thead><tr><th>' +
          escapeHtml(t("admin.up_key")) +
          "</th><th>" +
          escapeHtml(t("common.name")) +
          "</th><th>" +
          escapeHtml(t("common.email")) +
          "</th><th>" +
          escapeHtml(t("admin.users_created")) +
          "</th></tr></thead><tbody>" +
          identities.rows
            .map(
              (row) =>
                "<tr><td><code>" +
                escapeHtml(row.provider_key) +
                "</code></td><td>" +
                escapeHtml(row.display_name || "—") +
                "</td><td>" +
                escapeHtml(row.email || "—") +
                "</td><td>" +
                formatTime(row.created_at, { seconds: false }) +
                "</td></tr>"
            )
            .join("") +
          "</tbody></table>";
        body.appendChild(identities.section);
      }

      const apps = detailList(
        "admin.ud_authorizations",
        data.authorizations || [],
        "admin.ud_none"
      );
      if (!apps.rows.length) {
        body.appendChild(apps.section);
      } else {
        apps.wrap.innerHTML =
          '<table class="data"><thead><tr><th>' +
          escapeHtml(t("common.name")) +
          "</th><th>" +
          escapeHtml(t("console.scopes")) +
          "</th><th>" +
          escapeHtml(t("console.authorized_at")) +
          "</th></tr></thead><tbody>" +
          apps.rows
            .map(
              (row) =>
                "<tr><td>" +
                escapeHtml(row.name) +
                "</td><td><code>" +
                escapeHtml((row.scopes || []).join(" ")) +
                "</code></td><td>" +
                formatTime(row.created_at, { seconds: false }) +
                "</td></tr>"
            )
            .join("") +
          "</tbody></table>";
        body.appendChild(apps.section);
      }

      const devices = detailList(
        "admin.ud_devices",
        data.devices || [],
        "admin.ud_none"
      );
      if (!devices.rows.length) {
        body.appendChild(devices.section);
      } else {
        devices.wrap.innerHTML =
          '<table class="data"><thead><tr><th>' +
          escapeHtml(t("common.ip")) +
          "</th><th>" +
          escapeHtml(t("admin.ud_device")) +
          "</th><th>" +
          escapeHtml(t("admin.ud_last_seen")) +
          "</th></tr></thead><tbody>" +
          devices.rows
            .map(
              (row) =>
                "<tr><td><code>" +
                escapeHtml(row.ip || "—") +
                "</code></td><td>" +
                escapeHtml(row.user_agent || "—") +
                "</td><td>" +
                formatTime(row.last_seen, { seconds: false }) +
                "</td></tr>"
            )
            .join("") +
          "</tbody></table>";
        body.appendChild(devices.section);
      }

      const logs = detailList("admin.ud_logs", data.recent_logs || [], "admin.ud_none");
      if (!logs.rows.length) {
        body.appendChild(logs.section);
      } else {
        logs.wrap.innerHTML =
          '<table class="data"><thead><tr><th>' +
          escapeHtml(t("console.action")) +
          "</th><th>" +
          escapeHtml(t("common.ip")) +
          "</th><th>" +
          escapeHtml(t("common.time")) +
          "</th></tr></thead><tbody>" +
          logs.rows
            .map(
              (row) =>
                "<tr><td><code>" +
                escapeHtml(row.action) +
                "</code></td><td>" +
                escapeHtml(row.ip || "—") +
                "</td><td>" +
                formatTime(row.created_at) +
                "</td></tr>"
            )
            .join("") +
          "</tbody></table>";
        body.appendChild(logs.section);
      }

      const close = document.createElement("button");
      close.type = "button";
      close.className = "btn btn-ghost";
      close.textContent = t("common.close");
      const dlg = openDialog({
        title: t("admin.user_detail_title"),
        body,
        footer: [close],
        size: "lg",
      });
      close.addEventListener("click", () => dlg.close());
    })
    .catch((error) => {
      // Keep the technical cause in the console; the toast stays human-friendly.
      console.error("[LynkAuth] user detail failed", error);
      toastError(error);
    });
}

function confirmDeleteUser(user) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
      dlg.close();
    };
    const body = document.createElement("div");
    const warning = document.createElement("p");
    warning.className = "muted";
    warning.textContent = t("admin.users_delete_confirm", { username: user.username });
    body.appendChild(warning);
    const field = document.createElement("div");
    field.className = "field mt-2";
    const label = document.createElement("label");
    label.textContent = t("admin.users_delete_hint", { username: user.username });
    const input = document.createElement("input");
    input.className = "input";
    input.autocomplete = "off";
    input.placeholder = user.username;
    field.appendChild(label);
    field.appendChild(input);
    body.appendChild(field);
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "btn btn-ghost";
    cancel.textContent = t("common.cancel");
    cancel.addEventListener("click", () => finish(false));
    const confirm = document.createElement("button");
    confirm.type = "button";
    confirm.className = "btn btn-danger";
    confirm.textContent = t("admin.users_delete");
    confirm.disabled = true;
    input.addEventListener("input", () => {
      confirm.disabled = input.value.trim() !== user.username;
    });
    confirm.addEventListener("click", () => finish(true));
    const dlg = openDialog({
      title: t("admin.users_delete_title"),
      body,
      footer: [cancel, confirm],
      onClose: () => finish(false),
    });
  });
}

function renderUsersTable(card, data, page, query) {
  const users = data.users || [];
  const pages = Math.max(1, Math.ceil((data.total || 0) / (data.page_size || 20)));
  card.innerHTML =
    '<div class="batch-bar hidden" id="users-batch"><span id="users-batch-count"></span>' +
    '<button class="btn btn-ghost btn-sm" type="button" data-batch-action="enable">' +
    escapeHtml(t("admin.users_enable")) +
    '</button><button class="btn btn-ghost btn-sm" type="button" data-batch-action="disable">' +
    escapeHtml(t("admin.users_disable")) +
    '</button><button class="btn btn-ghost btn-sm" type="button" data-batch-action="logout">' +
    escapeHtml(t("admin.users_force_logout")) +
    '</button><button class="btn btn-danger-ghost btn-sm" type="button" data-batch-action="delete">' +
    escapeHtml(t("admin.users_delete")) +
    '</button></div>' +
    '<div class="table-wrap"><table class="data"><thead><tr><th class="select-col"><input type="checkbox" data-user-all></th><th>' +
    escapeHtml(t("common.username")) +
    "</th><th>" +
    escapeHtml(t("common.email")) +
    "</th><th>" +
    escapeHtml(t("admin.users_status")) +
    "</th><th>" +
    escapeHtml(t("admin.users_identities")) +
    "</th><th>" +
    escapeHtml(t("admin.users_created")) +
    "</th><th></th></tr></thead><tbody>" +
    (users.length
      ? users
          .map(
            (user) =>
              '<tr><td class="select-col"><input type="checkbox" data-user-pick value="' +
              escapeHtml(String(user.id)) +
              '"></td><td><strong>' +
              escapeHtml(user.username) +
              '</strong><div class="small muted">' +
              escapeHtml(user.nickname || "") +
              "</div></td><td>" +
              escapeHtml(user.email || "—") +
              (user.email_verified ? ' <span class="badge badge-success">' + escapeHtml(t("console.email_verified")) + "</span>" : "") +
              "</td><td>" +
              (user.status === "active"
                ? '<span class="badge badge-success">' + escapeHtml(t("common.enabled")) + "</span>"
                : '<span class="badge badge-danger">' + escapeHtml(t("common.disabled")) + "</span>") +
              (user.totp ? ' <span class="badge badge-info">2FA</span>' : "") +
              "</td><td>" +
              escapeHtml(String(user.identities)) +
              '</td><td class="nowrap">' +
              formatTime(user.created_at, { seconds: false }) +
              '</td><td class="actions">' +
              '<button class="btn btn-ghost btn-sm" data-detail-user="' +
              user.id +
              '">' +
              escapeHtml(t("admin.user_detail")) +
              "</button>" +
              (user.status === "active"
                ? '<button class="btn btn-ghost btn-sm" data-status="' +
                  user.id +
                  '" data-target="disabled">' +
                  escapeHtml(t("admin.users_disable")) +
                  "</button>"
                : '<button class="btn btn-ghost btn-sm" data-status="' +
                  user.id +
                  '" data-target="active">' +
                  escapeHtml(t("admin.users_enable")) +
                  "</button>") +
              '<button class="btn btn-ghost btn-sm" data-logout-user="' +
              user.id +
              '">' +
              escapeHtml(t("admin.users_force_logout")) +
              "</button>" +
              '<button class="btn btn-danger-ghost btn-sm" data-delete-user="' +
              user.id +
              '">' +
              escapeHtml(t("admin.users_delete")) +
              "</button></td></tr>"
          )
          .join("")
      : emptyRow(7, "admin.users_empty")) +
    "</tbody></table></div>" +
    '<div class="pagination"><button class="btn btn-ghost btn-sm" data-page="' +
    (page - 1) +
    '" ' +
    (page <= 1 ? "disabled" : "") +
    ">" +
    escapeHtml(t("common.previous")) +
    '</button><span>' +
    page +
    " / " +
    pages +
    " · " +
    (data.total || 0) +
    '</span><button class="btn btn-ghost btn-sm" data-page="' +
    (page + 1) +
    '" ' +
    (page >= pages ? "disabled" : "") +
    ">" +
    escapeHtml(t("common.next")) +
    "</button></div>";

  const selectedUsers = new Set();
  const batchBar = card.querySelector("#users-batch");
  const batchCount = card.querySelector("#users-batch-count");
  const updateBatch = () => {
    batchBar.classList.toggle("hidden", selectedUsers.size === 0);
    batchCount.textContent = t("admin.batch_selected", { count: selectedUsers.size });
  };
  card.querySelectorAll("[data-user-pick]").forEach((box) => {
    box.addEventListener("change", () => {
      if (box.checked) selectedUsers.add(box.value);
      else selectedUsers.delete(box.value);
      updateBatch();
    });
  });
  const allUsers = card.querySelector("[data-user-all]");
  if (allUsers) {
    allUsers.addEventListener("change", () => {
      card.querySelectorAll("[data-user-pick]").forEach((box) => {
        box.checked = allUsers.checked;
        if (box.checked) selectedUsers.add(box.value);
        else selectedUsers.delete(box.value);
      });
      updateBatch();
    });
  }
  card.querySelectorAll("[data-batch-action]").forEach((button) => {
    button.addEventListener("click", async () => {
      if (!selectedUsers.size) return;
      const action = button.dataset.batchAction;
      if (action === "delete") {
        const confirmed = await confirmDialog({
          title: t("admin.users_delete"),
          message: t("admin.users_batch_delete_confirm", { count: selectedUsers.size }),
          confirmText: t("common.delete"),
          danger: true,
        });
        if (!confirmed) return;
      }
      const password = await passwordPrompt({
        title: t("admin.users_batch_title"),
        message: t("admin.users_batch_confirm", { count: selectedUsers.size }),
        confirmText: t("common.confirm"),
      });
      if (!password) return;
      setBusy(button, true, t("common.loading"));
      try {
        const result = await api.post("/api/admin/users/batch", {
          ids: [...selectedUsers].map((item) => Number(item)),
          action,
          password,
        });
        toast(t("admin.batch_done", { count: result.affected || 0 }), "success");
        loadUsers(card.closest(".content"), page, query);
      } catch (error) {
        toastError(error);
        setBusy(button, false);
      }
    });
  });

  card.querySelectorAll("[data-page]").forEach((button) => {
    button.addEventListener("click", () => loadUsers(card.closest(".content"), Number(button.dataset.page), query));
  });
  card.querySelectorAll("[data-status]").forEach((button) => {
    button.addEventListener("click", async () => {
      const target = button.dataset.target;
      if (target === "disabled") {
        const confirmed = await confirmDialog({
          title: t("admin.users_disable"),
          message: t("admin.users_disabled_confirm"),
          confirmText: t("admin.users_disable"),
          danger: true,
        });
        if (!confirmed) return;
      }
      const password = await passwordPrompt({
        title: target === "disabled" ? t("admin.users_disable") : t("admin.users_enable"),
        message: t("admin.confirm_password_hint"),
        confirmText: t("common.confirm"),
      });
      if (!password) return;
      try {
        await api.post("/api/admin/users/" + button.dataset.status + "/status", {
          status: target,
          password,
        });
        toast(t("common.success"), "success");
        loadUsers(card.closest(".content"), page, query);
      } catch (error) {
        toastError(error);
      }
    });
  });
  card.querySelectorAll("[data-logout-user]").forEach((button) => {
    button.addEventListener("click", async () => {
      const confirmed = await confirmDialog({
        title: t("admin.users_force_logout"),
        message: t("admin.users_force_confirm"),
        confirmText: t("common.confirm"),
        danger: true,
      });
      if (!confirmed) return;
      const password = await passwordPrompt({
        title: t("admin.users_force_logout"),
        message: t("admin.users_force_confirm"),
        confirmText: t("common.confirm"),
      });
      if (!password) return;
      try {
        await api.post("/api/admin/users/" + button.dataset.logoutUser + "/logout", {
          password,
        });
        toast(t("common.success"), "success");
      } catch (error) {
        toastError(error);
      }
    });
  });

  card.querySelectorAll("[data-detail-user]").forEach((button) => {
    button.addEventListener("click", () => {
      openUserDetail(button.dataset.detailUser, () => loadUsers(card.closest(".content"), page, query));
    });
  });

  card.querySelectorAll("[data-delete-user]").forEach((button) => {
    button.addEventListener("click", async () => {
      const user = users.find((item) => String(item.id) === String(button.dataset.deleteUser));
      if (!user) return;
      const confirmed = await confirmDeleteUser(user);
      if (!confirmed) return;
      const password = await passwordPrompt({
        title: t("admin.users_delete"),
        message: t("admin.users_delete_confirm"),
        confirmText: t("common.delete"),
      });
      if (!password) return;
      try {
        await api.del("/api/admin/users/" + user.id, { json: { password } });
        toast(t("admin.users_deleted"), "success");
        loadUsers(card.closest(".content"), page, query);
      } catch (error) {
        toastError(error);
      }
    });
  });
}

/* --------------------------------------------------------------------- logs */
const logState = {
  q: "",
  action: "",
  actor_type: "",
  from_date: "",
  to_date: "",
  page: 1,
};

function logQuery(state, includePage) {
  const params = new URLSearchParams();
  if (includePage) {
    params.set("page", String(state.page));
    params.set("page_size", "50");
  }
  if (state.q) params.set("q", state.q);
  if (state.action) params.set("action", state.action);
  if (state.actor_type) params.set("actor_type", state.actor_type);
  if (state.from_date) {
    const ts = Math.floor(new Date(state.from_date + "T00:00:00").getTime() / 1000);
    if (ts > 0) params.set("from_ts", String(ts));
  }
  if (state.to_date) {
    const ts = Math.floor(new Date(state.to_date + "T23:59:59").getTime() / 1000);
    if (ts > 0) params.set("to_ts", String(ts));
  }
  return params;
}

function exportLogs(root) {
  const params = logQuery(logState, false);
  params.set("format", "csv");
  window.open("/api/admin/logs/export?" + params.toString(), "_blank", "noopener");
}

function cleanupLogsDialog(root) {
  let settled = false;
  let mode = "before";
  let previewTimer = null;
  const body = document.createElement("div");
  const note = document.createElement("p");
  note.className = "muted small";
  note.textContent = t("admin.logs_cleanup_desc");
  body.appendChild(note);

  const modeField = document.createElement("div");
  modeField.className = "field mt-2";
  const modeLabel = document.createElement("label");
  modeLabel.textContent = t("admin.logs_cleanup_mode");
  const select = document.createElement("select");
  select.className = "select";
  [
    ["before", t("admin.logs_cleanup_before")],
    ["all", t("admin.logs_cleanup_all")],
  ].forEach(([value, label]) => {
    const option = document.createElement("option");
    option.value = value;
    option.textContent = label;
    select.appendChild(option);
  });
  modeField.appendChild(modeLabel);
  modeField.appendChild(select);
  body.appendChild(modeField);

  const daysField = document.createElement("div");
  daysField.className = "field mt-2";
  const daysLabel = document.createElement("label");
  daysLabel.textContent = t("admin.logs_cleanup_days");
  const daysInput = document.createElement("input");
  daysInput.className = "input";
  daysInput.type = "number";
  daysInput.min = "1";
  daysInput.max = "3650";
  daysInput.value = "90";
  daysField.appendChild(daysLabel);
  daysField.appendChild(daysInput);
  body.appendChild(daysField);

  const preview = document.createElement("div");
  preview.className = "form-note mt-2";
  body.appendChild(preview);

  const finish = (value) => {
    if (settled) return;
    settled = true;
    window.clearTimeout(previewTimer);
    dlg.close();
    if (value) {
      (async () => {
        const password = await passwordPrompt({
          title: t("admin.logs_cleanup"),
          message: t("admin.logs_cleanup_confirm"),
          confirmText: t("admin.logs_cleanup"),
        });
        if (!password) return;
        try {
          const result = await api.post("/api/admin/logs/cleanup", {
            mode,
            before_days: Number(daysInput.value) || 90,
            password,
          });
          toast(t("admin.logs_cleanup_done", { count: result.deleted || 0 }), "success");
          logState.page = 1;
          loadLogs(root);
        } catch (error) {
          toastError(error);
        }
      })();
    }
  };

  const refreshPreview = async () => {
    if (mode === "all") {
      try {
        const data = await api.get("/api/admin/logs?page=1&page_size=1");
        preview.textContent = t("admin.logs_cleanup_preview_all", { count: data.total || 0 });
        confirm.disabled = false;
      } catch (error) {
        preview.textContent = "";
      }
      return;
    }
    const days = Math.max(1, Number(daysInput.value) || 90);
    const cutoff = Math.floor(Date.now() / 1000) - days * 86400;
    try {
      const data = await api.get("/api/admin/logs?page=1&page_size=1&to_ts=" + cutoff);
      preview.textContent = t("admin.logs_cleanup_preview", {
        count: data.total || 0,
        days,
      });
      confirm.disabled = Number(data.total || 0) === 0;
    } catch (error) {
      preview.textContent = "";
    }
  };

  select.addEventListener("change", () => {
    mode = select.value;
    daysField.classList.toggle("hidden", mode === "all");
    refreshPreview();
  });
  daysInput.addEventListener("input", () => {
    window.clearTimeout(previewTimer);
    previewTimer = window.setTimeout(refreshPreview, 300);
  });

  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.className = "btn btn-ghost";
  cancel.textContent = t("common.cancel");
  cancel.addEventListener("click", () => finish(false));
  const confirm = document.createElement("button");
  confirm.type = "button";
  confirm.className = "btn btn-danger";
  confirm.textContent = t("admin.logs_cleanup_confirm");
  confirm.addEventListener("click", () => finish(true));

  const dlg = openDialog({
    title: t("admin.logs_cleanup_title"),
    body,
    footer: [cancel, confirm],
    onClose: () => finish(false),
  });
  refreshPreview();
}

export async function renderLogs(root) {
  loading(root);
  root.innerHTML = "";
  pageHeader(root, "admin.logs_title", "admin.logs_desc", [
    actionButton("admin.logs_export", "btn-ghost", () => exportLogs(root)),
    actionButton("admin.logs_cleanup", "btn-danger-ghost", () => cleanupLogsDialog(root)),
  ]);
  const filters = document.createElement("div");
  filters.className = "card";
  const row = document.createElement("div");
  row.className = "row gap-1 wrap";
  const q = document.createElement("input");
  q.className = "input";
  q.style.flex = "1 1 220px";
  q.placeholder = t("admin.logs_search");
  q.value = logState.q;
  const action = document.createElement("input");
  action.className = "input";
  action.style.width = "170px";
  action.placeholder = t("admin.logs_action");
  action.value = logState.action;
  const actor = document.createElement("select");
  actor.className = "select";
  actor.style.width = "150px";
  [
    ["", t("common.all")],
    ["user", "user"],
    ["admin", "admin"],
    ["anonymous", "anonymous"],
    ["system", "system"],
  ].forEach(([value, label]) => {
    const option = document.createElement("option");
    option.value = value;
    option.textContent = label;
    if (logState.actor_type === value) option.selected = true;
    actor.appendChild(option);
  });
  const from = document.createElement("input");
  from.type = "date";
  from.className = "input";
  from.style.width = "150px";
  from.value = logState.from_date;
  const to = document.createElement("input");
  to.type = "date";
  to.className = "input";
  to.style.width = "150px";
  to.value = logState.to_date;
  const apply = actionButton("admin.logs_apply", "", () => {
    logState.q = q.value.trim();
    logState.action = action.value.trim();
    logState.actor_type = actor.value;
    logState.from_date = from.value;
    logState.to_date = to.value;
    logState.page = 1;
    loadLogs(root);
  });
  const reset = actionButton("admin.logs_reset", "btn-ghost", () => {
    logState.q = "";
    logState.action = "";
    logState.actor_type = "";
    logState.from_date = "";
    logState.to_date = "";
    logState.page = 1;
    renderLogs(root);
  });
  [q, action, actor, from, to, apply, reset].forEach((node) => row.appendChild(node));
  filters.appendChild(row);
  root.appendChild(filters);

  const card = document.createElement("div");
  card.className = "card";
  card.id = "logs-card";
  root.appendChild(card);
  await loadLogs(root);
}

async function loadLogs(root) {
  const card = root.querySelector("#logs-card");
  if (!card) return;
  card.innerHTML = '<div class="empty">' + escapeHtml(t("common.loading")) + "</div>";
  const params = logQuery(logState, true);
  try {
    const data = await api.get("/api/admin/logs?" + params.toString());
    const logs = data.logs || [];
    const pages = Math.max(1, Math.ceil((data.total || 0) / (data.page_size || 50)));
    card.innerHTML =
      '<div class="row-between mb-2"><strong>' +
      escapeHtml(t("admin.logs_total", { count: data.total || 0 })) +
      "</strong></div>" +
      '<div class="table-wrap"><table class="data"><thead><tr><th>' +
      escapeHtml(t("admin.logs_time")) +
      "</th><th>" +
      escapeHtml(t("admin.logs_actor")) +
      "</th><th>" +
      escapeHtml(t("console.action")) +
      "</th><th>" +
      escapeHtml(t("console.target")) +
      "</th><th>" +
      escapeHtml(t("admin.logs_ip")) +
      "</th><th></th></tr></thead><tbody>" +
      (logs.length
        ? logs
            .map((log) => {
              const hasDetail = log.detail && Object.keys(log.detail).length;
              return (
                '<tr><td class="nowrap">' +
                formatTime(log.created_at) +
                "</td><td>" +
                escapeHtml(log.actor_name || log.actor_type) +
                '<div class="small faint">' +
                escapeHtml(log.actor_type) +
                '</div></td><td><span class="mono">' +
                escapeHtml(log.action) +
                "</span></td><td>" +
                escapeHtml(log.target || "—") +
                '</td><td class="small">' +
                escapeHtml(log.ip || "—") +
                (log.location ? '<div class="faint">' + escapeHtml(log.location) + "</div>" : "") +
                "</td><td>" +
                (hasDetail
                  ? '<button class="btn btn-ghost btn-sm" data-detail="' +
                    encodeURIComponent(JSON.stringify(log)) +
                    '">' +
                    escapeHtml(t("common.detail")) +
                    "</button>"
                  : "") +
                "</td></tr>"
              );
            })
            .join("")
        : emptyRow(6, "admin.logs_empty")) +
      '</tbody></table></div><div class="pagination"><button class="btn btn-ghost btn-sm" data-page="' +
      (logState.page - 1) +
      '" ' +
      (logState.page <= 1 ? "disabled" : "") +
      ">" +
      escapeHtml(t("common.previous")) +
      '</button><span>' +
      logState.page +
      " / " +
      pages +
      '</span><button class="btn btn-ghost btn-sm" data-page="' +
      (logState.page + 1) +
      '" ' +
      (logState.page >= pages ? "disabled" : "") +
      ">" +
      escapeHtml(t("common.next")) +
      "</button></div>";
    card.querySelectorAll("[data-page]").forEach((button) => {
      button.addEventListener("click", () => {
        logState.page = Number(button.dataset.page);
        loadLogs(root);
      });
    });
    card.querySelectorAll("[data-detail]").forEach((button) => {
      button.addEventListener("click", () => {
        const log = JSON.parse(decodeURIComponent(button.dataset.detail));
        const body = document.createElement("pre");
        body.className = "code-block";
        body.textContent = JSON.stringify(log, null, 2);
        openDialog({ title: t("admin.logs_detail"), body, size: "lg" });
      });
    });
  } catch (error) {
    card.innerHTML = '<div class="empty">' + escapeHtml(t("common.error")) + "</div>";
    toastError(error);
  }
}

/* ------------------------------------------------------------------ backups */
export async function renderBackups(root) {
  loading(root);
  const data = await api.get("/api/admin/backups");
  root.innerHTML = "";
  pageHeader(root, "admin.bk_title", "admin.bk_desc", [
    actionButton("admin.bk_create", "", async (event) => {
      const button = event.currentTarget;
      setBusy(button, true, t("common.loading"));
      try {
        const result = await api.post("/api/admin/backups");
        const info = result.backup || {};
        toast(
          info.upload_error
            ? t("admin.bk_upload_failed", { reason: info.upload_error })
            : t("admin.bk_created"),
          info.upload_error ? "error" : "success",
          6000
        );
        renderBackups(root);
      } catch (error) {
        toastError(error);
      } finally {
        setBusy(button, false);
      }
    }),
  ]);
  root.appendChild(renderBackupSettings(data.settings || {}, root));

  const card = document.createElement("div");
  card.className = "card";
  const backups = data.backups || [];
  card.innerHTML =
    '<div class="card-header"><div><h2>' +
    escapeHtml(t("admin.bk_files")) +
    '</h2><div class="card-desc">' +
    escapeHtml(t("admin.bk_files_desc")) +
    "</div></div></div>" +
    '<div class="table-wrap"><table class="data"><thead><tr><th class="select-col"><input type="checkbox" data-bk-all></th><th>' +
    escapeHtml(t("admin.bk_name")) +
    "</th><th>" +
    escapeHtml(t("admin.bk_size")) +
    "</th><th>" +
    escapeHtml(t("admin.bk_time")) +
    "</th><th></th></tr></thead><tbody>" +
    (backups.length
      ? backups
          .map(
            (backup) =>
              '<tr><td class="select-col"><input type="checkbox" data-bk-pick value="' +
              escapeHtml(backup.name) +
              '"></td><td><span class="mono">' +
              escapeHtml(backup.name) +
              '</span></td><td>' +
              escapeHtml(formatBytes(backup.size)) +
              '</td><td class="nowrap">' +
              formatTime(backup.created_at) +
              '</td><td class="actions"><button class="btn btn-ghost btn-sm" data-download="' +
              escapeHtml(backup.name) +
              '">' +
              escapeHtml(t("admin.bk_download")) +
              '</button><button class="btn btn-ghost btn-sm" data-restore="' +
              escapeHtml(backup.name) +
              '">' +
              escapeHtml(t("admin.bk_restore")) +
              "</button>" +
              '<button class="btn btn-danger-ghost btn-sm" data-delete="' +
              escapeHtml(backup.name) +
              '">' +
              escapeHtml(t("common.delete")) +
              "</button></td></tr>"
          )
          .join("")
      : emptyRow(5, "admin.bk_empty")) +
    "</tbody></table></div>";
  root.appendChild(card);
  const batchBar = document.createElement("div");
  batchBar.className = "batch-bar hidden";
  batchBar.innerHTML =
    '<span id="bk-batch-count"></span><button class="btn btn-danger-ghost btn-sm" type="button" id="bk-batch-delete">' +
    escapeHtml(t("common.delete")) +
    "</button>";
  root.insertBefore(batchBar, card);
  const selectedBackups = new Set();
  const updateBatch = () => {
    batchBar.classList.toggle("hidden", selectedBackups.size === 0);
    batchBar.querySelector("#bk-batch-count").textContent = t("admin.batch_selected", {
      count: selectedBackups.size,
    });
  };
  card.querySelectorAll("[data-bk-pick]").forEach((box) => {
    box.addEventListener("change", () => {
      if (box.checked) selectedBackups.add(box.value);
      else selectedBackups.delete(box.value);
      updateBatch();
    });
  });
  const allBox = card.querySelector("[data-bk-all]");
  if (allBox) {
    allBox.addEventListener("change", () => {
      card.querySelectorAll("[data-bk-pick]").forEach((box) => {
        box.checked = allBox.checked;
        if (box.checked) selectedBackups.add(box.value);
        else selectedBackups.delete(box.value);
      });
      updateBatch();
    });
  }
  const batchDelete = batchBar.querySelector("#bk-batch-delete");
  batchDelete.addEventListener("click", async () => {
    if (!selectedBackups.size) return;
    const confirmed = await confirmDialog({
      title: t("common.delete"),
      message: t("admin.bk_batch_delete_confirm", { count: selectedBackups.size }),
      confirmText: t("common.delete"),
      danger: true,
    });
    if (!confirmed) return;
    const password = await passwordPrompt({
      title: t("common.delete"),
      message: t("admin.bk_batch_delete_confirm", { count: selectedBackups.size }),
      confirmText: t("common.delete"),
    });
    if (!password) return;
    setBusy(batchDelete, true, t("common.loading"));
    try {
      await api.post("/api/admin/backups/batch-delete", {
        names: [...selectedBackups],
        password,
      });
      toast(t("common.success"), "success");
      renderBackups(root);
    } catch (error) {
      toastError(error);
      setBusy(batchDelete, false);
    }
  });

  card.querySelectorAll("[data-download]").forEach((button) => {
    button.addEventListener("click", async () => {
      const password = await passwordPrompt({
        title: t("admin.bk_download"),
        message: t("admin.bk_download_confirm"),
        confirmText: t("admin.bk_download"),
      });
      if (!password) return;
      setBusy(button, true, t("common.loading"));
      try {
        const blob = await api.download(
          "/api/admin/backups/" + encodeURIComponent(button.dataset.download) + "/download",
          { password }
        );
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = button.dataset.download;
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(url);
      } catch (error) {
        toastError(error);
      } finally {
        setBusy(button, false);
      }
    });
  });
  card.querySelectorAll("[data-restore]").forEach((button) => {
    button.addEventListener("click", () =>
      openRestoreDialog(button.dataset.restore, root, data.settings || {})
    );
  });
  card.querySelectorAll("[data-delete]").forEach((button) => {
    button.addEventListener("click", async () => {
      const confirmed = await confirmDialog({
        title: t("common.delete"),
        message: t("admin.bk_delete_confirm"),
        confirmText: t("common.delete"),
        danger: true,
      });
      if (!confirmed) return;
      const password = await passwordPrompt({
        title: t("common.delete"),
        message: t("admin.bk_delete_confirm"),
        confirmText: t("common.delete"),
      });
      if (!password) return;
      try {
        await api.del("/api/admin/backups/" + encodeURIComponent(button.dataset.delete), {
          json: { password },
        });
        toast(t("common.success"), "success");
        renderBackups(root);
      } catch (error) {
        toastError(error);
      }
    });
  });
}

function renderBackupSettings(settings, root) {
  const scope = settings.scope || {};
  const webdav = settings.webdav || {};
  const s3 = settings.s3 || {};
  let schedules = Array.isArray(settings.schedules)
    ? JSON.parse(JSON.stringify(settings.schedules))
    : [];

  const card = document.createElement("div");
  card.className = "card";
  card.innerHTML =
    '<div class="card-header"><div><h2>' +
    escapeHtml(t("admin.bk_settings")) +
    '</h2><div class="card-desc">' +
    escapeHtml(t("admin.bk_settings_desc")) +
    "</div></div></div>";

  const scopeBox = document.createElement("div");
  scopeBox.className = "field";
  scopeBox.innerHTML = "<label>" + escapeHtml(t("admin.bk_scope")) + "</label>";
  const scopeRow = document.createElement("div");
  scopeRow.className = "switch-grid";
  const scopeInputs = {};
  [
    ["config", "admin.bk_scope_config"],
    ["database", "admin.bk_scope_database"],
    ["data", "admin.bk_scope_data"],
  ].forEach(([key, labelKey]) => {
    const toggle = switchDom(labelKey, Boolean(scope[key] !== false));
    scopeInputs[key] = toggle.input;
    scopeRow.appendChild(toggle.label);
  });
  scopeBox.appendChild(scopeRow);
  card.appendChild(scopeBox);

  const destination = selectFieldDom("admin.bk_destination", settings.destination || "local", [
    ["local", t("admin.bk_dest_local")],
    ["webdav", "WebDAV"],
    ["s3", "S3"],
  ]);
  card.appendChild(destination.wrapper);

  const webdavBox = document.createElement("div");
  webdavBox.className = "form-section" + (settings.destination === "webdav" ? "" : " hidden");
  const webdavUrl = inputField("admin.bk_webdav_url", webdav.url || "", {
    placeholder: "https://dav.example.com/remote.php/dav/files/user",
  });
  const webdavUser = inputField("admin.bk_webdav_user", webdav.username || "");
  const webdavPass = inputField("admin.bk_webdav_pass", webdav.password || "", {
    type: webdav.password ? "text" : "password",
    hint: webdav.password
      ? "admin.bk_password_clear_hint"
      : settings.webdav_password_set
        ? "admin.bk_password_keep"
        : "",
  });
  const webdavPath = inputField("admin.bk_webdav_path", webdav.path || "lynkauth");
  [webdavUrl, webdavUser, webdavPass, webdavPath].forEach((item) => webdavBox.appendChild(item.wrapper));
  card.appendChild(webdavBox);

  const s3Box = document.createElement("div");
  s3Box.className = "form-section" + (settings.destination === "s3" ? "" : " hidden");
  const s3Endpoint = inputField("admin.bk_s3_endpoint", s3.endpoint || "", {
    placeholder: "https://s3.us-east-1.amazonaws.com",
  });
  const s3Region = inputField("admin.bk_s3_region", s3.region || "us-east-1");
  const s3Bucket = inputField("admin.bk_s3_bucket", s3.bucket || "");
  const s3Access = inputField("admin.bk_s3_access", s3.access_key || "");
  const s3Secret = inputField("admin.bk_s3_secret", s3.secret_key || "", {
    type: s3.secret_key ? "text" : "password",
    hint: s3.secret_key
      ? "admin.bk_password_clear_hint"
      : settings.s3_secret_set
        ? "admin.bk_password_keep"
        : "",
  });
  const s3Prefix = inputField("admin.bk_s3_prefix", s3.prefix || "lynkauth");
  const s3PathStyle = switchDom("admin.bk_s3_path_style", s3.path_style !== false);
  [s3Endpoint, s3Region, s3Bucket, s3Access, s3Secret, s3Prefix].forEach((item) =>
    s3Box.appendChild(item.wrapper)
  );
  s3Box.appendChild(s3PathStyle.label);
  card.appendChild(s3Box);

  destination.select.addEventListener("change", () => {
    webdavBox.classList.toggle("hidden", destination.select.value !== "webdav");
    s3Box.classList.toggle("hidden", destination.select.value !== "s3");
  });

  const backupPassword = inputField("admin.bk_password", settings.password || "", {
    // Sensitive settings are unmasked only after an explicit admin password
    // confirmation; once unlocked the value is shown as plain text and an
    // empty field means "remove the stored password".
    type: settings.password ? "text" : "password",
    placeholder: !settings.password && settings.password_set ? "••••••••" : "",
    hint: settings.password
      ? "admin.bk_password_clear_hint"
      : settings.password_set
        ? "admin.bk_password_keep"
        : "admin.bk_password_hint",
  });
  card.appendChild(backupPassword.wrapper);

  const auto = switchDom("admin.bk_auto", Boolean(settings.auto));
  const autoBox = document.createElement("div");
  autoBox.className = "field mt-2";
  autoBox.appendChild(auto.label);
  const autoHint = document.createElement("span");
  autoHint.className = "hint";
  autoHint.textContent = t("admin.bk_auto_hint");
  autoBox.appendChild(autoHint);
  card.appendChild(autoBox);

  const scheduleSection = document.createElement("div");
  scheduleSection.className = "form-section";
  scheduleSection.innerHTML =
    '<div class="form-section-title">' +
    escapeHtml(t("admin.bk_schedules")) +
    '</div><div class="hint mb-2">' +
    escapeHtml(t("admin.bk_schedules_hint")) +
    "</div>";
  const scheduleList = document.createElement("div");
  scheduleList.className = "stack";
  scheduleSection.appendChild(scheduleList);
  const addSchedule = document.createElement("button");
  addSchedule.type = "button";
  addSchedule.className = "btn btn-ghost btn-sm";
  addSchedule.textContent = t("admin.bk_schedule_add");
  scheduleSection.appendChild(addSchedule);
  card.appendChild(scheduleSection);

  const weekdays = [];
  for (let index = 0; index < 7; index += 1) {
    const date = new Date(2024, 0, 1 + index);
    weekdays.push(date.toLocaleDateString(undefined, { weekday: "short" }));
  }
  const months = [];
  for (let index = 0; index < 12; index += 1) {
    months.push(new Date(2024, index, 1).toLocaleDateString(undefined, { month: "short" }));
  }

  const renderSchedules = () => {
    scheduleList.innerHTML = "";
    if (!schedules.length) {
      scheduleList.innerHTML =
        '<div class="muted small">' + escapeHtml(t("admin.bk_schedule_empty")) + "</div>";
      return;
    }
    schedules.forEach((item, index) => {
      const row = document.createElement("div");
      row.className = "schedule-row";
      const frequency = selectFieldDom("admin.bk_frequency", item.frequency || "daily", [
        ["daily", t("admin.bk_freq_daily")],
        ["weekly", t("admin.bk_freq_weekly")],
        ["monthly", t("admin.bk_freq_monthly")],
        ["yearly", t("admin.bk_freq_yearly")],
      ]);
      frequency.select.addEventListener("change", () => {
        item.frequency = frequency.select.value;
        renderSchedules();
      });
      row.appendChild(frequency.wrapper);

      if (item.frequency === "weekly") {
        const weekday = selectFieldDom(
          "admin.bk_weekday",
          String(item.weekday || 1),
          weekdays.map((label, offset) => [String(offset + 1), label])
        );
        weekday.select.addEventListener("change", () => {
          item.weekday = Number(weekday.select.value);
        });
        row.appendChild(weekday.wrapper);
      }
      if (item.frequency === "monthly") {
        const day = inputField("admin.bk_day", String(item.day || 1), { type: "number" });
        day.input.min = "1";
        day.input.max = "31";
        day.input.addEventListener("input", () => {
          item.day = Math.max(1, Math.min(31, Number(day.input.value) || 1));
        });
        row.appendChild(day.wrapper);
      }
      if (item.frequency === "yearly") {
        const month = selectFieldDom(
          "admin.bk_month",
          String(item.month || 1),
          months.map((label, offset) => [String(offset + 1), label])
        );
        month.select.addEventListener("change", () => {
          item.month = Number(month.select.value);
        });
        const day = inputField("admin.bk_day", String(item.day || 1), { type: "number" });
        day.input.min = "1";
        day.input.max = "31";
        day.input.addEventListener("input", () => {
          item.day = Math.max(1, Math.min(31, Number(day.input.value) || 1));
        });
        row.appendChild(month.wrapper);
        row.appendChild(day.wrapper);
      }

      const time = document.createElement("div");
      time.className = "field";
      time.innerHTML = "<label>" + escapeHtml(t("admin.bk_time_of_day")) + "</label>";
      const timeRow = document.createElement("div");
      timeRow.className = "row gap-1";
      [
        ["hour", 23],
        ["minute", 59],
        ["second", 59],
      ].forEach(([key, max]) => {
        const input = document.createElement("input");
        input.className = "input";
        input.type = "number";
        input.min = "0";
        input.max = String(max);
        input.style.width = "76px";
        input.value = String(item[key] ?? 0);
        input.addEventListener("input", () => {
          item[key] = Math.max(0, Math.min(max, Number(input.value) || 0));
        });
        timeRow.appendChild(input);
      });
      time.appendChild(timeRow);
      row.appendChild(time);

      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "btn btn-danger-ghost btn-sm";
      remove.textContent = t("common.remove");
      remove.addEventListener("click", () => {
        schedules = schedules.filter((_, offset) => offset !== index);
        renderSchedules();
      });
      row.appendChild(remove);
      scheduleList.appendChild(row);
    });
  };
  addSchedule.addEventListener("click", () => {
    schedules.push({
      id: Math.random().toString(36).slice(2, 10),
      frequency: "daily",
      weekday: 1,
      day: 1,
      month: 1,
      hour: 3,
      minute: 0,
      second: 0,
      last_run: 0,
    });
    renderSchedules();
  });
  renderSchedules();

  const actions = document.createElement("div");
  actions.className = "row-end";
  const save = document.createElement("button");
  save.type = "button";
  save.className = "btn";
  save.textContent = t("common.save");
  actions.appendChild(save);
  card.appendChild(actions);

  save.addEventListener("click", async () => {
    setBusy(save, true, t("common.saving"));
    try {
      await api.put("/api/admin/settings/backup", {
        scope: {
          config: scopeInputs.config.checked,
          database: scopeInputs.database.checked,
          data: scopeInputs.data.checked,
        },
        destination: destination.select.value,
        webdav: {
          url: webdavUrl.input.value.trim(),
          username: webdavUser.input.value.trim(),
          password: webdavPass.input.value,
          path: webdavPath.input.value.trim(),
        },
        s3: {
          endpoint: s3Endpoint.input.value.trim(),
          region: s3Region.input.value.trim(),
          bucket: s3Bucket.input.value.trim(),
          access_key: s3Access.input.value.trim(),
          secret_key: s3Secret.input.value,
          prefix: s3Prefix.input.value.trim(),
          path_style: s3PathStyle.input.checked,
        },
        password: backupPassword.input.value,
        auto: auto.input.checked,
        schedules,
      });
      toast(t("common.save"), "success");
      renderBackups(root);
    } catch (error) {
      toastError(error);
    } finally {
      setBusy(save, false);
    }
  });
  return card;
}

function openRestoreDialog(name, root, settings) {
  const body = document.createElement("div");
  body.innerHTML =
    '<p class="muted">' +
    escapeHtml(t("admin.bk_restore_hint")) +
    '</p><div class="form-error is-visible">' +
    escapeHtml(t("admin.bk_restore_confirm")) +
    "</div>";
  const typeField = document.createElement("div");
  typeField.className = "field";
  typeField.innerHTML = "<label>" + escapeHtml(t("common.confirm")) + "</label>";
  const input = document.createElement("input");
  input.className = "input";
  input.placeholder = "RESTORE";
  typeField.appendChild(input);
  body.appendChild(typeField);

  const backupPassword = inputField("admin.bk_password", "", {
    type: "password",
    hint: "admin.bk_password_optional",
  });
  body.appendChild(backupPassword.wrapper);
  const adminPassword = inputField("admin.confirm_password", "", {
    type: "password",
    hint: "admin.confirm_password_hint",
  });
  body.appendChild(adminPassword.wrapper);

  const inspectRow = document.createElement("div");
  inspectRow.className = "row gap-1 wrap mt-2";
  const inspect = document.createElement("button");
  inspect.type = "button";
  inspect.className = "btn btn-ghost btn-sm";
  inspect.textContent = t("admin.bk_inspect");
  const inspectStatus = document.createElement("span");
  inspectStatus.className = "hint";
  inspectRow.appendChild(inspect);
  inspectRow.appendChild(inspectStatus);
  body.appendChild(inspectRow);

  const diffBox = document.createElement("div");
  diffBox.className = "mt-2";
  body.appendChild(diffBox);

  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.className = "btn btn-ghost";
  cancel.textContent = t("common.cancel");
  const confirm = document.createElement("button");
  confirm.type = "button";
  confirm.className = "btn btn-danger";
  confirm.textContent = t("admin.bk_restore");
  confirm.disabled = true;
  let inspected = false;
  const refresh = () => {
    // The backup password is optional: unencrypted archives do not need one,
    // and the server reports a clear error when an encrypted archive does.
    const ready = input.value.trim() === "RESTORE" && Boolean(adminPassword.input.value);
    confirm.disabled = !ready || !inspected;
    inspect.disabled = !ready;
  };
  input.addEventListener("input", () => {
    inspected = false;
    diffBox.innerHTML = "";
    inspectStatus.textContent = "";
    refresh();
  });
  adminPassword.input.addEventListener("input", () => {
    inspected = false;
    diffBox.innerHTML = "";
    inspectStatus.textContent = "";
    refresh();
  });
  backupPassword.input.addEventListener("input", () => {
    inspected = false;
    diffBox.innerHTML = "";
    inspectStatus.textContent = "";
    refresh();
  });
  const dialog = openDialog({
    title: t("admin.bk_restore"),
    body,
    footer: [cancel, confirm],
    size: "lg",
  });
  cancel.addEventListener("click", () => dialog.close());
  inspect.addEventListener("click", async () => {
    setBusy(inspect, true, t("common.loading"));
    inspectStatus.textContent = "";
    try {
      const token = await sensitiveCaptchaToken();
      const result = await api.post(
        "/api/admin/backups/" + encodeURIComponent(name) + "/inspect",
        {
          password: backupPassword.input.value,
          admin_password: adminPassword.input.value,
        },
        token ? { headers: { "X-Captcha-Token": token } } : undefined
      );
      inspected = true;
      const manifest = result.manifest || {};
      const diff = result.config_diff || [];
      const changed = diff.filter((item) => item.changed);
      diffBox.innerHTML =
        '<div class="form-note">' +
        escapeHtml(
          t("admin.bk_inspect_summary", {
            version: manifest.version || "—",
            date: manifest.created_at ? formatTime(manifest.created_at) : "—",
            database: manifest.database || "—",
            encrypted: manifest.encrypted ? t("common.yes") : t("common.no"),
          })
        ) +
        "</div>" +
        (changed.length
          ? '<div class="table-wrap mt-2"><table class="data"><thead><tr><th>' +
            escapeHtml(t("admin.bk_diff_key")) +
            "</th><th>" +
            escapeHtml(t("admin.bk_diff_current")) +
            "</th><th>" +
            escapeHtml(t("admin.bk_diff_incoming")) +
            "</th></tr></thead><tbody>" +
            changed
              .map(
                (item) =>
                  "<tr><td><code>" +
                  escapeHtml(item.key) +
                  "</code></td><td>" +
                  escapeHtml(String(item.current)) +
                  "</td><td>" +
                  escapeHtml(String(item.incoming)) +
                  "</td></tr>"
              )
              .join("") +
            "</tbody></table></div>"
          : '<p class="hint mt-2">' + escapeHtml(t("admin.bk_diff_same")) + "</p>");
      inspectStatus.textContent = t("admin.bk_inspected");
    } catch (error) {
      inspected = false;
      toastError(error);
      inspectStatus.textContent = t("admin.bk_inspect_failed");
    } finally {
      setBusy(inspect, false);
      refresh();
    }
  });
  refresh();
  confirm.addEventListener("click", async () => {
    if (confirm.disabled) return;
    setBusy(confirm, true, t("common.loading"));
    try {
      const token = await sensitiveCaptchaToken();
      await api.post(
        "/api/admin/backups/restore",
        {
          name,
          confirm: "RESTORE",
          password: backupPassword.input.value,
          admin_password: adminPassword.input.value,
        },
        token ? { headers: { "X-Captcha-Token": token } } : undefined
      );
      toast(t("admin.bk_restored"), "success", 5000);
      window.location.href = "/login?relogin=1";
    } catch (error) {
      toastError(error);
      setBusy(confirm, false);
    }
  });
}
