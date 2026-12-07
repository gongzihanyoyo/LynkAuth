import { api } from "./api.js";
import { escapeHtml, formatTime, openDialog, sanitizeHtml, toast, toastError } from "./ui.js";
import { getLocale, t } from "./i18n/index.js";

export async function fetchAnnouncements() {
  try {
    const data = await api.get("/api/public/announcements?locale=" + encodeURIComponent(getLocale()));
    return data.announcements || [];
  } catch (error) {
    return [];
  }
}

export function announcementBadge(level) {
  const map = {
    info: [t("admin.ann_level_info"), "badge-info"],
    warning: [t("admin.ann_level_warning"), "badge-warning"],
    critical: [t("admin.ann_level_critical"), "badge-danger"],
  };
  const entry = map[level] || map.info;
  return '<span class="badge ' + entry[1] + '">' + escapeHtml(entry[0]) + "</span>";
}

export function renderAnnouncementList(container, items) {
  if (!container) return;
  if (!items.length) {
    container.innerHTML = '<div class="empty">' + escapeHtml(t("console.no_announcements")) + "</div>";
    return;
  }
  container.innerHTML = items
    .map(
      (item) =>
        '<article class="announcement-item is-clickable" data-announcement="' +
        escapeHtml(String(item.id)) +
        '" role="button" tabindex="0">' +
        '<div class="row-between mb-1"><div class="row gap-1 items-center">' +
        announcementBadge(item.level) +
        "<strong>" +
        escapeHtml(item.title) +
        "</strong></div>" +
        '<span class="faint small">' +
        formatTime(item.created_at, { seconds: false }) +
        "</span></div>" +
        '<div class="md-body announcement-clamp">' +
        sanitizeHtml(item.html) +
        "</div>" +
        '<div class="announcement-more small muted">' +
        escapeHtml(t("console.announcement_more")) +
        "</div></article>"
    )
    .join("");

  // Long announcements are clamped; the full body opens in a dialog.
  const byId = new Map(items.map((item) => [String(item.id), item]));
  container.querySelectorAll("[data-announcement]").forEach((node) => {
    const item = byId.get(node.getAttribute("data-announcement"));
    if (!item) return;
    const open = () => {
      const body = document.createElement("div");
      body.innerHTML =
        '<div class="row-between mb-1"><div class="row gap-1 items-center">' +
        announcementBadge(item.level) +
        "<strong>" +
        escapeHtml(item.title) +
        "</strong></div>" +
        '<span class="faint small">' +
        formatTime(item.created_at, { seconds: false }) +
        "</span></div>" +
        '<div class="md-body">' +
        sanitizeHtml(item.html) +
        "</div>";
      openDialog({ title: t("console.announcements"), body, size: "lg" });
    };
    node.addEventListener("click", open);
    node.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        open();
      }
    });
  });
}

export async function showAnnouncementPopup(items) {
  const queue = items.filter((item) => !item.dismissed);
  if (!queue.length) return;
  let index = 0;

  const openCurrent = () => {
    const item = queue[index];
    if (!item) return;
    const isLast = index === queue.length - 1;
    const footer = [];
    if (item.dismissible) {
      const dismiss = document.createElement("button");
      dismiss.type = "button";
      dismiss.className = "btn btn-ghost";
      dismiss.textContent = t("common.dismiss");
      dismiss.addEventListener("click", async () => {
        try {
          await api.post("/api/public/announcements/" + encodeURIComponent(item.id) + "/dismiss");
          item.dismissed = true;
        } catch (error) {
          toastError(error);
        }
        advance();
      });
      footer.push(dismiss);
    }
    const next = document.createElement("button");
    next.type = "button";
    next.className = "btn";
    next.textContent = isLast ? t("common.done") : t("common.next_announcement");
    next.addEventListener("click", () => advance());
    footer.push(next);

    const body = document.createElement("div");
    body.innerHTML =
      '<div class="announcement-level ' +
      escapeHtml(item.level || "info") +
      '">' +
      escapeHtml(
        item.level === "critical"
          ? t("admin.ann_level_critical")
          : item.level === "warning"
            ? t("admin.ann_level_warning")
            : t("admin.ann_level_info")
      ) +
      "</div>" +
      '<div class="md-body">' +
      sanitizeHtml(item.html) +
      "</div>";

    const dialog = openDialog({
      title: item.title,
      body,
      footer,
      size: "lg",
      onClose: () => {
        if (dialog && dialog.root && dialog.root.parentElement) {
          dialog.root.parentElement.classList.remove("announcement-modal");
        }
      },
    });
    dialog.root.parentElement.classList.add("announcement-modal");
    dialog.root.parentElement.dataset.announcement = "1";

    function advance() {
      dialog.close();
      index += 1;
      if (index < queue.length) {
        window.setTimeout(openCurrent, 80);
      }
    }
  };

  openCurrent();
}

export function announcementActions(items) {
  return items.filter((item) => !item.dismissed);
}

export function safeAnnouncementHtml(item) {
  return sanitizeHtml(item.html);
}

export function announceError(message) {
  toast(message, "error");
}
