"""Verification-code email delivery (SMTP, Resend or console)."""

from __future__ import annotations

import asyncio
import base64
import smtplib
import ssl
from datetime import datetime, timezone
from email.message import EmailMessage
from html import escape
from typing import Any

import httpx

from . import cache, config, db, netguard, security
from .errors import ApiError
from .utils import (
    absolute_url,
    domain_allowed,
    human_size,
    is_valid_email,
    now_ts,
    pick_localized,
    truncate,
)

PURPOSES = {"register", "login", "bind", "reset"}


class MailerError(RuntimeError):
    pass


def configured() -> bool:
    email_cfg = config.cfg()["email"]
    if not email_cfg.get("enabled"):
        return False
    mode = email_cfg.get("mode", "smtp")
    if mode == "console":
        return True
    if not email_cfg.get("from_address"):
        return False
    if mode == "resend":
        return bool(email_cfg.get("resend", {}).get("api_key"))
    smtp = email_cfg.get("smtp", {})
    return bool(smtp.get("host"))


def _from_header() -> str:
    email_cfg = config.cfg()["email"]
    address = str(email_cfg.get("from_address") or "").strip()
    name = str(email_cfg.get("from_name") or "").strip()
    if not address:
        address = str(email_cfg.get("smtp", {}).get("username") or "").strip()
    if not address:
        raise MailerError("No sender address configured")
    return f"{name} <{address}>" if name else address


def _pick_template(templates: Any, locale: str) -> dict[str, str]:
    if not isinstance(templates, dict):
        return {"subject": "{brand_name}", "html": "", "text": ""}
    candidates = [locale, "en", "zh-CN"]
    for key in candidates:
        value = templates.get(key)
        if isinstance(value, dict) and value.get("html"):
            return value
    for value in templates.values():
        if isinstance(value, dict) and value.get("html"):
            return value
    return {"subject": "{brand_name}", "html": "", "text": ""}


def _template(locale: str) -> dict[str, str]:
    return _pick_template(config.cfg()["email"].get("templates"), locale)


def _alert_template(locale: str) -> dict[str, str]:
    return _pick_template(config.cfg()["email"].get("alert_templates"), locale)


def _security_template(locale: str) -> dict[str, str]:
    return _pick_template(config.cfg()["email"].get("security_templates"), locale)


def _export_template(locale: str) -> dict[str, str]:
    return _pick_template(config.cfg()["email"].get("export_templates"), locale)


def _render(text: str, context: dict[str, Any], html: bool = False) -> str:
    result = text or ""
    for key, value in context.items():
        rendered = escape(str(value)) if html else str(value)
        result = result.replace("{" + key + "}", rendered)
    return result


def issue_code(email: str, purpose: str, user_id: int | None = None) -> tuple[str, int]:
    email_cfg = config.cfg()["email"]
    if purpose not in PURPOSES:
        raise ValueError("invalid purpose")
    email = email.strip().lower()
    ttl_minutes = int(email_cfg.get("code_ttl_minutes") or 10)
    ttl_seconds = ttl_minutes * 60
    code = security.random_code(int(email_cfg.get("code_length") or 6))
    now = now_ts()
    db.db.execute(
        "UPDATE email_codes SET consumed = 1 WHERE email = ? AND purpose = ? AND consumed = 0",
        (email, purpose),
    )
    db.db.execute(
        """
        INSERT INTO email_codes (email, purpose, code_hash, user_id, attempts, created_at, expires_at, consumed)
        VALUES (?, ?, ?, ?, 0, ?, ?, 0)
        """,
        (email, purpose, security.hash_code(code, email, purpose), user_id, now, now + ttl_seconds),
    )
    return code, now + ttl_seconds


def verify_code(email: str, purpose: str, code: str) -> str | None:
    """Return an error code, or ``None`` when the code is valid (and consumed)."""
    email_cfg = config.cfg()["email"]
    if not code:
        return "invalid_code"
    email = email.strip().lower()
    row = db.db.query_one(
        """
        SELECT id, code_hash, attempts, expires_at
        FROM email_codes
        WHERE email = ? AND purpose = ? AND consumed = 0
        ORDER BY id DESC LIMIT 1
        """,
        (email, purpose),
    )
    if not row:
        return "invalid_code"
    if int(row["expires_at"]) < now_ts():
        db.db.execute("UPDATE email_codes SET consumed = 1 WHERE id = ?", (row["id"],))
        return "code_expired"
    max_attempts = int(email_cfg.get("max_attempts") or 5)
    attempts = int(row["attempts"] or 0)
    if attempts >= max_attempts:
        db.db.execute("UPDATE email_codes SET consumed = 1 WHERE id = ?", (row["id"],))
        return "code_attempts_exceeded"
    expected = security.hash_code(code.strip(), email, purpose)
    if not security.constant_time_compare(expected, row["code_hash"]):
        # Atomic read-modify-write: concurrent guesses must not all see the
        # same pre-increment value and exceed the attempt budget.
        updated = db.db.execute_rowcount(
            """
            UPDATE email_codes
            SET attempts = attempts + 1,
                consumed = CASE WHEN attempts + 1 >= ? THEN 1 ELSE consumed END
            WHERE id = ? AND consumed = 0 AND attempts < ?
            """,
            (max_attempts, row["id"], max_attempts),
        )
        if updated == 0:
            return "code_attempts_exceeded"
        fresh = db.db.query_one(
            "SELECT attempts FROM email_codes WHERE id = ?", (row["id"],)
        )
        if int((fresh or {}).get("attempts") or 0) >= max_attempts:
            return "code_attempts_exceeded"
        return "invalid_code"
    updated = db.db.execute_rowcount(
        "UPDATE email_codes SET consumed = 1 WHERE id = ? AND consumed = 0 AND attempts < ?",
        (row["id"], max_attempts),
    )
    if updated == 0:
        return "invalid_code"
    return None


def _context(email: str, code: str, ttl_minutes: int, username: str = "") -> dict[str, Any]:
    cfg = config.cfg()
    issuer = cfg["server"]["issuer"].rstrip("/")
    return {
        "brand_name": cfg["brand"].get("name") or "LynkAuth",
        "code": code,
        "expires_minutes": ttl_minutes,
        "email": email,
        "username": username or email.split("@")[0],
        "site_url": issuer,
        "year": now_ts() // 31536000 + 1970,
    }


async def _send_smtp(
    subject: str,
    html: str,
    text: str,
    to: str,
    attachments: list[tuple[str, str, bytes]] | None = None,
) -> None:
    email_cfg = config.cfg()["email"]
    smtp_cfg = email_cfg.get("smtp", {})
    host = str(smtp_cfg.get("host") or "").strip()
    port = int(smtp_cfg.get("port") or 465)
    timeout = float(smtp_cfg.get("timeout") or 15)
    security_mode = str(smtp_cfg.get("security") or "ssl").lower()
    username = str(smtp_cfg.get("username") or "")
    password = str(smtp_cfg.get("password") or "")

    message = EmailMessage()
    message["From"] = _from_header()
    message["To"] = to
    message["Subject"] = subject
    reply_to = str(email_cfg.get("reply_to") or "").strip()
    if reply_to:
        message["Reply-To"] = reply_to
    message.set_content(text or "")
    if html:
        message.add_alternative(html, subtype="html")
    for filename, mime, raw in attachments or []:
        maintype, _, subtype = mime.partition("/")
        message.add_attachment(
            raw,
            maintype=maintype or "application",
            subtype=subtype or "octet-stream",
            filename=filename,
        )

    def run() -> None:
        if security_mode == "ssl":
            server = smtplib.SMTP_SSL(host, port, timeout=timeout, context=ssl.create_default_context())
        else:
            server = smtplib.SMTP(host, port, timeout=timeout)
        try:
            if security_mode == "starttls":
                server.starttls(context=ssl.create_default_context())
            if username:
                server.login(username, password)
            server.send_message(message)
        finally:
            try:
                server.quit()
            except Exception:
                pass

    await asyncio.to_thread(run)


async def _send_resend(
    subject: str,
    html: str,
    text: str,
    to: str,
    attachments: list[tuple[str, str, bytes]] | None = None,
) -> None:
    email_cfg = config.cfg()["email"]
    resend_cfg = email_cfg.get("resend", {})
    api_key = str(resend_cfg.get("api_key") or "")
    endpoint = str(resend_cfg.get("endpoint") or "https://api.resend.com/emails")
    payload = {
        "from": _from_header(),
        "to": [to],
        "subject": subject,
        "html": html or text,
        "text": text or "",
    }
    reply_to = str(email_cfg.get("reply_to") or "").strip()
    if reply_to:
        payload["reply_to"] = reply_to
    if attachments:
        payload["attachments"] = [
            {
                "filename": filename,
                "content": base64.b64encode(raw).decode("ascii"),
            }
            for filename, mime, raw in attachments
        ]
    try:
        netguard.ensure_public(endpoint)
    except netguard.BlockedDestination as exc:
        raise MailerError("Resend endpoint is not allowed") from exc
    async with httpx.AsyncClient(
        timeout=20, follow_redirects=netguard.follow_redirects()
    ) as client:
        response = await client.post(
            endpoint,
            json=payload,
            headers={"Authorization": f"Bearer {api_key}"},
        )
    if response.status_code >= 400:
        raise MailerError(f"Resend rejected the message ({response.status_code}): {response.text[:200]}")


async def send_raw(
    to: str,
    subject: str,
    html: str,
    text: str,
    attachments: list[tuple[str, str, bytes]] | None = None,
) -> None:
    if not is_valid_email(to):
        raise MailerError("Invalid recipient address")
    mode = config.cfg()["email"].get("mode", "smtp")
    if mode == "console":
        print(
            "\n----- LynkAuth console mail -----\n"
            f"To: {to}\n"
            f"Subject: {subject}\n"
            f"{text or html}\n"
            "---------------------------------\n",
            flush=True,
        )
        return
    if mode == "resend":
        await _send_resend(subject, html, text, to, attachments)
        return
    await _send_smtp(subject, html, text, to, attachments)


async def send_code(
    email: str,
    purpose: str,
    locale: str,
    username: str = "",
    ip: str = "",
    user_id: int | None = None,
) -> dict[str, Any]:
    cfg = config.cfg()
    email_cfg = cfg["email"]
    if not email_cfg.get("enabled"):
        raise ApiError("email_disabled")
    if not configured():
        raise ApiError("email_not_configured")
    email = (email or "").strip().lower()
    if not is_valid_email(email):
        raise ApiError("validation_failed", params={"field": "email"})
    allowed, reason = domain_allowed(email)
    if not allowed:
        raise ApiError(reason or "email_domain_not_allowed")

    interval = int(email_cfg.get("resend_interval") or 60)
    cooldown_key = f"email:cd:{email}:{purpose}"
    if interval > 0:
        marker = cache.cache.get(cooldown_key)
        if isinstance(marker, (int, float)):
            remaining = int(float(marker) - now_ts())
            if remaining > 0:
                raise ApiError("code_cooldown", params={"retry_after": remaining})

    limits = cfg["rate_limit"]
    if limits.get("enabled", True):
        per_email = int(limits.get("email_code_per_email_hour") or 5)
        if per_email > 0:
            count = cache.cache.incr(f"rl:email:{email}", 3600)
            if count > per_email:
                raise ApiError("rate_limited", params={"retry_after": 3600})
        if ip:
            per_ip = int(limits.get("email_code_per_hour") or 10)
            if per_ip > 0:
                count = cache.cache.incr(f"rl:email-ip:{ip}", 3600)
                if count > per_ip:
                    raise ApiError("rate_limited", params={"retry_after": 3600})

    code, expires_at = issue_code(email, purpose, user_id=user_id)
    ttl_minutes = int(email_cfg.get("code_ttl_minutes") or 10)
    template = _template(locale)
    context = _context(email, code, ttl_minutes, username=username)
    subject = _render(template.get("subject") or "{brand_name}", context)
    html = _render(template.get("html") or "", context, html=True)
    text = _render(template.get("text") or "", context)
    try:
        await send_raw(email, subject, html, text)
    except Exception as exc:
        print(f"[LynkAuth] email delivery failed: {type(exc).__name__}: {exc}", flush=True)
        raise ApiError("email_send_failed") from exc

    if interval > 0:
        cache.cache.set(cooldown_key, now_ts() + interval, interval)
    return {"ok": True, "expires_in": max(0, expires_at - now_ts()), "cooldown": interval}


async def send_login_alert(
    user: dict[str, Any],
    ip: str,
    location: str,
    device: str,
    locale: str = "en",
) -> None:
    """Send the "new device" notification; failures are logged by the caller."""
    cfg = config.cfg()
    email_cfg = cfg["email"]
    if not email_cfg.get("enabled") or not configured():
        return
    address = str(user.get("email") or "").strip()
    if not is_valid_email(address):
        return
    allowed, _reason = domain_allowed(address)
    if not allowed:
        return
    template = _alert_template(locale)
    context = {
        "brand_name": cfg["brand"].get("name") or "LynkAuth",
        "username": user.get("nickname") or user.get("username") or "",
        "email": address,
        "ip": ip or "-",
        "location": location or "-",
        "device": device or "-",
        "time": datetime.fromtimestamp(now_ts(), timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "site_url": cfg["server"]["issuer"].rstrip("/"),
        "year": now_ts() // 31536000 + 1970,
    }
    subject = _render(template.get("subject") or "{brand_name}", context)
    html = _render(template.get("html") or "", context, html=True)
    text = _render(template.get("text") or "", context)
    await send_raw(address, subject, html, text)


SECURITY_ACTIONS: dict[str, dict[str, str]] = {
    "email_change": {
        "zh-CN": "登录邮箱已变更",
        "en": "Sign-in email changed",
    },
    "password_change": {
        "zh-CN": "登录密码已变更",
        "en": "Password changed",
    },
    "recovery_code": {
        "zh-CN": "恢复码已被使用",
        "en": "Recovery code used",
    },
    "account_deletion": {
        "zh-CN": "账号注销申请",
        "en": "Account deletion requested",
    },
}


def _security_alert_body(locale: str, action: str, context: dict[str, Any]) -> tuple[str, str, str]:
    lang = "zh-CN" if str(locale or "").lower().startswith("zh") else "en"
    title = SECURITY_ACTIONS.get(action, {}).get(lang, action)
    template = _security_template(lang)
    note = str(context.get("note") or "")
    if note:
        if action == "email_change":
            note = f"新的登录邮箱：{note}" if lang == "zh-CN" else f"New sign-in email: {note}"
        elif action == "recovery_code":
            note = (
                f"剩余可用恢复码：{note}" if lang == "zh-CN" else f"Remaining recovery codes: {note}"
            )
        elif action == "account_deletion":
            note = (
                f"注销生效时间：{note}" if lang == "zh-CN" else f"Deletion takes effect: {note}"
            )
        else:
            note = f"说明：{note}" if lang == "zh-CN" else f"Details: {note}"
    values = {
        **context,
        "action": title,
        "note": note,
        "username": context.get("username") or "",
    }
    subject = _render(template.get("subject") or "{brand_name}", values)
    html = _render(template.get("html") or "", values, html=True)
    text = _render(template.get("text") or "", values)
    return subject, html, text


async def send_security_alert(
    user: dict[str, Any],
    action: str,
    locale: str = "en",
    ip: str = "",
    device: str = "",
    note: str = "",
) -> None:
    """Tell the current mailbox that something sensitive changed.

    Sent *before* a new address takes effect, so that the legitimate owner of
    the old mailbox learns about an account takeover attempt.
    """
    email_cfg = config.cfg()["email"]
    if not email_cfg.get("enabled") or not email_cfg.get("security_alert", True):
        return
    if not configured():
        return
    address = str(user.get("email") or "").strip()
    if not is_valid_email(address):
        return
    allowed, _reason = domain_allowed(address)
    if not allowed:
        return
    cfg = config.cfg()
    context = {
        "brand_name": cfg["brand"].get("name") or "LynkAuth",
        "username": user.get("nickname") or user.get("username") or "",
        "time": datetime.fromtimestamp(now_ts(), timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "ip": ip or "-",
        "device": device or "-",
        "site_url": cfg["server"]["issuer"].rstrip("/"),
        "note": note,
    }
    subject, html, text = _security_alert_body(locale, action, context)
    try:
        await send_raw(address, subject, html, text)
    except Exception as exc:
        print(f"[LynkAuth] security alert failed: {exc}", flush=True)


async def send_data_export(
    user: dict[str, Any], locale: str, filename: str, payload: bytes
) -> None:
    """Email the personal data archive as an attachment."""
    cfg = config.cfg()
    email_cfg = cfg["email"]
    if not email_cfg.get("enabled") or not configured():
        raise ApiError("email_not_configured")
    address = str(user.get("email") or "").strip()
    if not is_valid_email(address):
        raise ApiError("email_required")
    allowed, reason = domain_allowed(address)
    if not allowed:
        raise ApiError(reason or "email_domain_not_allowed")
    lang = "zh-CN" if str(locale or "").lower().startswith("zh") else "en"
    template = _export_template(lang)
    context = {
        "brand_name": cfg["brand"].get("name") or "LynkAuth",
        "username": user.get("nickname") or user.get("username") or "",
        "email": address,
        "filename": filename,
        "size": human_size(len(payload)),
        "site_url": cfg["server"]["issuer"].rstrip("/"),
        "year": now_ts() // 31536000 + 1970,
    }
    subject = _render(template.get("subject") or "{brand_name}", context)
    html = _render(template.get("html") or "", context, html=True)
    text = _render(template.get("text") or "", context)
    await send_raw(
        address,
        subject,
        html,
        text,
        [(filename, "application/zip", payload)],
    )


def _sample_context(kind: str, to: str, locale: str) -> tuple[dict[str, str], dict[str, str]]:
    cfg = config.cfg()
    brand = cfg["brand"].get("name") or "LynkAuth"
    common = {
        "brand_name": brand,
        "username": "demo",
        "email": to,
        "site_url": cfg["server"]["issuer"].rstrip("/"),
        "year": now_ts() // 31536000 + 1970,
    }
    stamp = datetime.fromtimestamp(now_ts(), timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    if kind == "alert":
        return _alert_template(locale), {
            **common,
            "ip": "203.0.113.24",
            "location": "Example City · Example ISP",
            "device": "Chrome · Windows",
            "time": stamp,
        }
    if kind == "security":
        lang = "zh-CN" if str(locale).lower().startswith("zh") else "en"
        return _security_template(locale), {
            **common,
            "action": "登录密码已变更" if lang == "zh-CN" else "Password changed",
            "note": "说明：管理员在测试邮件模板。" if lang == "zh-CN" else "Details: template test.",
            "ip": "203.0.113.24",
            "device": "Chrome · Windows",
            "time": stamp,
        }
    if kind == "export":
        return _export_template(locale), {
            **common,
            "filename": "lynkauth-export-demo-20260101-000000.zip",
            "size": "2.40 MB",
        }
    return _template(locale), _context(
        to, "123456", int(cfg["email"].get("code_ttl_minutes") or 10), "test"
    )


async def send_test(to: str, locale: str = "en", kind: str = "code") -> None:
    cfg = config.cfg()
    if not cfg["email"].get("enabled"):
        raise ApiError("email_disabled")
    if not configured():
        raise ApiError("email_not_configured")
    template, context = _sample_context(kind, to, locale)
    subject = "[Test] " + _render(template.get("subject") or "{brand_name}", context)
    html = _render(template.get("html") or "", context, html=True)
    text = _render(template.get("text") or "", context)
    try:
        await send_raw(to, subject, html, text)
    except Exception as exc:
        print(f"[LynkAuth] email delivery failed: {type(exc).__name__}: {exc}", flush=True)
        raise ApiError("email_send_failed") from exc


def template_preview(locale: str, kind: str = "code") -> dict[str, str]:
    template, context = _sample_context(kind, "user@example.com", locale)
    return {
        "subject": _render(template.get("subject") or "", context),
        "html": _render(template.get("html") or "", context, html=True),
        "text": _render(template.get("text") or "", context),
    }
