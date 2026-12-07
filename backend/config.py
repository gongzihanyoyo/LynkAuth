"""Configuration management.

Every runtime setting lives in one JSON document (``config.json`` by default,
overridable with the ``LYNKAUTH_CONFIG`` environment variable so tests can use
an isolated copy). Missing keys are filled from ``DEFAULT_CONFIG`` and written
back; keys that LynkAuth does not know about are ignored at runtime but kept on
disk so that a newer version's settings are not destroyed by an older one.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import re
import secrets
import tempfile
import threading
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_PATH = Path(
    os.environ.get("LYNKAUTH_CONFIG") or (BASE_DIR / "config.json")
).expanduser()
if not CONFIG_PATH.is_absolute():
    CONFIG_PATH = (BASE_DIR / CONFIG_PATH).resolve()

SUPPORTED_LOCALES = ["zh-CN", "en"]

DEFAULT_EMAIL_TEMPLATES: dict[str, dict[str, str]] = {
    "zh-CN": {
        "subject": "{brand_name} 验证码",
        "html": """<div style="margin:0;padding:32px 12px;background:#f4f6fb;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;">
  <div style="max-width:560px;margin:0 auto;background:#ffffff;border-radius:14px;padding:36px 32px;color:#1d2433;">
    <div style="font-size:19px;font-weight:700;margin-bottom:24px;">{brand_name}</div>
    <p style="margin:0 0 12px;font-size:15px;line-height:1.7;">你好，</p>
    <p style="margin:0 0 24px;font-size:15px;line-height:1.7;">你正在进行邮箱验证，本次验证码为：</p>
    <div style="font-size:30px;font-weight:700;letter-spacing:8px;padding:16px 0;text-align:center;background:#f4f6fb;border-radius:10px;color:#2b6cf6;">{code}</div>
    <p style="margin:24px 0 0;font-size:13px;line-height:1.7;color:#667085;">验证码 {expires_minutes} 分钟内有效。如果这不是你的操作，请忽略本邮件。</p>
    <p style="margin:18px 0 0;font-size:12px;line-height:1.7;color:#98a2b3;">此邮件由系统自动发送，请勿直接回复。{site_url}</p>
  </div>
</div>""",
        "text": """{brand_name}

你正在进行邮箱验证，本次验证码为：{code}

验证码 {expires_minutes} 分钟内有效。如果这不是你的操作，请忽略本邮件。

此邮件由系统自动发送，请勿直接回复。
{site_url}""",
    },
    "en": {
        "subject": "{brand_name} verification code",
        "html": """<div style="margin:0;padding:32px 12px;background:#f4f6fb;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif;">
  <div style="max-width:560px;margin:0 auto;background:#ffffff;border-radius:14px;padding:36px 32px;color:#1d2433;">
    <div style="font-size:19px;font-weight:700;margin-bottom:24px;">{brand_name}</div>
    <p style="margin:0 0 12px;font-size:15px;line-height:1.7;">Hello,</p>
    <p style="margin:0 0 24px;font-size:15px;line-height:1.7;">Use the following code to verify your email address:</p>
    <div style="font-size:30px;font-weight:700;letter-spacing:8px;padding:16px 0;text-align:center;background:#f4f6fb;border-radius:10px;color:#2b6cf6;">{code}</div>
    <p style="margin:24px 0 0;font-size:13px;line-height:1.7;color:#667085;">This code expires in {expires_minutes} minutes. If you did not request it, you can safely ignore this email.</p>
    <p style="margin:18px 0 0;font-size:12px;line-height:1.7;color:#98a2b3;">This message was sent automatically, please do not reply. {site_url}</p>
  </div>
</div>""",
        "text": """{brand_name}

Use the following code to verify your email address: {code}

This code expires in {expires_minutes} minutes. If you did not request it, you can safely ignore this email.

This message was sent automatically, please do not reply.
{site_url}""",
    },
}

DEFAULT_ALERT_TEMPLATES: dict[str, dict[str, str]] = {
    "zh-CN": {
        "subject": "{brand_name} 新设备登录提醒",
        "html": """<div style="margin:0;padding:32px 12px;background:#f4f6fb;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;">
  <div style="max-width:560px;margin:0 auto;background:#ffffff;border-radius:14px;padding:36px 32px;color:#1d2433;">
    <div style="font-size:19px;font-weight:700;margin-bottom:24px;">{brand_name}</div>
    <p style="margin:0 0 12px;font-size:15px;line-height:1.7;">你好，{username}：</p>
    <p style="margin:0 0 20px;font-size:15px;line-height:1.7;">你的账号刚刚在一台新设备上登录。如果这是你本人的操作，可以忽略本邮件。</p>
    <table style="width:100%;font-size:14px;line-height:1.8;color:#1d2433;border-collapse:collapse;">
      <tr><td style="width:96px;color:#667085;">时间</td><td>{time}</td></tr>
      <tr><td style="color:#667085;">设备</td><td>{device}</td></tr>
      <tr><td style="color:#667085;">IP 地址</td><td>{ip}</td></tr>
      <tr><td style="color:#667085;">位置</td><td>{location}</td></tr>
    </table>
    <p style="margin:24px 0 0;font-size:14px;line-height:1.7;color:#b42318;">如果不是你本人操作，请立即修改密码，并检查已绑定的第三方账号与授权应用。</p>
    <p style="margin:18px 0 0;font-size:12px;line-height:1.7;color:#98a2b3;">此邮件由系统自动发送，请勿直接回复。{site_url}</p>
  </div>
</div>""",
        "text": """{brand_name}

你好，{username}：

你的账号刚刚在一台新设备上登录。如果这是你本人的操作，可以忽略本邮件。

时间：{time}
设备：{device}
IP 地址：{ip}
位置：{location}

如果不是你本人操作，请立即修改密码，并检查已绑定的第三方账号与授权应用。

此邮件由系统自动发送，请勿直接回复。
{site_url}""",
    },
    "en": {
        "subject": "{brand_name} new sign-in alert",
        "html": """<div style="margin:0;padding:32px 12px;background:#f4f6fb;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif;">
  <div style="max-width:560px;margin:0 auto;background:#ffffff;border-radius:14px;padding:36px 32px;color:#1d2433;">
    <div style="font-size:19px;font-weight:700;margin-bottom:24px;">{brand_name}</div>
    <p style="margin:0 0 12px;font-size:15px;line-height:1.7;">Hello {username},</p>
    <p style="margin:0 0 20px;font-size:15px;line-height:1.7;">Your account was just used to sign in from a new device. If this was you, you can ignore this email.</p>
    <table style="width:100%;font-size:14px;line-height:1.8;color:#1d2433;border-collapse:collapse;">
      <tr><td style="width:110px;color:#667085;">Time</td><td>{time}</td></tr>
      <tr><td style="color:#667085;">Device</td><td>{device}</td></tr>
      <tr><td style="color:#667085;">IP address</td><td>{ip}</td></tr>
      <tr><td style="color:#667085;">Location</td><td>{location}</td></tr>
    </table>
    <p style="margin:24px 0 0;font-size:14px;line-height:1.7;color:#b42318;">If this was not you, change your password immediately and review your linked accounts and authorized applications.</p>
    <p style="margin:18px 0 0;font-size:12px;line-height:1.7;color:#98a2b3;">This message was sent automatically, please do not reply. {site_url}</p>
  </div>
</div>""",
        "text": """{brand_name}

Hello {username},

Your account was just used to sign in from a new device. If this was you, you can ignore this email.

Time: {time}
Device: {device}
IP address: {ip}
Location: {location}

If this was not you, change your password immediately and review your linked accounts and authorized applications.

This message was sent automatically, please do not reply.
{site_url}""",
    },
}

def _mail_shell(body_html: str) -> str:
    return (
        '<div style="margin:0;padding:32px 12px;background:#f4f6fb;font-family:-apple-system,'
        "BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;\">"
        '<div style="max-width:560px;margin:0 auto;background:#ffffff;border-radius:14px;'
        'padding:36px 32px;color:#1d2433;">'
        '<div style="font-size:19px;font-weight:700;margin-bottom:24px;">{brand_name}</div>'
        + body_html
        + '<p style="margin:24px 0 0;font-size:12px;line-height:1.7;color:#98a2b3;">'
        "{site_url}</p></div></div>"
    )


def _mail_paragraphs(lines: list[str]) -> str:
    return "".join(
        '<p style="margin:0 0 12px;font-size:15px;line-height:1.7;">' + line + "</p>"
        for line in lines
    )


DEFAULT_EXPORT_TEMPLATES: dict[str, dict[str, str]] = {
    "zh-CN": {
        "subject": "{brand_name} 个人数据导出",
        "html": _mail_shell(
            _mail_paragraphs(
                [
                    "你好，{username}：",
                    "你申请的个人数据导出已生成，见附件 {filename}（{size}）。",
                    "压缩包内包含账号资料、第三方绑定、授权应用、登录会话、设备、通行密钥与审计记录；"
                    "密码哈希、二次验证密钥、恢复码和令牌不会导出。",
                    "如果这不是你本人的操作，请立即修改密码。",
                ]
            )
        ),
        "text": """{brand_name}

你好，{username}：

你申请的个人数据导出已生成，见附件 {filename}（{size}）。
压缩包内包含账号资料、第三方绑定、授权应用、登录会话、设备、通行密钥与审计记录；
密码哈希、二次验证密钥、恢复码和令牌不会导出。

如果这不是你本人的操作，请立即修改密码。
{site_url}""",
    },
    "en": {
        "subject": "{brand_name} personal data export",
        "html": _mail_shell(
            _mail_paragraphs(
                [
                    "Hello {username},",
                    "Your personal data export is attached as {filename} ({size}).",
                    "It contains your profile, linked identities, authorized applications, sessions, "
                    "devices, passkeys and audit records. Password hashes, TOTP secrets, recovery codes "
                    "and tokens are never included.",
                    "If you did not request this, change your password immediately.",
                ]
            )
        ),
        "text": """{brand_name}

Hello {username},

Your personal data export is attached as {filename} ({size}).
It contains your profile, linked identities, authorized applications, sessions, devices,
passkeys and audit records. Password hashes, TOTP secrets, recovery codes and tokens are
never included.

If you did not request this, change your password immediately.
{site_url}""",
    },
}

DEFAULT_SECURITY_TEMPLATES: dict[str, dict[str, str]] = {
    "zh-CN": {
        "subject": "{brand_name} 安全提醒：{action}",
        "html": _mail_shell(
            _mail_paragraphs(
                [
                    "你好，{username}：",
                    "你的账号刚刚完成了一项敏感操作：{action}。",
                    "{note}",
                    "时间：{time}",
                    "IP 地址：{ip}",
                    "设备：{device}",
                    "如果这不是你本人的操作，请立即修改密码并检查账号的登录方式与设备。",
                ]
            )
        ),
        "text": """{brand_name}

你好，{username}：

你的账号刚刚完成了一项敏感操作：{action}。
{note}
时间：{time}
IP 地址：{ip}
设备：{device}

如果这不是你本人的操作，请立即修改密码并检查账号的登录方式与设备。
{site_url}""",
    },
    "en": {
        "subject": "{brand_name} security alert: {action}",
        "html": _mail_shell(
            _mail_paragraphs(
                [
                    "Hello {username},",
                    "A sensitive change was just made to your account: {action}.",
                    "{note}",
                    "Time: {time}",
                    "IP address: {ip}",
                    "Device: {device}",
                    "If this was not you, change your password immediately and review your sign-in "
                    "methods and devices.",
                ]
            )
        ),
        "text": """{brand_name}

Hello {username},

A sensitive change was just made to your account: {action}.
{note}
Time: {time}
IP address: {ip}
Device: {device}

If this was not you, change your password immediately and review your sign-in methods and devices.
{site_url}""",
    },
}

DEFAULT_TERMS_ZH = """# 使用协议

欢迎使用本服务。访问或使用本服务即表示你已阅读并同意本协议。

## 1. 账号

你应妥善保管账号凭据，并对账号下发生的活动负责。不得将账号用于违法用途，不得尝试访问他人账号或系统数据。

## 2. 服务内容

本服务提供统一身份认证与授权登录能力。服务按“现状”提供，管理员可能在不另行通知的情况下调整功能或暂停服务。

## 3. 用户内容

你上传的头像、昵称等资料不得侵犯他人权利。管理员有权删除违规内容并限制相关账号。

## 4. 责任限制

在法律允许的范围内，服务提供方不对因使用或无法使用本服务造成的间接损失承担责任。

## 5. 变更

本协议可能更新，更新后的文本将在本页面公布。继续使用本服务视为接受更新后的协议。
"""

DEFAULT_TERMS_EN = """# Terms of Service

Welcome. By accessing or using this service you agree to these terms.

## 1. Accounts

You are responsible for safeguarding your credentials and for all activity under your account. Do not use the service for unlawful purposes or attempt to access other accounts or system data.

## 2. Service

This service provides unified authentication and authorization. It is provided "as is"; the operator may change features or suspend the service without prior notice.

## 3. User content

Avatars, nicknames and other profile data must not infringe the rights of others. The operator may remove abusive content and restrict the related account.

## 4. Limitation of liability

To the extent permitted by law, the operator is not liable for indirect damages arising from the use of, or inability to use, the service.

## 5. Changes

These terms may be updated. The current version is always published on this page. Continued use constitutes acceptance of the updated terms.
"""

DEFAULT_PRIVACY_ZH = """# 隐私政策

本政策说明本服务收集哪些信息以及如何使用它们。

## 1. 收集的信息

- 账号信息：用户名、昵称、密码哈希、头像。
- 联系方式：你绑定并验证的邮箱地址。
- 第三方登录标识：你主动绑定的第三方平台账号标识。
- 技术信息：登录时间、IP 地址、浏览器标识、操作审计记录。

## 2. 使用目的

上述信息用于身份认证、账号安全、故障排查与滥用防护，不会用于广告投放。

## 3. 存储与保留

数据存储在服务部署者控制的服务器上。审计日志按管理员配置的保留期限自动清理。

## 4. 第三方

当你使用第三方平台登录时，该平台会依据其自身隐私政策处理数据。本服务仅在必要时将授权码兑换为账号标识。

## 5. 你的权利

你可以在控制台修改个人资料、换绑邮箱、解绑第三方账号、撤销对下游应用的授权，或联系管理员删除账号。
"""

DEFAULT_PRIVACY_EN = """# Privacy Policy

This policy explains what this service collects and how it is used.

## 1. Data we collect

- Account data: username, nickname, password hash, avatar.
- Contact data: the email address you bind and verify.
- Federated identities: identifiers of third-party accounts you choose to link.
- Technical data: sign-in time, IP address, browser identifier, audit records.

## 2. Purpose

The data is used for authentication, account security, troubleshooting and abuse prevention. It is not used for advertising.

## 3. Storage and retention

Data is stored on servers controlled by the deployment operator. Audit logs are purged according to the configured retention period.

## 4. Third parties

When you sign in with a third-party platform, that platform processes data under its own privacy policy. This service only exchanges the authorization code for the account identifier when necessary.

## 5. Your rights

You can update your profile, change your email, unlink third-party accounts, revoke downstream applications, or ask the operator to delete your account.
"""

DEFAULT_ROBOTS = """User-agent: *
Disallow: /admin
Disallow: /console
Disallow: /api/
Disallow: /oauth/
Allow: /
"""


DEFAULT_CONFIG: dict[str, Any] = {
    "brand": {
        "name": "LynkAuth",
        "tagline": {
            "zh-CN": "统一身份认证平台",
            "en": "Unified identity platform",
        },
        "logo": "/media/logo.png",
        "background_image": "",
        "theme_color": "#5b7cfa",
        "footer_text": "",
        "login_features": [
            {
                "id": "feature-1",
                "text": {
                    "zh-CN": "一个账号，登录所有接入应用",
                    "en": "One account for every connected app",
                },
            },
            {
                "id": "feature-2",
                "text": {
                    "zh-CN": "完整支持 OAuth 2.0 与 OpenID Connect",
                    "en": "OAuth 2.0 and OpenID Connect compliant",
                },
            },
            {
                "id": "feature-3",
                "text": {
                    "zh-CN": "可绑定 GitHub、微软等第三方账号",
                    "en": "Bring your own GitHub or Microsoft account",
                },
            },
        ],
        "robots_txt": DEFAULT_ROBOTS,
        "footer_links": [
            {
                "id": "terms",
                "label": {"zh-CN": "使用协议", "en": "Terms of Service"},
                "type": "doc",
                "doc": "terms",
                "url": "",
                "new_tab": False,
            },
            {
                "id": "privacy",
                "label": {"zh-CN": "隐私政策", "en": "Privacy Policy"},
                "type": "doc",
                "doc": "privacy",
                "url": "",
                "new_tab": False,
            },
        ],
        "terms": {
            "mode": "internal",
            "url": "",
            "title": {"zh-CN": "使用协议", "en": "Terms of Service"},
            "content": {"zh-CN": DEFAULT_TERMS_ZH, "en": DEFAULT_TERMS_EN},
            "updated_at": 0,
        },
        "privacy": {
            "mode": "internal",
            "url": "",
            "title": {"zh-CN": "隐私政策", "en": "Privacy Policy"},
            "content": {"zh-CN": DEFAULT_PRIVACY_ZH, "en": DEFAULT_PRIVACY_EN},
            "updated_at": 0,
        },
    },
    "server": {
        "host": "127.0.0.1",
        "port": 2501,
        "issuer": "http://127.0.0.1:2501",
        "cookie_secure": False,
        # Off by default: a fresh deployment must be reachable before the
        # admin has had a chance to set `issuer`, and a mismatch would lock
        # them out of the web UI. Enable it in 安全 after the issuer is final.
        "enforce_host": False,
        "ip": {
            "mode": "auto",
            "header": "X-Forwarded-For",
            "index": -1,
            "trusted_proxies": ["127.0.0.1/32", "::1/128"],
        },
    },
    "admin": {
        "password_hash": "",
        "totp_secret": "",
        "totp_enabled": False,
        "totp_last_counter": 0,
        "totp_confirmed_at": 0,
    },
    "database": {
        "type": "sqlite",
        "sqlite_path": "sqlite.db",
        "mysql": {
            "host": "127.0.0.1",
            "port": 3306,
            "user": "lynkauth",
            "password": "",
            "database": "lynkauth",
            "charset": "utf8mb4",
        },
    },
    "redis": {
        "enabled": False,
        "host": "127.0.0.1",
        "port": 6379,
        "password": "",
        "db": 0,
        "prefix": "lynkauth:",
        "timeout": 3,
    },
    "storage": {
        "data_dir": "data",
        "image_mode": "database",
    },
    "session": {
        "ttl_hours": 72,
        "remember_ttl_hours": 720,
        "idle_timeout_hours": 168,
        "cookie_name": "lynkauth_session",
        "same_site": "lax",
    },
    "tokens": {
        "access_ttl": 3600,
        "refresh_ttl": 2592000,
        "id_ttl": 3600,
        "code_ttl": 600,
    },
    "registration": {
        "enabled": True,
        "require_email": False,
    },
    "password_reset": {
        "enabled": False,
    },
    "export": {
        "enabled": True,
    },
    "deletion": {
        "enabled": True,
        "grace_days": 7,
        "allow_cancel": True,
        "purge_audit": True,
    },
    "applications": {
        "enabled": False,
        "require_approval": True,
        "max_per_user": 5,
    },
    "backup": {
        "scope": {"config": True, "database": True, "data": True},
        "destination": "local",
        "webdav": {
            "url": "",
            "username": "",
            "password": "",
            "path": "lynkauth",
        },
        "s3": {
            "endpoint": "",
            "region": "us-east-1",
            "bucket": "",
            "access_key": "",
            "secret_key": "",
            "prefix": "lynkauth",
            "path_style": True,
        },
        "password": "",
        "auto": False,
        "schedules": [],
    },
    "update": {
        "auto": True,
        "channel": "stable",
        "repo": "gongzihanyoyo/LynkAuth",
    },
    "mcp": {
        "enabled": False,
        "tokens": [],
        "tool_prefix": False,
    },
    "passkey": {
        "enabled": True,
        "skip_totp": False,
    },
    "password_policy": {
        "min_length": 8,
        "max_length": 128,
        # Number of the four classes (uppercase, lowercase, digit, symbol) the
        # password must draw from. 0 disables the class requirement.
        "min_classes": 3,
    },
    "username_policy": {
        "min_length": 3,
        "max_length": 32,
        "pattern": "^[A-Za-z0-9_.-]+$",
    },
    "avatar": {
        "max_size_kb": 512,
        "size_px": 256,
    },
    "email": {
        "enabled": False,
        "mode": "smtp",
        "from_name": "LynkAuth",
        "from_address": "",
        "reply_to": "",
        "smtp": {
            "host": "",
            "port": 465,
            "username": "",
            "password": "",
            "security": "ssl",
            "timeout": 15,
        },
        "resend": {
            "api_key": "",
            "endpoint": "https://api.resend.com/emails",
        },
        "code_ttl_minutes": 10,
        "code_length": 6,
        "max_attempts": 5,
        "resend_interval": 60,
        "domain_mode": "none",
        "domains": [],
        "templates": DEFAULT_EMAIL_TEMPLATES,
        "login_alert": False,
        "alert_templates": DEFAULT_ALERT_TEMPLATES,
        "security_templates": DEFAULT_SECURITY_TEMPLATES,
        "export_templates": DEFAULT_EXPORT_TEMPLATES,
        "login_code": True,
        "security_alert": True,
    },
    "captcha": {
        "provider": "none",
        "cap": {
            "endpoint": "",
            "site_key": "",
            "secret_key": "",
        },
        "turnstile": {
            "site_key": "",
            "secret_key": "",
        },
        "scenarios": {
            "login": False,
            "register": False,
            "email_code": False,
            "sensitive": True,
        },
    },
    "upstreams": [
        {
            "id": "github",
            "key": "github",
            "name": "GitHub",
            "preset": "github",
            "icon": "github",
            "enabled": False,
            "client_id": "",
            "client_secret": "",
            "authorization_url": "https://github.com/login/oauth/authorize",
            "token_url": "https://github.com/login/oauth/access_token",
            "userinfo_url": "https://api.github.com/user",
            "email_url": "https://api.github.com/user/emails",
            "scopes": "read:user user:email",
            "auth_style": "post",
            "pkce": False,
            "auto_register": True,
            "trust_email": False,
            "extra_authorize_params": "",
            "mapping": {
                "id": "id",
                "username": "login",
                "name": "name",
                "email": "email",
                "email_verified": "",
                "avatar": "avatar_url",
            },
            "created_at": 0,
            "updated_at": 0,
        },
        {
            "id": "microsoft",
            "key": "microsoft",
            "name": "Microsoft",
            "preset": "microsoft",
            "icon": "microsoft",
            "enabled": False,
            "client_id": "",
            "client_secret": "",
            "authorization_url": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            "token_url": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            "userinfo_url": "https://graph.microsoft.com/oidc/userinfo",
            "email_url": "",
            "scopes": "openid profile email",
            "auth_style": "post",
            "pkce": False,
            "auto_register": True,
            "trust_email": True,
            "extra_authorize_params": "",
            "mapping": {
                "id": "sub",
                "username": "preferred_username,email",
                "name": "name",
                "email": "email,preferred_username",
                "email_verified": "email_verified",
                "avatar": "picture",
            },
            "created_at": 0,
            "updated_at": 0,
        },
    ],
    "announcements": [],
    "audit": {
        "enabled": True,
        "retention_days": 90,
    },
    "geo": {
        "enabled": True,
        "mode": "dbip",
        "endpoint": "https://v2.xxapi.cn/api/ip",
        "expression": "data.country+data.city",
        "rate_per_second": 50,
        "timeout": 5,
        "cache_ttl": 86400,
    },
    "rate_limit": {
        "enabled": True,
        "login_per_minute": 10,
        "register_per_hour": 5,
        "email_code_per_hour": 10,
        "email_code_per_email_hour": 5,
        "token_per_minute": 120,
        "token_ip_per_minute": 600,
    },
    "i18n": {
        "default": "en",
        "supported": SUPPORTED_LOCALES,
    },
    "security": {
        "secret_key": "",
        "csp_extra": [],
        # When enabled (default), server-side outbound requests may target
        # private networks (self-hosted IdP/WebDAV/S3). Turning it off forces
        # every outbound host through the public-address guard.
        "allow_private_outbound": True,
    },
}

_JWT_DEFAULT: dict[str, str] = {
    "private_key_pem": "",
    "public_key_pem": "",
    "kid": "",
}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def hash_admin_password(password: str) -> str:
    """PBKDF2-SHA256, same format as user passwords in ``security.py``."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 300_000)
    return (
        "pbkdf2_sha256$300000$"
        + b64url(salt)
        + "$"
        + b64url(digest)
    )


def _random_admin_password() -> str:
    # token_urlsafe(18) yields 24 characters; no ambiguous-looking prefix.
    return secrets.token_urlsafe(18)


def _generate_rsa() -> dict[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    public_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    kid = b64url(hashlib.sha256(public_pem.encode("ascii")).digest()[:9])
    return {
        "private_key_pem": private_pem,
        "public_key_pem": public_pem,
        "kid": kid,
    }


def _merge(default: Any, current: Any) -> Any:
    """Fill missing keys from ``default`` without discarding unknown keys."""
    if isinstance(default, dict):
        if not isinstance(current, dict):
            return copy.deepcopy(default)
        result: dict[str, Any] = {}
        for key, value in default.items():
            result[key] = _merge(value, current.get(key))
        for key, value in current.items():
            if key not in result:
                result[key] = copy.deepcopy(value)
        return result

    if isinstance(default, list):
        if isinstance(current, list):
            return copy.deepcopy(current)
        return copy.deepcopy(default)

    if isinstance(default, bool):
        return current if isinstance(current, bool) else default

    if isinstance(default, int):
        if isinstance(current, bool) or not isinstance(current, int):
            return default
        return current

    if isinstance(default, str):
        return current if isinstance(current, str) else default

    return copy.deepcopy(current) if current is not None else copy.deepcopy(default)


def _normalize(cfg: dict[str, Any]) -> bool:
    """Coerce values that must stay inside safe bounds. Returns True if changed."""
    changed = False

    def setv(container: dict[str, Any], key: str, value: Any) -> None:
        nonlocal changed
        if container.get(key) != value:
            container[key] = value
            changed = True

    brand = cfg["brand"]
    name = str(brand.get("name") or "LynkAuth").strip()[:64]
    setv(brand, "name", name or "LynkAuth")
    if not str(brand.get("theme_color") or "").startswith("#"):
        setv(brand, "theme_color", "#5b7cfa")

    robots = str(brand.get("robots_txt") if brand.get("robots_txt") is not None else DEFAULT_ROBOTS)
    setv(brand, "robots_txt", robots[:4000])

    features_raw = brand.get("login_features")
    features: list[dict[str, Any]] = []
    if isinstance(features_raw, list):
        for index, item in enumerate(features_raw[:10]):
            if not isinstance(item, dict):
                continue
            text = item.get("text")
            if not isinstance(text, dict):
                text = {"en": str(text or "")}
            cleaned = {
                locale: str(text.get(locale) or "").strip()[:160]
                for locale in SUPPORTED_LOCALES
            }
            if not any(cleaned.values()):
                continue
            features.append(
                {"id": str(item.get("id") or f"feature-{index + 1}")[:32], "text": cleaned}
            )
    if not features and features_raw is not None:
        features = []
    setv(brand, "login_features", features)

    reset_cfg = cfg.setdefault("password_reset", {})
    if not isinstance(reset_cfg, dict):
        reset_cfg = {}
        cfg["password_reset"] = reset_cfg
    setv(reset_cfg, "enabled", bool(reset_cfg.get("enabled")))

    mcp_cfg = cfg.setdefault("mcp", {})
    if not isinstance(mcp_cfg, dict):
        mcp_cfg = {}
        cfg["mcp"] = mcp_cfg
    setv(mcp_cfg, "enabled", bool(mcp_cfg.get("enabled")))
    legacy_token = str(mcp_cfg.pop("token", "") or "").strip()
    legacy_access = mcp_cfg.pop("access", None)
    tokens_raw = mcp_cfg.get("tokens")
    tokens: list[dict[str, Any]] = []
    if isinstance(tokens_raw, list):
        for index, item in enumerate(tokens_raw[:50]):
            if not isinstance(item, dict):
                continue
            token_hash = str(item.get("token_hash") or "").strip().lower()
            if len(token_hash) != 64:
                continue
            access = item.get("access")
            if access not in ("readonly", "limited", "full"):
                access = "limited"
            try:
                created_at = int(item.get("created_at") or 0)
                expires_at = int(item.get("expires_at") or 0)
                last_used_at = int(item.get("last_used_at") or 0)
            except (TypeError, ValueError):
                created_at = expires_at = last_used_at = 0
            tokens.append(
                {
                    "id": str(item.get("id") or secrets.token_hex(6))[:32],
                    "note": str(item.get("note") or "")[:120],
                    "access": access,
                    "token_hash": token_hash,
                    "hint": str(item.get("hint") or "")[-8:],
                    "created_at": max(0, created_at),
                    "expires_at": max(0, expires_at),
                    "last_used_at": max(0, last_used_at),
                }
            )
    if legacy_token:
        tokens.append(
            {
                "id": secrets.token_hex(6),
                "note": "Migrated token",
                "access": legacy_access if legacy_access in ("readonly", "limited", "full") else "limited",
                "token_hash": hashlib.sha256(legacy_token.encode("utf-8")).hexdigest(),
                "hint": legacy_token[-4:],
                "created_at": 0,
                "expires_at": 0,
                "last_used_at": 0,
            }
        )
    setv(mcp_cfg, "tokens", tokens)
    setv(mcp_cfg, "tool_prefix", bool(mcp_cfg.get("tool_prefix")))

    captcha_cfg = cfg.setdefault("captcha", {})
    scenarios = captcha_cfg.get("scenarios")
    if not isinstance(scenarios, dict):
        scenarios = {}
    normalized_scenarios = {
        "login": bool(scenarios.get("login", False)),
        "register": bool(scenarios.get("register", False)),
        "email_code": bool(scenarios.get("email_code", False)),
        "sensitive": bool(scenarios.get("sensitive", True)),
    }
    setv(captcha_cfg, "scenarios", normalized_scenarios)

    applications = cfg.setdefault("applications", {})
    if not isinstance(applications, dict):
        applications = {}
        cfg["applications"] = applications
    setv(applications, "enabled", bool(applications.get("enabled", False)))
    setv(
        applications,
        "require_approval",
        bool(applications.get("require_approval", True)),
    )
    try:
        max_per_user = int(applications.get("max_per_user", 5))
    except (TypeError, ValueError):
        max_per_user = 5
    setv(applications, "max_per_user", max(0, min(1000, max_per_user)))

    passkey_cfg = cfg.setdefault("passkey", {})
    if not isinstance(passkey_cfg, dict):
        passkey_cfg = {}
        cfg["passkey"] = passkey_cfg
    setv(passkey_cfg, "enabled", bool(passkey_cfg.get("enabled", True)))
    # Passkeys are a single factor unless the authenticator proves user
    # verification; do not let them bypass TOTP by default.
    setv(passkey_cfg, "skip_totp", bool(passkey_cfg.get("skip_totp", False)))

    admin = cfg["admin"]
    legacy_password = admin.pop("password", None)
    if legacy_password:
        setv(admin, "password_hash", hash_admin_password(str(legacy_password)))
    password_hash = str(admin.get("password_hash") or "")
    if password_hash and not password_hash.startswith("pbkdf2_sha256$"):
        # A plaintext value from an older draft must never stay on disk.
        setv(admin, "password_hash", hash_admin_password(password_hash))
    setv(admin, "totp_enabled", bool(admin.get("totp_enabled")))
    try:
        totp_counter = int(admin.get("totp_last_counter") or 0)
    except (TypeError, ValueError):
        totp_counter = 0
    setv(admin, "totp_last_counter", max(0, totp_counter))
    try:
        totp_confirmed = int(admin.get("totp_confirmed_at") or 0)
    except (TypeError, ValueError):
        totp_confirmed = 0
    setv(admin, "totp_confirmed_at", max(0, totp_confirmed))

    storage = cfg["storage"]
    if storage.get("image_mode") not in ("database", "filesystem"):
        setv(storage, "image_mode", "database")

    server = cfg["server"]
    setv(server, "host", str(server.get("host") or "127.0.0.1"))
    try:
        port = int(server.get("port") or 2501)
    except (TypeError, ValueError):
        port = 2501
    setv(server, "port", max(1, min(65535, port)))
    issuer = str(server.get("issuer") or "").strip().rstrip("/")
    if not issuer:
        issuer = f"http://127.0.0.1:{server['port']}"
    setv(server, "issuer", issuer)
    setv(server, "enforce_host", bool(server.get("enforce_host", False)))
    ip_cfg = server["ip"]
    if ip_cfg.get("mode") not in ("auto", "header", "remote"):
        setv(ip_cfg, "mode", "auto")
    index = ip_cfg.get("index")
    if not isinstance(index, int) or isinstance(index, bool) or index < -1 or index > 10:
        setv(ip_cfg, "index", -1)

    db = cfg["database"]
    if db.get("type") not in ("sqlite", "mysql"):
        setv(db, "type", "sqlite")
    # SQLite always lives inside the data directory (never user-selectable).
    setv(db, "sqlite_path", "sqlite.db")

    session = cfg["session"]
    setv(session, "ttl_hours", max(1, min(24 * 365, int(session.get("ttl_hours") or 72))))
    setv(
        session,
        "remember_ttl_hours",
        max(1, min(24 * 365, int(session.get("remember_ttl_hours") or 720))),
    )
    setv(
        session,
        "idle_timeout_hours",
        max(0, min(24 * 365, int(session.get("idle_timeout_hours", 168) or 0))),
    )
    if session.get("same_site") not in ("lax", "strict", "none"):
        setv(session, "same_site", "lax")

    tokens = cfg["tokens"]
    setv(tokens, "access_ttl", max(60, min(86400 * 30, int(tokens.get("access_ttl") or 3600))))
    setv(
        tokens,
        "refresh_ttl",
        max(300, min(86400 * 365, int(tokens.get("refresh_ttl") or 2592000))),
    )
    setv(tokens, "id_ttl", max(60, min(86400 * 30, int(tokens.get("id_ttl") or 3600))))
    setv(tokens, "code_ttl", max(30, min(3600, int(tokens.get("code_ttl") or 600))))

    pw = cfg["password_policy"]
    setv(pw, "min_length", max(6, min(128, int(pw.get("min_length") or 8))))
    setv(pw, "max_length", max(pw["min_length"], min(256, int(pw.get("max_length") or 128))))
    for legacy_key in ("require_upper", "require_lower", "require_digit", "require_symbol"):
        pw.pop(legacy_key, None)
    try:
        classes = int(pw.get("min_classes", 3))
    except (TypeError, ValueError):
        classes = 3
    setv(pw, "min_classes", max(0, min(4, classes)))

    un = cfg["username_policy"]
    setv(un, "min_length", max(1, min(64, int(un.get("min_length") or 3))))
    setv(un, "max_length", max(un["min_length"], min(64, int(un.get("max_length") or 32))))
    try:
        import re

        re.compile(str(un.get("pattern") or ""))
    except Exception:
        setv(un, "pattern", "^[A-Za-z0-9_.-]+$")

    email = cfg["email"]
    if email.get("mode") not in ("smtp", "resend", "console"):
        setv(email, "mode", "smtp")
    setv(email, "code_ttl_minutes", max(1, min(120, int(email.get("code_ttl_minutes") or 10))))
    setv(email, "code_length", 6)
    setv(email, "max_attempts", max(1, min(20, int(email.get("max_attempts") or 5))))
    setv(email, "resend_interval", max(0, min(3600, int(email.get("resend_interval") or 60))))
    if email.get("domain_mode") not in ("none", "whitelist", "blacklist"):
        setv(email, "domain_mode", "none")
    if not isinstance(email.get("templates"), dict):
        setv(email, "templates", copy.deepcopy(DEFAULT_EMAIL_TEMPLATES))
    if not isinstance(email.get("alert_templates"), dict):
        setv(email, "alert_templates", copy.deepcopy(DEFAULT_ALERT_TEMPLATES))
    setv(email, "login_code", bool(email.get("login_code", True)))
    setv(email, "security_alert", bool(email.get("security_alert", True)))

    captcha = cfg["captcha"]
    if captcha.get("provider") not in ("none", "cap", "turnstile"):
        setv(captcha, "provider", "none")

    audit = cfg["audit"]
    setv(audit, "retention_days", max(0, min(3650, int(audit.get("retention_days") or 0))))

    geo_cfg = cfg.setdefault("geo", {})
    if not isinstance(geo_cfg, dict):
        geo_cfg = {}
        cfg["geo"] = geo_cfg
    setv(geo_cfg, "enabled", bool(geo_cfg.get("enabled", True)))
    if geo_cfg.get("mode") not in ("dbip", "xxapi", "custom"):
        setv(geo_cfg, "mode", "dbip")
    setv(geo_cfg, "endpoint", str(geo_cfg.get("endpoint") or "")[:500])
    setv(geo_cfg, "expression", str(geo_cfg.get("expression") or "")[:200])
    setv(geo_cfg, "rate_per_second", max(1, min(50, int(geo_cfg.get("rate_per_second") or 50))))
    setv(geo_cfg, "timeout", max(1, min(30, int(geo_cfg.get("timeout") or 5))))
    setv(geo_cfg, "cache_ttl", max(60, min(2592000, int(geo_cfg.get("cache_ttl") or 86400))))

    export_cfg = cfg.setdefault("export", {})
    if not isinstance(export_cfg, dict):
        export_cfg = {}
        cfg["export"] = export_cfg
    setv(export_cfg, "enabled", bool(export_cfg.get("enabled", True)))

    deletion = cfg.setdefault("deletion", {})
    if not isinstance(deletion, dict):
        deletion = {}
        cfg["deletion"] = deletion
    setv(deletion, "enabled", bool(deletion.get("enabled", True)))
    setv(deletion, "grace_days", max(0, min(365, int(deletion.get("grace_days", 7) or 0))))
    setv(deletion, "allow_cancel", bool(deletion.get("allow_cancel", True)))
    setv(deletion, "purge_audit", bool(deletion.get("purge_audit", True)))

    backup = cfg.setdefault("backup", {})
    if not isinstance(backup, dict):
        backup = {}
        cfg["backup"] = backup
    scope = backup.get("scope") if isinstance(backup.get("scope"), dict) else {}
    setv(
        backup,
        "scope",
        {
            "config": bool(scope.get("config", True)),
            "database": bool(scope.get("database", True)),
            "data": bool(scope.get("data", True)),
        },
    )
    if backup.get("destination") not in ("local", "webdav", "s3"):
        setv(backup, "destination", "local")
    setv(backup, "password", str(backup.get("password") or "")[:200])
    setv(backup, "auto", bool(backup.get("auto")))
    schedules: list[dict[str, Any]] = []
    raw_schedules = backup.get("schedules")
    if isinstance(raw_schedules, list):
        for item in raw_schedules[:50]:
            if not isinstance(item, dict):
                continue
            frequency = item.get("frequency")
            if frequency not in ("daily", "weekly", "monthly", "yearly"):
                continue
            def _bounded(raw: Any, default: int, low: int, high: int) -> int:
                try:
                    value = int(raw)
                except (TypeError, ValueError):
                    value = default
                return max(low, min(high, value))

            schedules.append(
                {
                    "id": str(item.get("id") or secrets.token_hex(4))[:32],
                    "frequency": frequency,
                    "weekday": _bounded(item.get("weekday"), 1, 1, 7),
                    "day": _bounded(item.get("day"), 1, 1, 31),
                    "month": _bounded(item.get("month"), 1, 1, 12),
                    "hour": _bounded(item.get("hour"), 0, 0, 23),
                    "minute": _bounded(item.get("minute"), 0, 0, 59),
                    "second": _bounded(item.get("second"), 0, 0, 59),
                    "last_run": _bounded(item.get("last_run"), 0, 0, 2**53),
                }
            )
    setv(backup, "schedules", schedules)

    update_cfg = cfg.setdefault("update", {})
    if not isinstance(update_cfg, dict):
        update_cfg = {}
        cfg["update"] = update_cfg
    setv(update_cfg, "auto", bool(update_cfg.get("auto", True)))
    if update_cfg.get("channel") not in ("all", "stable", "none"):
        setv(update_cfg, "channel", "stable")
    repo = str(update_cfg.get("repo") or "").strip()[:120]
    if not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", repo):
        repo = "gongzihanyoyo/LynkAuth"
    setv(update_cfg, "repo", repo)

    security_cfg = cfg.setdefault("security", {})
    if not isinstance(security_cfg, dict):
        security_cfg = {}
        cfg["security"] = security_cfg
    csp_extra: list[str] = []
    raw_extra = security_cfg.get("csp_extra")
    if isinstance(raw_extra, list):
        for item in raw_extra[:20]:
            value = str(item or "").strip().rstrip("/")
            if not value:
                continue
            if not re.match(r"^(https?://)?[A-Za-z0-9.*:-]+$", value):
                continue
            csp_extra.append(value)
    setv(security_cfg, "csp_extra", csp_extra)
    setv(
        security_cfg,
        "allow_private_outbound",
        bool(security_cfg.get("allow_private_outbound", True)),
    )

    i18n = cfg["i18n"]
    supported = [loc for loc in i18n.get("supported", []) if isinstance(loc, str)]
    if not supported:
        supported = list(SUPPORTED_LOCALES)
    setv(i18n, "supported", supported)
    if i18n.get("default") not in supported:
        setv(i18n, "default", supported[0])

    if not isinstance(cfg.get("upstreams"), list):
        setv(cfg, "upstreams", [])
    if not isinstance(cfg.get("announcements"), list):
        setv(cfg, "announcements", [])

    return changed


class ConfigManager:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._data: dict[str, Any] = {}
        self.path = CONFIG_PATH
        # Set only when a fresh administrator password is generated. Printed
        # once by the startup banner; never written to config.json in clear.
        self.initial_password = ""
        self.load()

    # ------------------------------------------------------------------ load
    def load(self) -> None:
        with self._lock:
            self.initial_password = ""
            raw: dict[str, Any] = {}
            if self.path.exists():
                try:
                    with self.path.open("r", encoding="utf-8") as fh:
                        loaded = json.load(fh)
                    if isinstance(loaded, dict):
                        raw = loaded
                except (OSError, ValueError) as exc:
                    backup = self.path.with_suffix(
                        self.path.suffix + f".broken-{secrets.token_hex(4)}"
                    )
                    try:
                        self.path.replace(backup)
                    except OSError:
                        pass
                    print(
                        f"[LynkAuth] config.json could not be parsed ({exc}); "
                        f"a fresh one was created and the old file kept at {backup.name}",
                        flush=True,
                    )
                    raw = {}

            # Migrate the per-class switches (<= 0.1.26112901) to the single
            # "at least N character classes" rule. New configs simply carry
            # `min_classes` and skip this branch.
            raw_policy = raw.get("password_policy") if isinstance(raw, dict) else None
            if isinstance(raw_policy, dict):
                legacy_keys = (
                    "require_upper",
                    "require_lower",
                    "require_digit",
                    "require_symbol",
                )
                if "min_classes" not in raw_policy and any(
                    key in raw_policy for key in legacy_keys
                ):
                    # Adopt the new default instead of translating the old
                    # switches, which could not express "3 of 4".
                    raw_policy["min_classes"] = 3
                for key in legacy_keys:
                    raw_policy.pop(key, None)

            merged = _merge(DEFAULT_CONFIG, raw)
            merged["jwt"] = _merge(_JWT_DEFAULT, raw.get("jwt") if isinstance(raw, dict) else None)

            security_config = merged.get("security")
            if not isinstance(security_config, dict):
                security_config = {}
                merged["security"] = security_config
            if len(str(security_config.get("secret_key") or "")) < 43:
                security_config["secret_key"] = base64.b64encode(
                    secrets.token_bytes(32)
                ).decode("ascii")

            jwt_cfg = merged["jwt"]
            if not jwt_cfg.get("private_key_pem") or not jwt_cfg.get("public_key_pem"):
                jwt_cfg.update(_generate_rsa())
            if not jwt_cfg.get("kid"):
                jwt_cfg["kid"] = b64url(
                    hashlib.sha256(jwt_cfg["public_key_pem"].encode("ascii")).digest()[:9]
                )

            admin_cfg = merged.get("admin")
            if not isinstance(admin_cfg, dict):
                admin_cfg = {}
                merged["admin"] = admin_cfg
            if (
                not str(admin_cfg.get("password_hash") or "").strip()
                and not str(admin_cfg.get("password") or "").strip()
            ):
                plain = _random_admin_password()
                admin_cfg["password_hash"] = hash_admin_password(plain)
                self.initial_password = plain

            changed = _normalize(merged)
            needs_write = changed or not self.path.exists() or merged != raw

            self._data = merged
            if needs_write:
                try:
                    self._write_locked()
                except OSError as exc:
                    # Read-only bind mounts are common in containers. Keep
                    # running with the in-memory configuration but make the
                    # consequence explicit.
                    print(
                        f"[LynkAuth] config.json is not writable ({exc}); "
                        "generated keys stay in memory and will change on restart.",
                        flush=True,
                    )

    def _write_locked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self._data, ensure_ascii=False, indent=2, sort_keys=False)
        fd, tmp_name = tempfile.mkstemp(
            prefix=".config-", suffix=".tmp", dir=str(self.path.parent)
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(payload)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, self.path)
        finally:
            if os.path.exists(tmp_name):
                try:
                    os.remove(tmp_name)
                except OSError:
                    pass

    # ------------------------------------------------------------------ read
    def get(self) -> dict[str, Any]:
        return self._data

    def section(self, name: str) -> Any:
        return self._data.get(name)

    # ----------------------------------------------------------------- write
    def save(self) -> None:
        with self._lock:
            self._write_locked()

    def update_section(self, name: str, value: Any) -> dict[str, Any]:
        with self._lock:
            if name == "jwt" or name == "admin":
                raise KeyError(name)
            if name in DEFAULT_CONFIG:
                merged = _merge(DEFAULT_CONFIG[name], value)
            else:
                merged = copy.deepcopy(value)
            candidate = copy.deepcopy(self._data)
            candidate[name] = merged
            _normalize(candidate)
            self._data = candidate
            self._write_locked()
            return merged

    def set_admin_password(self, password: str) -> None:
        with self._lock:
            candidate = copy.deepcopy(self._data)
            admin = candidate.setdefault("admin", {})
            admin.pop("password", None)
            admin["password_hash"] = hash_admin_password(password)
            self._data = candidate
            self._write_locked()

    def set_admin_totp(
        self,
        secret: str,
        enabled: bool,
        last_counter: int,
        confirmed_at: int,
    ) -> None:
        with self._lock:
            candidate = copy.deepcopy(self._data)
            admin = candidate.setdefault("admin", {})
            admin["totp_secret"] = secret
            admin["totp_enabled"] = bool(enabled)
            admin["totp_last_counter"] = int(last_counter)
            admin["totp_confirmed_at"] = int(confirmed_at)
            _normalize(candidate)
            self._data = candidate
            self._write_locked()

    # ---------------------------------------------------------------- paths
    def data_dir(self) -> Path:
        raw = str(self._data.get("storage", {}).get("data_dir") or "data")
        path = Path(raw)
        if not path.is_absolute():
            path = BASE_DIR / path
        return path.resolve()

    def resolve_data_path(self, raw: str) -> Path:
        path = Path(raw)
        if not path.is_absolute():
            path = BASE_DIR / path
        return path.resolve()

    def ensure_dirs(self) -> None:
        base = self.data_dir()
        for sub in ("", "backups"):
            (base / sub).mkdir(parents=True, exist_ok=True)

    def public_asset_dir(self) -> Path:
        return BASE_DIR / "frontend" / "media"


manager = ConfigManager()


def cfg() -> dict[str, Any]:
    return manager.get()


def reload() -> dict[str, Any]:
    manager.load()
    return manager.get()
