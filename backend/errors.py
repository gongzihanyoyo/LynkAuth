"""Uniform API errors.

The API always answers failures with ``{"error": {"code", "message", ...}}``.
The front-end translates ``code``; ``message`` is an English fallback for
non-browser clients.
"""

from __future__ import annotations

from typing import Any


MESSAGES: dict[str, str] = {
    "invalid_request": "The request is invalid.",
    "invalid_credentials": "Incorrect username or password.",
    "not_authenticated": "Please sign in first.",
    "forbidden": "You do not have permission to perform this action.",
    "not_found": "The requested resource was not found.",
    "rate_limited": "Too many requests. Please try again later.",
    "csrf_failed": "The security token is missing or expired. Refresh the page and try again.",
    "captcha_required": "Please complete the human verification.",
    "captcha_failed": "Human verification failed. Please try again.",
    "captcha_unavailable": "Human verification is not configured correctly.",
    "email_disabled": "Email sending is not enabled.",
    "email_not_configured": "Email sending has not been configured yet.",
    "login_code_disabled": "Signing in with an email code is disabled.",
    "reset_disabled": "Password recovery is disabled.",
    "mcp_read_only": "This MCP token only has read-only access.",
    "mcp_restricted": "This MCP token cannot perform that operation.",
    "reset_expired": "This password reset link has expired. Start again.",
    "password_reset_disabled": "Password recovery is disabled.",
    "upstream_incomplete": "Fill in the client ID, endpoints and scopes before enabling this provider.",
    "email_domain_not_allowed": "This email domain is not allowed.",
    "email_already_used": "This email address is already in use.",
    "email_not_verified": "This email address has not been verified.",
    "email_send_failed": "The email could not be sent. Please try again later.",
    "invalid_code": "The verification code is incorrect.",
    "code_expired": "The verification code has expired.",
    "code_attempts_exceeded": "Too many incorrect attempts. Request a new code.",
    "code_cooldown": "Please wait before requesting another code.",
    "username_taken": "This username is already taken.",
    "username_reserved": "This username is reserved.",
    "username_length": "The username length is outside the allowed range.",
    "username_invalid": "The username contains unsupported characters.",
    "password_too_short": "The password is too short.",
    "password_too_long": "The password is too long.",
    "password_needs_upper": "The password must contain an uppercase letter.",
    "password_needs_lower": "The password must contain a lowercase letter.",
    "password_needs_digit": "The password must contain a digit.",
    "password_needs_symbol": "The password must contain a symbol.",
    "password_needs_classes": "The password must combine several character types (uppercase, lowercase, digits, symbols).",
    "password_mismatch": "The passwords do not match.",
    "current_password_invalid": "The current password is incorrect.",
    "password_required": "This account has no password yet. Set one via password recovery before making sensitive changes.",
    "unlock_required": "Unlock sensitive settings at the top of the page first.",
    "admin_locked": "Too many incorrect passwords. Try again later.",
    "sensitive_locked": "Too many failed verifications. Try again later.",
    "host_mismatch": "The request host does not match the configured issuer.",
    "app_self_service_disabled": "Self-service application registration is disabled.",
    "app_limit_reached": "You have reached the maximum number of applications.",
    "recovery_locked": "Too many recovery code attempts. Try again later.",
    "backup_failed": "The backup could not be created.",
    "geo_download_failed": "The IP database could not be updated.",
    "export_disabled": "Self-service data export is disabled.",
    "export_too_large": "The archive is too large to send by email.",
    "email_required": "Bind and verify an email address first.",
    "deletion_disabled": "Self-service account deletion is disabled.",
    "confirm_mismatch": "The confirmation text does not match.",
    "account_deleting": "This account is in its deletion cooling-off period.",
    "account_deleted": "This account has been deleted.",
    "registration_disabled": "Registration is currently closed.",
    "upstream_not_found": "This third-party provider does not exist.",
    "upstream_disabled": "This third-party provider is disabled.",
    "upstream_state_invalid": "The third-party sign-in session has expired. Please start again.",
    "upstream_exchange_failed": "The third-party provider rejected the authorization.",
    "upstream_email_missing": "The third-party account did not expose an email address.",
    "already_bound": "This third-party account is already linked to another user.",
    "not_bound": "This third-party account is not linked yet.",
    "provider_already_bound": "This account is already linked to a different account on this provider.",
    "provider_in_use": "This provider still has linked accounts. Unlink them first.",
    "upstream_misconfigured": "This third-party provider is not configured correctly.",
    "last_login_method": "You cannot remove your only way to sign in.",
    "internal_error": "Internal server error.",
    "invalid_grant": "The authorization grant is invalid or expired.",
    "invalid_client": "Client authentication failed.",
    "invalid_token": "The access token is invalid or expired.",
    "insufficient_scope": "The access token does not grant the required scope.",
    "file_too_large": "The file is too large.",
    "unsupported_file_type": "Only PNG, JPEG, WebP and GIF images are accepted.",
    "settings_invalid": "Some settings are invalid.",
    "backup_not_found": "The backup file was not found.",
    "restore_failed": "The backup could not be restored.",
    "backup_password_required": "This backup is encrypted; enter the backup password to continue.",
    "database_error": "The database is unavailable.",
    "redis_error": "Redis is unavailable.",
    "issuer_invalid": "The issuer must be an absolute http(s) URL.",
    "account_disabled": "This account has been disabled.",
    "session_expired": "Your session has expired. Please sign in again.",
    "consent_required": "User consent is required.",
    "login_required": "The user must sign in first.",
    "access_denied": "The user denied the request.",
    "unsupported_response_type": "Only response_type=code is supported.",
    "unsupported_grant_type": "The grant type is not supported.",
    "invalid_scope": "The requested scope is not allowed.",
    "redirect_uri_mismatch": "The redirect URI is not registered for this client.",
    "pkce_required": "PKCE is required for this client.",
    "client_disabled": "This OAuth client is disabled.",
    "totp_invalid": "The verification code is incorrect.",
    "totp_expired": "The verification session expired. Please sign in again.",
    "totp_locked": "Too many incorrect codes. Please sign in again.",
    "totp_required": "A verification code is required.",
    "totp_already_enabled": "Two-factor authentication is already enabled.",
    "totp_not_pending": "There is no pending two-factor setup.",
    "totp_not_enabled": "Two-factor authentication is not enabled.",
    "totp_unavailable": "The two-factor secret cannot be read.",
    "admin_only": "This area is restricted to administrators.",
    "validation_failed": "The submitted data is invalid.",
}

STATUS_DEFAULTS: dict[str, int] = {
    "not_authenticated": 401,
    "invalid_credentials": 401,
    "invalid_client": 401,
    "invalid_token": 401,
    "session_expired": 401,
    "forbidden": 403,
    "admin_only": 403,
    "account_disabled": 403,
    "account_deleting": 403,
    "account_deleted": 403,
    "csrf_failed": 403,
    "not_found": 404,
    "rate_limited": 429,
    "admin_locked": 429,
    "sensitive_locked": 429,
    "recovery_locked": 429,
    "email_send_failed": 502,
    "captcha_unavailable": 503,
    "database_error": 503,
    "redis_error": 503,
}


class ApiError(Exception):
    def __init__(
        self,
        code: str,
        status: int | None = None,
        message: str | None = None,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.code = code
        self.status = status or STATUS_DEFAULTS.get(code, 400)
        self.message = message or MESSAGES.get(code, code)
        self.params = params or {}
        self.headers = headers or {}
        super().__init__(self.message)

    def payload(self) -> dict[str, Any]:
        error: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.params:
            error["params"] = self.params
        return {"error": error}


def message_for(code: str) -> str:
    return MESSAGES.get(code, code)
