"""Human verification: Cap (self-hosted) or Cloudflare Turnstile."""

from __future__ import annotations

from typing import Any

import httpx
from starlette.concurrency import run_in_threadpool

from . import config, netguard
from .errors import ApiError

TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"


def active_provider() -> str:
    provider = str(config.cfg()["captcha"].get("provider") or "none")
    return provider if provider in ("cap", "turnstile") else "none"


def scenario_enabled(scenario: str) -> bool:
    if active_provider() == "none":
        return False
    scenarios = config.cfg()["captcha"].get("scenarios") or {}
    return bool(scenarios.get(scenario))


def verify_blocking(scenario: str, token: str | None, ip: str = "") -> None:
    """Validate a token synchronously (for endpoints that run in the thread pool)."""
    provider = active_provider()
    if provider == "none" or not scenario_enabled(scenario):
        return
    token = (token or "").strip()
    if not token:
        raise ApiError("captcha_required")

    captcha_cfg = config.cfg()["captcha"]
    if provider == "cap":
        cap = captcha_cfg.get("cap") or {}
        endpoint = str(cap.get("endpoint") or "").rstrip("/")
        site_key = str(cap.get("site_key") or "").strip()
        secret = str(cap.get("secret_key") or "").strip()
        if not endpoint or not site_key or not secret:
            raise ApiError("captcha_unavailable")
        url = f"{endpoint}/{site_key}/siteverify"
        try:
            netguard.ensure_public(url)
        except netguard.BlockedDestination as exc:
            print(f"[LynkAuth] Cap endpoint blocked: {exc.reason}", flush=True)
            raise ApiError("captcha_unavailable") from exc
        try:
            with httpx.Client(timeout=10) as client:
                response = client.post(url, json={"secret": secret, "response": token})
            data = response.json()
        except Exception as exc:
            print(f"[LynkAuth] Cap verification failed: {exc}", flush=True)
            raise ApiError("captcha_unavailable") from exc
        if not isinstance(data, dict) or not data.get("success"):
            raise ApiError("captcha_failed")
        return

    turnstile = captcha_cfg.get("turnstile") or {}
    secret = str(turnstile.get("secret_key") or "").strip()
    site_key = str(turnstile.get("site_key") or "").strip()
    if not secret or not site_key:
        raise ApiError("captcha_unavailable")
    payload: dict[str, Any] = {"secret": secret, "response": token}
    if ip:
        payload["remoteip"] = ip
    try:
        with httpx.Client(timeout=10) as client:
            response = client.post(TURNSTILE_VERIFY_URL, data=payload)
        data = response.json()
    except Exception as exc:
        print(f"[LynkAuth] Turnstile verification failed: {exc}", flush=True)
        raise ApiError("captcha_unavailable") from exc
    if not isinstance(data, dict) or not data.get("success"):
        raise ApiError("captcha_failed")


async def verify(scenario: str, token: str | None, ip: str = "") -> None:
    """Async wrapper that keeps the blocking HTTP call off the event loop."""
    await run_in_threadpool(verify_blocking, scenario, token, ip)


def public_config() -> dict[str, Any]:
    provider = active_provider()
    captcha_cfg = config.cfg()["captcha"]
    result: dict[str, Any] = {
        "provider": provider,
        "scenarios": {
            key: scenario_enabled(key)
            for key in ("login", "register", "email_code", "sensitive")
        },
    }
    if provider == "cap":
        result["cap"] = {
            "endpoint": str(captcha_cfg.get("cap", {}).get("endpoint") or "").rstrip("/"),
            "site_key": captcha_cfg.get("cap", {}).get("site_key", ""),
        }
    elif provider == "turnstile":
        result["turnstile"] = {
            "site_key": captcha_cfg.get("turnstile", {}).get("site_key", ""),
        }
    return result
