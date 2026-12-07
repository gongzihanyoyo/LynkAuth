"""RP-initiated logout helpers: front-channel iframes and back-channel tokens."""

from __future__ import annotations

import html
import json
from typing import Any
from urllib.parse import urlencode

import httpx

from . import db, oidc, security
from .utils import now_ts

BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout"


def _clients_with(user_id: int, column: str) -> list[dict[str, Any]]:
    # ``column`` comes from this module only, never from a request.
    if column not in ("frontchannel_logout_uri", "backchannel_logout_uri"):
        raise ValueError("unsupported column")
    return db.db.query_all(
        f"""
        SELECT c.* FROM clients c
        WHERE c.enabled = 1 AND c.{column} != '' AND (
            EXISTS (SELECT 1 FROM authorizations a
                    WHERE a.user_id = ? AND a.client_id = c.client_id)
            OR EXISTS (SELECT 1 FROM access_tokens t
                       WHERE t.user_id = ? AND t.client_id = c.client_id)
            OR EXISTS (SELECT 1 FROM refresh_tokens r
                       WHERE r.user_id = ? AND r.client_id = c.client_id)
        )
        ORDER BY c.id
        """,
        (user_id, user_id, user_id),
    )


def frontchannel_uris(user_id: int) -> list[str]:
    issuer = oidc.issuer()
    uris = []
    for client in _clients_with(user_id, "frontchannel_logout_uri"):
        uri = str(client.get("frontchannel_logout_uri") or "").strip()
        if not uri:
            continue
        separator = "&" if "?" in uri else "?"
        uris.append(uri + separator + urlencode({"iss": issuer}))
    return uris


def build_logout_token(client_id: str, user_id: int) -> str:
    now = now_ts()
    return security.sign_jwt(
        {
            "iss": oidc.issuer(),
            "sub": str(user_id),
            "aud": client_id,
            "iat": now,
            "exp": now + 120,
            "jti": security.new_opaque_id(),
            "events": {BACKCHANNEL_EVENT: {}},
        }
    )


async def send_backchannel(user_id: int) -> None:
    """POST a logout token to every client that registered a back-channel URI."""
    clients = _clients_with(user_id, "backchannel_logout_uri")
    if not clients:
        return
    async with httpx.AsyncClient(timeout=8) as client:
        for row in clients:
            uri = str(row.get("backchannel_logout_uri") or "").strip()
            if not uri:
                continue
            token = build_logout_token(str(row["client_id"]), user_id)
            try:
                response = await client.post(
                    uri,
                    data={"logout_token": token},
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                if response.status_code >= 400:
                    print(
                        f"[LynkAuth] back-channel logout rejected by {row['client_id']} "
                        f"({response.status_code})",
                        flush=True,
                    )
            except Exception as exc:
                print(
                    f"[LynkAuth] back-channel logout to {row['client_id']} failed: {exc}",
                    flush=True,
                )


def render_frontchannel_page(uris: list[str], target: str, nonce: str = "") -> str:
    frames = "".join(
        f'<iframe src="{html.escape(uri, quote=True)}" title="" aria-hidden="true"></iframe>'
        for uri in uris
    )
    # Keep the JSON from terminating the script block early.
    destination = json.dumps(target).replace("</", "<\\/")
    # The global CSP only allows same-origin frames and nonce-less inline
    # scripts; this page needs both, so the route widens the policy and passes
    # the request nonce. The anchor href is a no-JS fallback either way.
    script_nonce = f' nonce="{html.escape(nonce, quote=True)}"' if nonce else ""
    escaped_target = html.escape(target, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Signing out…</title>
<style>
  body {{ margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
         font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif; color:#1d2433;
         background:#f4f6fb; }}
  .box {{ text-align:center; padding:32px; }}
  iframe {{ width:0; height:0; border:0; position:absolute; }}
</style>
</head>
<body>
<div class="box"><p>Signing you out…</p><p><a href="{escaped_target}" id="continue">Continue</a></p></div>
{frames}
<script{script_nonce}>
  var target = {destination};
  document.getElementById("continue").addEventListener("click", function (event) {{
    event.preventDefault();
    window.location.replace(target);
  }});
  window.setTimeout(function () {{ window.location.replace(target); }}, 1200);
</script>
</body>
</html>"""
