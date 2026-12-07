"""Outbound destination guard for administrator-configured endpoints.

Self-hosted deployments often talk to an internal IdP, WebDAV server or S3
gateway, so private destinations are allowed by default. Turning
``security.allow_private_outbound`` off forces every server-side HTTP target to
resolve to a public address, and stops following redirects (which could hop
into a private network) — the SSRF paths reachable through upstream providers,
backups, update checks and mail/webhook endpoints.
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

from . import config


class BlockedDestination(Exception):
    """Raised when the outbound guard refuses a destination."""

    def __init__(self, reason: str = "private_address") -> None:
        self.reason = reason
        super().__init__(reason)


def allow_private() -> bool:
    security = config.cfg().get("security") or {}
    return bool(security.get("allow_private_outbound", True))


def _blocked_ip(ip: ipaddress._BaseAddress) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def ensure_public(url: str) -> None:
    """Raise ``BlockedDestination`` when the guard is on and the host is internal."""
    if allow_private():
        return
    parsed = urlparse(str(url or ""))
    host = parsed.hostname or ""
    if parsed.scheme not in ("http", "https") or not host:
        raise BlockedDestination("invalid_url")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise BlockedDestination("unresolvable_host") from exc
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if _blocked_ip(ip):
            raise BlockedDestination("private_address")


def follow_redirects() -> bool:
    """Redirects can jump to a private address, so only follow them when allowed."""
    return allow_private()
