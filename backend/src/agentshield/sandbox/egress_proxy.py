"""Allowlisted, post-DNS IP-pinned, redirect-revalidating SSRF-guarded Egress Proxy.

Security guarantees (T-09):
- Default-deny hostname allowlist (empty allowlist blocks all outbound requests).
- Strict scheme allowlist (HTTPS only in production; HTTP opt-in only in non-prod).
- Rejects embedded URL credentials, control characters, and non-allowlisted ports.
- Resolves DNS and validates EVERY returned IPv4/IPv6 record (including IPv4-mapped
  IPv6 ::ffff:*, 6to4, and Teredo) against loopback, RFC1918, link-local, cloud
  metadata (169.254.169.254, fd00:ec2::254), CGNAT (100.64.0.0/10), multicast,
  reserved, and unspecified ranges.
- Pins outbound TCP connections directly to the validated IP (anti-DNS-rebinding)
  while preserving Host header and TLS SNI hostname.
- Disables automatic redirects and re-runs full allowlist + DNS + IP validation on
  every HTTP redirect hop (301/302/303/307/308).
- Streams responses up to a strict byte limit to prevent memory exhaustion.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

import httpx

from agentshield.config.settings import Settings

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
DNSResolver = Callable[[str, int], Awaitable[list[str]]]

BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT / Shared Address Space
    ipaddress.ip_network("127.0.0.0/8"),  # Loopback
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local / Cloud Metadata
    ipaddress.ip_network("172.16.0.0/12"),  # RFC1918
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),  # RFC1918
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("224.0.0.0/4"),  # Multicast
    ipaddress.ip_network("240.0.0.0/4"),  # Reserved
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),  # IPv6 Unique Local
    ipaddress.ip_network("fe80::/10"),  # IPv6 Link-Local
    ipaddress.ip_network("ff00::/8"),  # IPv6 Multicast
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IPv6 IMDS
)

REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})


class SSRFBlockedError(Exception):
    """Raised fail-closed whenever an outbound URL violates egress/SSRF rules."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.message = message


@dataclass(frozen=True, slots=True)
class EgressResponse:
    """Bounded, validated HTTP response returned by SafeEgressProxy."""

    final_url: str
    pinned_ip: str
    status_code: int
    content_type: str
    body_text: str
    truncated: bool
    redirect_hops: int


def is_ip_blocked(raw_ip: str) -> bool:
    """Return True if an IP address (or unwrapped IPv4-mapped/6to4/Teredo IP) is blocked."""
    try:
        addr = ipaddress.ip_address(raw_ip)
    except ValueError:
        return True

    candidates: list[IPAddress] = [addr]
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            candidates.append(addr.ipv4_mapped)
        if addr.sixtofour is not None:
            candidates.append(addr.sixtofour)
        if addr.teredo is not None:
            candidates.extend(addr.teredo)

    for candidate in candidates:
        if (
            not candidate.is_global
            or candidate.is_private
            or candidate.is_loopback
            or candidate.is_link_local
            or candidate.is_multicast
            or candidate.is_reserved
            or candidate.is_unspecified
        ):
            return True
        for network in BLOCKED_NETWORKS:
            if candidate.version == network.version and candidate in network:
                return True
    return False


def _host_matches_allowlist(hostname: str, allowed_hosts: tuple[str, ...]) -> bool:
    if not allowed_hosts:
        return False
    normalized = hostname.rstrip(".").lower()
    for entry in allowed_hosts:
        clean_entry = entry.rstrip(".").lower()
        if not clean_entry:
            continue
        if clean_entry.startswith("."):
            if normalized.endswith(clean_entry) and len(normalized) > len(clean_entry):
                return True
        elif normalized == clean_entry:
            return True
    return False


async def _default_dns_resolver(hostname: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(
            hostname,
            port,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as exc:
        raise SSRFBlockedError(
            "RULE_SSRF_DNS_RESOLUTION_FAILED",
            f"DNS resolution failed for host {hostname!r}",
        ) from exc

    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip_str = str(sockaddr[0])
        if ip_str not in ips:
            ips.append(ip_str)
    return ips


class SafeEgressProxy:
    """Enforces default-deny allowlisting, post-DNS IP pinning, and redirect re-validation."""

    def __init__(
        self,
        settings: Settings,
        *,
        allowed_hosts: tuple[str, ...] | None = None,
        dns_resolver: DNSResolver | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._allowed_hosts = (
            allowed_hosts if allowed_hosts is not None else settings.egress_allowed_hosts_list
        )
        self._dns_resolver = dns_resolver or _default_dns_resolver
        self._transport = transport

    def _validate_and_parse_url(self, url: str) -> tuple[str, str, int, str]:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
            raise SSRFBlockedError(
                "RULE_SSRF_INVALID_URL",
                "URL contains forbidden control characters",
            )
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        allowed_schemes = {"https"}
        if (
            self._settings.egress_allow_http_in_non_prod
            and self._settings.app_env != "production"
        ):
            allowed_schemes.add("http")

        if scheme not in allowed_schemes:
            raise SSRFBlockedError(
                "RULE_SSRF_SCHEME_BLOCKED",
                f"URL scheme {scheme!r} is not permitted by egress policy",
            )

        if parsed.username is not None or parsed.password is not None:
            raise SSRFBlockedError(
                "RULE_SSRF_CREDENTIALS_IN_URL",
                "Embedded credentials in egress URLs are forbidden",
            )

        raw_host = parsed.hostname
        if not raw_host:
            raise SSRFBlockedError("RULE_SSRF_INVALID_HOST", "URL must include a valid hostname")

        try:
            ascii_host = raw_host.encode("idna").decode("ascii").rstrip(".").lower()
        except UnicodeError as exc:
            raise SSRFBlockedError(
                "RULE_SSRF_INVALID_HOST",
                "Hostname failed IDNA normalization",
            ) from exc

        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            raise SSRFBlockedError("RULE_SSRF_INVALID_PORT", "URL port is invalid") from exc

        allowed_ports = {443} if scheme == "https" else {80}
        if (
            self._settings.egress_allow_http_in_non_prod
            and self._settings.app_env != "production"
            and scheme == "http"
        ):
            allowed_ports = {80, 8080, 8000}
        if port not in allowed_ports:
            raise SSRFBlockedError(
                "RULE_SSRF_PORT_BLOCKED",
                f"Port {port} is not permitted for scheme {scheme!r}",
            )

        # Reject IP literals pointing to blocked networks before checking allowlist
        try:
            ipaddress.ip_address(ascii_host)
            is_literal = True
        except ValueError:
            is_literal = False

        if is_literal and is_ip_blocked(ascii_host):
            raise SSRFBlockedError(
                "RULE_SSRF_PRIVATE_IP_BLOCKED",
                f"Direct access to private/internal IP {ascii_host!r} is blocked",
            )

        if not _host_matches_allowlist(ascii_host, self._allowed_hosts):
            raise SSRFBlockedError(
                "RULE_SSRF_HOST_NOT_ALLOWLISTED",
                f"Host {ascii_host!r} is not in the configured egress allowlist",
            )

        path_and_query = parsed.path or "/"
        if parsed.query:
            path_and_query = f"{path_and_query}?{parsed.query}"
        return scheme, ascii_host, port, path_and_query

    async def _resolve_and_pin_ip(self, host: str, port: int) -> str:
        # If host is an already-validated public IP literal, return directly.
        try:
            ipaddress.ip_address(host)
            if is_ip_blocked(host):
                raise SSRFBlockedError(
                    "RULE_SSRF_PRIVATE_IP_BLOCKED",
                    f"Target IP {host!r} is blocked by SSRF policy",
                )
            return host
        except ValueError:
            pass

        resolved_ips = await self._dns_resolver(host, port)
        if not resolved_ips:
            raise SSRFBlockedError(
                "RULE_SSRF_DNS_EMPTY",
                f"DNS returned no addresses for host {host!r}",
            )

        # Fail closed if ANY resolved record maps to a private/loopback/link-local IP.
        for candidate_ip in resolved_ips:
            if is_ip_blocked(candidate_ip):
                raise SSRFBlockedError(
                    "RULE_SSRF_PRIVATE_IP_BLOCKED",
                    f"Resolved IP {candidate_ip!r} for {host!r} is blocked by SSRF policy",
                )
        return resolved_ips[0]

    @staticmethod
    def _build_pinned_url(scheme: str, pinned_ip: str, port: int, path_and_query: str) -> str:
        ip_obj = ipaddress.ip_address(pinned_ip)
        host_part = f"[{pinned_ip}]" if ip_obj.version == 6 else pinned_ip
        default_port = 443 if scheme == "https" else 80
        port_suffix = "" if port == default_port else f":{port}"
        return f"{scheme}://{host_part}{port_suffix}{path_and_query}"

    async def fetch_get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout_seconds: float | None = None,
    ) -> EgressResponse:
        """Perform a strictly validated, IP-pinned HTTP GET with manual redirect verification."""
        resolved_timeout = (
            timeout_seconds
            if timeout_seconds is not None
            else self._settings.egress_timeout_ms / 1000.0
        )
        current_url = url
        hops = 0

        async with httpx.AsyncClient(
            transport=self._transport,
            follow_redirects=False,
            timeout=httpx.Timeout(resolved_timeout, connect=min(resolved_timeout, 5.0)),
        ) as client:
            while True:
                scheme, host, port, path_and_query = self._validate_and_parse_url(current_url)
                pinned_ip = await self._resolve_and_pin_ip(host, port)
                pinned_url = self._build_pinned_url(scheme, pinned_ip, port, path_and_query)

                default_port = 443 if scheme == "https" else 80
                host_header = host if port == default_port else f"{host}:{port}"
                req_headers = {"User-Agent": "AgentShield-EgressProxy/1.0"}
                if headers:
                    for k, v in headers.items():
                        if k.lower() != "host":
                            req_headers[k] = v
                req_headers["Host"] = host_header

                extensions: dict[str, object] = {}
                if scheme == "https":
                    extensions["sni_hostname"] = host

                async with client.stream(
                    "GET",
                    pinned_url,
                    headers=req_headers,
                    extensions=extensions,
                ) as response:
                    if response.status_code in REDIRECT_STATUS_CODES:
                        location = response.headers.get("location")
                        if not location:
                            raise SSRFBlockedError(
                                "RULE_SSRF_INVALID_REDIRECT",
                                "Redirect response missing Location header",
                            )
                        hops += 1
                        if hops > self._settings.egress_max_redirects:
                            raise SSRFBlockedError(
                                "RULE_SSRF_TOO_MANY_REDIRECTS",
                                f"Exceeded max redirects ({self._settings.egress_max_redirects})",
                            )
                        current_url = urljoin(current_url, location)
                        continue

                    max_bytes = self._settings.egress_max_response_bytes
                    chunks: list[bytes] = []
                    collected = 0
                    truncated = False
                    async for chunk in response.aiter_bytes():
                        remaining = max_bytes - collected
                        if remaining <= 0:
                            truncated = True
                            break
                        if len(chunk) > remaining:
                            chunks.append(chunk[:remaining])
                            collected += remaining
                            truncated = True
                            break
                        chunks.append(chunk)
                        collected += len(chunk)

                    body_text = b"".join(chunks).decode("utf-8", errors="replace")
                    content_type = response.headers.get("content-type", "application/octet-stream")
                    return EgressResponse(
                        final_url=current_url,
                        pinned_ip=pinned_ip,
                        status_code=response.status_code,
                        content_type=content_type,
                        body_text=body_text,
                        truncated=truncated,
                        redirect_hops=hops,
                    )

    async def post_json(
        self,
        url: str,
        *,
        body_bytes: bytes,
        headers: dict[str, str] | None = None,
        timeout_seconds: float | None = None,
    ) -> EgressResponse:
        """Perform a strictly validated, IP-pinned HTTP POST (redirects forbidden fail-closed)."""
        resolved_timeout = (
            timeout_seconds
            if timeout_seconds is not None
            else self._settings.egress_timeout_ms / 1000.0
        )
        scheme, host, port, path_and_query = self._validate_and_parse_url(url)
        pinned_ip = await self._resolve_and_pin_ip(host, port)
        pinned_url = self._build_pinned_url(scheme, pinned_ip, port, path_and_query)

        default_port = 443 if scheme == "https" else 80
        host_header = host if port == default_port else f"{host}:{port}"
        req_headers = {
            "User-Agent": "AgentShield-WebhookDispatcher/1.0",
            "Content-Type": "application/json",
        }
        if headers:
            for k, v in headers.items():
                if k.lower() != "host":
                    req_headers[k] = v
        req_headers["Host"] = host_header

        extensions: dict[str, object] = {}
        if scheme == "https":
            extensions["sni_hostname"] = host

        async with httpx.AsyncClient(
            transport=self._transport,
            follow_redirects=False,
            timeout=httpx.Timeout(resolved_timeout, connect=min(resolved_timeout, 5.0)),
        ) as client:
            response = await client.post(
                pinned_url,
                content=body_bytes,
                headers=req_headers,
                extensions=extensions,
            )
            if response.status_code in REDIRECT_STATUS_CODES:
                raise SSRFBlockedError(
                    "RULE_SSRF_WEBHOOK_REDIRECT_BLOCKED",
                    "Outbound webhook redirects are forbidden fail-closed",
                )
            max_bytes = self._settings.egress_max_response_bytes
            raw_text = response.content[:max_bytes].decode("utf-8", errors="replace")
            return EgressResponse(
                final_url=url,
                pinned_ip=pinned_ip,
                status_code=response.status_code,
                content_type=response.headers.get("content-type", "application/octet-stream"),
                body_text=raw_text,
                truncated=len(response.content) > max_bytes,
                redirect_hops=0,
            )
