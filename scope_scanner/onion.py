"""Tor v3 onion-service helpers: host validation and SOCKS5 transport.

The scanner never runs a Tor client itself.  It talks to a locally running
SOCKS5 proxy (the Tor daemon listener) using the SOCKS5 protocol directly so
that onion host names are resolved by the proxy rather than by the local
resolver.
"""

from __future__ import annotations

import http.client
import math
import os
import re
import socket
import ssl
import struct
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final
from urllib.parse import urlsplit

__all__ = [
    "SOCKS5Proxy",
    "is_onion_host",
    "normalize_onion_host",
    "open_http_connection",
    "socks5_connect",
    "socks5_proxy_from_environment",
]

SOCKS_PROXY_ENV_VAR: Final[str] = "SCOPE_SCAN_SOCKS_PROXY"
DEFAULT_SOCKS_PROXY_URL: Final[str] = "socks5h://127.0.0.1:9050"

_ONION_SUFFIX: Final[str] = ".onion"
_ONION_LABEL_LENGTH: Final[int] = 56
_BASE32_PATTERN: Final[re.Pattern[str]] = re.compile(r"[a-z2-7]{56}")
_HOST_LABEL_PATTERN: Final[re.Pattern[str]] = re.compile(r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)")
_LOOPBACK_PROXY_HOSTS: Final[frozenset[str]] = frozenset({"localhost", "127.0.0.1", "::1"})

_MAX_HOSTNAME_LENGTH: Final[int] = 253
_MAX_SOCKS_DOMAIN_LENGTH: Final[int] = 255

_SOCKS_VERSION: Final[int] = 0x05
_SOCKS_AUTH_NONE: Final[int] = 0x00
_SOCKS_AUTH_UNACCEPTABLE: Final[int] = 0xFF
_SOCKS_COMMAND_CONNECT: Final[int] = 0x01
_SOCKS_ATYP_IPV4: Final[int] = 0x01
_SOCKS_ATYP_DOMAIN: Final[int] = 0x03
_SOCKS_ATYP_IPV6: Final[int] = 0x04
_SOCKS_REPLY_SUCCESS: Final[int] = 0x00

_SOCKS_REPLY_MESSAGES: Final[dict[int, str]] = {
    0x01: "general SOCKS server failure",
    0x02: "connection not allowed by ruleset",
    0x03: "network unreachable",
    0x04: "host unreachable",
    0x05: "connection refused",
    0x06: "TTL expired",
    0x07: "command not supported",
    0x08: "address type not supported",
}


@dataclass(frozen=True, slots=True)
class SOCKS5Proxy:
    """A SOCKS5 proxy endpoint that resolves destination names remotely.

    Only the ``socks5h`` scheme is supported, which is why the scheme is not a
    configurable field: remote name resolution is always used.
    """

    host: str
    port: int

    def __post_init__(self) -> None:
        if isinstance(self.host, str):
            object.__setattr__(self, "host", self.host.lower())

    @property
    def scheme(self) -> str:
        """The only supported proxy scheme."""
        return "socks5h"


def normalize_onion_host(value: str) -> str:
    """Return the canonical form of a v3 onion host name.

    The host name is lower-cased and a single trailing dot is removed.  A
    ``ValueError`` is raised for anything that is not a v3 onion address
    (56 base32 characters followed by ``.onion``).
    """
    if not isinstance(value, str):
        raise ValueError(f"invalid onion host: {value!r}")
    candidate = value.lower()
    if candidate.endswith("."):
        candidate = candidate[:-1]
    if not candidate.endswith(_ONION_SUFFIX):
        raise ValueError(f"invalid onion host (expected a .onion name): {value!r}")
    label = candidate[: -len(_ONION_SUFFIX)]
    if len(label) != _ONION_LABEL_LENGTH or not _BASE32_PATTERN.fullmatch(label):
        raise ValueError(f"invalid onion host (expected a 56 character v3 base32 label): {value!r}")
    return candidate


def is_onion_host(value: str) -> bool:
    """Return ``True`` when ``value`` is a v3 onion host name."""
    try:
        normalize_onion_host(value)
    except ValueError:
        return False
    return True


def socks5_proxy_from_environment(environ: Mapping[str, str] | None = None) -> SOCKS5Proxy:
    """Build a :class:`SOCKS5Proxy` from ``SCOPE_SCAN_SOCKS_PROXY``.

    The default is ``socks5h://127.0.0.1:9050``.  The URL must use the
    ``socks5h`` scheme, point at a loopback address, carry an explicit valid
    port, and must not contain credentials, a path, a query, or a fragment.
    """
    environment: Mapping[str, str] = os.environ if environ is None else environ
    raw = environment.get(SOCKS_PROXY_ENV_VAR, DEFAULT_SOCKS_PROXY_URL)
    if not isinstance(raw, str):
        raise ValueError(f"{SOCKS_PROXY_ENV_VAR} must be a string")
    return _parse_socks5_proxy_url(raw)


def _parse_socks5_proxy_url(raw: str) -> SOCKS5Proxy:
    candidate = raw.strip()
    if not candidate:
        raise ValueError(f"{SOCKS_PROXY_ENV_VAR} must not be empty")
    if candidate != raw:
        raise ValueError(f"{SOCKS_PROXY_ENV_VAR} must not contain surrounding whitespace")
    try:
        parsed = urlsplit(candidate)
    except ValueError as exc:
        raise ValueError(f"invalid SOCKS5 proxy URL: {exc}") from exc
    if parsed.scheme != "socks5h":
        scheme = parsed.scheme or "<none>"
        raise ValueError(f"SOCKS5 proxy scheme must be socks5h, got {scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("SOCKS5 proxy URL must not contain credentials")
    if parsed.path:
        raise ValueError("SOCKS5 proxy URL must not contain a path")
    if parsed.query:
        raise ValueError("SOCKS5 proxy URL must not contain a query")
    if parsed.fragment:
        raise ValueError("SOCKS5 proxy URL must not contain a fragment")
    try:
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid SOCKS5 proxy address: {exc}") from exc
    if not host:
        raise ValueError("SOCKS5 proxy URL must contain a host")
    if port is None:
        raise ValueError("SOCKS5 proxy URL must contain an explicit port")
    proxy = SOCKS5Proxy(host=host, port=port)
    _validate_proxy(proxy)
    return proxy


def _validate_proxy(proxy: SOCKS5Proxy) -> None:
    if not isinstance(proxy, SOCKS5Proxy):
        raise TypeError("proxy must be a SOCKS5Proxy instance")
    if proxy.host.lower() not in _LOOPBACK_PROXY_HOSTS:
        allowed = ", ".join(sorted(_LOOPBACK_PROXY_HOSTS))
        raise ValueError(f"SOCKS5 proxy host must be loopback ({allowed}), got {proxy.host!r}")
    _validate_port(proxy.port)


def _validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError(f"port must be an integer between 1 and 65535, got {port!r}")
    if not 1 <= port <= 65535:
        raise ValueError(f"port must be between 1 and 65535, got {port!r}")
    return port


def _validate_timeout(timeout: float) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError(f"timeout must be a positive number of seconds, got {timeout!r}")
    value = float(timeout)
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"timeout must be a positive finite number of seconds, got {timeout!r}")
    return value


def _normalize_target_host(host: str) -> str:
    if not isinstance(host, str):
        raise ValueError(f"host must be a string, got {host!r}")
    candidate = host[:-1] if host.endswith(".") else host
    if not candidate:
        raise ValueError("host must not be empty")
    if len(candidate) > _MAX_HOSTNAME_LENGTH:
        raise ValueError(f"host name is too long: {host!r}")
    try:
        candidate.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"host name must be ASCII: {host!r}") from exc
    for label in candidate.split("."):
        if not _HOST_LABEL_PATTERN.fullmatch(label):
            raise ValueError(f"invalid host name: {host!r}")
    return candidate


def socks5_connect(
    host: str,
    port: int,
    timeout: float,
    proxy: SOCKS5Proxy | None = None,
) -> socket.socket:
    """Open a TCP tunnel to ``host:port`` through a local SOCKS5 proxy.

    The destination name is sent to the proxy as a domain name so that the
    proxy performs the name resolution (SOCKS5h behaviour).  The handshake is
    no-authentication only and is bounded by ``timeout`` seconds in total.
    """
    target = _normalize_target_host(host)
    target_port = _validate_port(port)
    connect_timeout = _validate_timeout(timeout)
    proxy_config = socks5_proxy_from_environment() if proxy is None else proxy
    _validate_proxy(proxy_config)

    try:
        sock = socket.create_connection((proxy_config.host, proxy_config.port), timeout=connect_timeout)
    except OSError as exc:
        raise OSError(f"failed to connect to SOCKS5 proxy {proxy_config.host}:{proxy_config.port}: {exc}") from exc

    try:
        sock.settimeout(connect_timeout)
        deadline = time.monotonic() + connect_timeout
        _perform_socks5_handshake(sock, target, target_port, deadline)
        sock.settimeout(connect_timeout)
    except BaseException:
        sock.close()
        raise
    return sock


def _perform_socks5_handshake(sock: socket.socket, host: str, port: int, deadline: float) -> None:
    encoded = host.encode("ascii")
    if len(encoded) > _MAX_SOCKS_DOMAIN_LENGTH:
        raise ValueError(f"host name is too long for the SOCKS5 protocol: {host!r}")

    _send_all(sock, bytes((_SOCKS_VERSION, 1, _SOCKS_AUTH_NONE)), "authentication methods")
    greeting = _recv_exact(sock, 2, deadline, "authentication method selection")
    version, method = greeting[0], greeting[1]
    if version != _SOCKS_VERSION:
        raise OSError(f"SOCKS5 proxy returned unsupported protocol version {version}")
    if method != _SOCKS_AUTH_NONE:
        if method == _SOCKS_AUTH_UNACCEPTABLE:
            raise OSError("SOCKS5 proxy rejected no-authentication; only no-auth is supported")
        raise OSError(f"SOCKS5 proxy selected unsupported authentication method 0x{method:02x}")

    request = (
        bytes((_SOCKS_VERSION, _SOCKS_COMMAND_CONNECT, 0x00, _SOCKS_ATYP_DOMAIN, len(encoded)))
        + encoded
        + struct.pack("!H", port)
    )
    _send_all(sock, request, "connect request")

    header = _recv_exact(sock, 4, deadline, "reply header")
    version, reply, _reserved, address_type = header
    if version != _SOCKS_VERSION:
        raise OSError(f"SOCKS5 proxy returned unsupported reply version {version}")
    if reply != _SOCKS_REPLY_SUCCESS:
        detail = _SOCKS_REPLY_MESSAGES.get(reply, "unknown SOCKS server error")
        raise OSError(f"SOCKS5 proxy refused CONNECT to {host}:{port}: {detail} (code {reply})")
    _consume_bound_address(sock, address_type, deadline)


def _consume_bound_address(sock: socket.socket, address_type: int, deadline: float) -> None:
    if address_type == _SOCKS_ATYP_IPV4:
        _recv_exact(sock, 4, deadline, "bound IPv4 address")
    elif address_type == _SOCKS_ATYP_IPV6:
        _recv_exact(sock, 16, deadline, "bound IPv6 address")
    elif address_type == _SOCKS_ATYP_DOMAIN:
        length = _recv_exact(sock, 1, deadline, "bound domain length")[0]
        _recv_exact(sock, length, deadline, "bound domain address")
    else:
        raise OSError(f"SOCKS5 proxy returned unsupported bound address type 0x{address_type:02x}")
    _recv_exact(sock, 2, deadline, "bound port")


def _send_all(sock: socket.socket, payload: bytes, description: str) -> None:
    try:
        sock.sendall(payload)
    except OSError as exc:
        raise OSError(f"SOCKS5 handshake failed while sending {description}: {exc}") from exc


def _recv_exact(sock: socket.socket, count: int, deadline: float, description: str) -> bytes:
    buffer = bytearray()
    while len(buffer) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"SOCKS5 handshake timed out while reading {description}")
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(count - len(buffer))
        except TimeoutError as exc:
            raise TimeoutError(f"SOCKS5 handshake timed out while reading {description}") from exc
        except OSError as exc:
            raise OSError(f"SOCKS5 handshake failed while reading {description}: {exc}") from exc
        if not chunk:
            raise OSError(
                f"SOCKS5 handshake truncated while reading {description}: "
                f"expected {count} bytes, received {len(buffer)}"
            )
        buffer.extend(chunk)
    return bytes(buffer)


def open_http_connection(
    host: str,
    port: int,
    secure: bool,
    timeout: float,
    ssl_context: ssl.SSLContext | None = None,
    proxy: SOCKS5Proxy | None = None,
) -> http.client.HTTPConnection:
    """Create an HTTP(S) connection ready to issue a request.

    Onion targets are always reached through the supplied SOCKS5 proxy and the
    tunnel is established eagerly so that the returned connection already owns
    the socket.  A proxy is refused for any other target, which keeps the
    helper from being used as a generic proxy chain.
    """
    target_port = _validate_port(port)
    connect_timeout = _validate_timeout(timeout)

    if is_onion_host(host):
        if proxy is None:
            raise ValueError("a SOCKS5 proxy is required for .onion targets")
        target = normalize_onion_host(host)
        if secure:
            context = ssl_context if ssl_context is not None else ssl.create_default_context()
            connection: http.client.HTTPConnection = http.client.HTTPSConnection(  # nosemgrep
                target,
                target_port,
                timeout=connect_timeout,
                context=context,
            )
            raw_socket = socks5_connect(target, target_port, connect_timeout, proxy)
            try:
                connection.sock = context.wrap_socket(raw_socket, server_hostname=target)
            except BaseException:
                raw_socket.close()
                connection.close()
                raise
            return connection
        connection = http.client.HTTPConnection(target, target_port, timeout=connect_timeout)
        connection.sock = socks5_connect(target, target_port, connect_timeout, proxy)
        return connection

    if proxy is not None:
        raise ValueError("a SOCKS5 proxy may only be used for .onion targets")
    target = _normalize_target_host(host)
    direct_context = ssl_context
    if secure and direct_context is None:
        direct_context = ssl.create_default_context()
    if secure:
        # The direct context defaults to certificate and hostname verification.
        return http.client.HTTPSConnection(  # nosemgrep
            target,
            target_port,
            timeout=connect_timeout,
            context=direct_context,
        )
    return http.client.HTTPConnection(target, target_port, timeout=connect_timeout)
