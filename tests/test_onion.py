from __future__ import annotations

import http.client
import os
import socket
import ssl
import threading
import unittest
from unittest.mock import Mock, patch

from scope_scanner.onion import (
    SOCKS5Proxy,
    is_onion_host,
    normalize_onion_host,
    open_http_connection,
    socks5_connect,
    socks5_proxy_from_environment,
)

_VALID_ONION = f"{'a' * 56}.onion"


class _FakeSocks5Server:
    """Minimal local SOCKS5 server used to exercise the client handshake."""

    def __init__(
        self,
        *,
        reply_code: int = 0x00,
        serve_http: bool = False,
        truncate_method_reply: bool = False,
    ) -> None:
        self.reply_code = reply_code
        self.serve_http = serve_http
        self.truncate_method_reply = truncate_method_reply
        self.greeting = b""
        self.address_type = -1
        self.request_host = ""
        self.request_port = 0
        self.http_request = b""
        self.error: BaseException | None = None
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(1)
        self._listener.settimeout(5.0)
        self.host, self.port = self._listener.getsockname()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @property
    def proxy(self) -> SOCKS5Proxy:
        return SOCKS5Proxy(host="127.0.0.1", port=self.port)

    def wait(self, timeout: float = 5.0) -> None:
        self._thread.join(timeout)
        if self._thread.is_alive():
            raise AssertionError("fake SOCKS5 server did not finish in time")
        if self.error is not None:
            raise self.error

    @staticmethod
    def _recv_exact(connection: socket.socket, count: int) -> bytes:
        buffer = bytearray()
        while len(buffer) < count:
            chunk = connection.recv(count - len(buffer))
            if not chunk:
                raise AssertionError(f"fake server expected {count} bytes, got {len(buffer)}")
            buffer.extend(chunk)
        return bytes(buffer)

    def _serve(self) -> None:
        connection: socket.socket | None = None
        try:
            connection, _address = self._listener.accept()
            connection.settimeout(5.0)
            self.greeting = self._recv_exact(connection, 3)
            if self.truncate_method_reply:
                connection.sendall(b"\x05")
                return
            connection.sendall(b"\x05\x00")
            header = self._recv_exact(connection, 4)
            self.address_type = header[3]
            if self.address_type == 0x03:
                length = self._recv_exact(connection, 1)[0]
                self.request_host = self._recv_exact(connection, length).decode("ascii")
            elif self.address_type == 0x01:
                self.request_host = socket.inet_ntoa(self._recv_exact(connection, 4))
            else:
                raise AssertionError(f"unexpected SOCKS address type {self.address_type}")
            self.request_port = int.from_bytes(self._recv_exact(connection, 2), "big")
            reply = (
                bytes((0x05, self.reply_code, 0x00, 0x01))
                + socket.inet_aton("127.0.0.1")
                + self.request_port.to_bytes(2, "big")
            )
            connection.sendall(reply)
            if self.serve_http and self.reply_code == 0x00:
                self.http_request = self._read_http_request(connection)
                connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        except OSError:
            if self.reply_code == 0x00:
                self.error = RuntimeError("fake SOCKS5 server failed")
        except BaseException as exc:  # pragma: no cover - surfaced through wait()
            self.error = exc
        finally:
            if connection is not None:
                connection.close()
            self._listener.close()

    @staticmethod
    def _read_http_request(connection: socket.socket) -> bytes:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = connection.recv(4096)
            if not chunk:
                break
            data += chunk
        return data


class OnionHostTests(unittest.TestCase):
    def test_normalize_lowercases_and_strips_trailing_dot(self) -> None:
        expected = f"{'A' * 56}.ONION".lower()
        self.assertEqual(normalize_onion_host(expected), expected)
        self.assertEqual(normalize_onion_host(expected + "."), expected)

    def test_valid_v3_host_is_accepted(self) -> None:
        self.assertTrue(is_onion_host(_VALID_ONION))
        self.assertTrue(is_onion_host(_VALID_ONION.upper()))
        self.assertTrue(is_onion_host(_VALID_ONION + "."))

    def test_invalid_hosts_are_rejected(self) -> None:
        invalid = [
            "",
            "example.com",
            f"{'a' * 16}.onion",
            f"{'a' * 55}.onion",
            f"{'a' * 57}.onion",
            f"{'1' * 56}.onion",
            f"{'a' * 55}!.onion",
            f"{'a' * 56}.onion..",
            f"{'a' * 56}.onion/path",
            f"{'a' * 56}.onion:80",
        ]
        for value in invalid:
            with self.subTest(value=value):
                self.assertFalse(is_onion_host(value))
                with self.assertRaises(ValueError):
                    normalize_onion_host(value)

    def test_non_string_is_rejected(self) -> None:
        self.assertFalse(is_onion_host(None))  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            normalize_onion_host(None)  # type: ignore[arg-type]


class Socks5ProxyParsingTests(unittest.TestCase):
    def test_default_is_local_tor_listener(self) -> None:
        proxy = socks5_proxy_from_environment({})
        self.assertEqual(proxy, SOCKS5Proxy(host="127.0.0.1", port=9050))
        self.assertEqual(proxy.scheme, "socks5h")

    def test_environment_value_is_used(self) -> None:
        proxy = socks5_proxy_from_environment({"SCOPE_SCAN_SOCKS_PROXY": "socks5h://localhost:1080"})
        self.assertEqual(proxy.host, "localhost")
        self.assertEqual(proxy.port, 1080)

    def test_ipv6_loopback_is_accepted(self) -> None:
        proxy = socks5_proxy_from_environment({"SCOPE_SCAN_SOCKS_PROXY": "socks5h://[::1]:9050"})
        self.assertEqual(proxy.host, "::1")
        self.assertEqual(proxy.port, 9050)

    def test_invalid_proxy_urls_are_rejected(self) -> None:
        invalid = [
            "",
            "   ",
            "socks5://127.0.0.1:9050",
            "socks4://127.0.0.1:9050",
            "http://127.0.0.1:9050",
            "127.0.0.1:9050",
            "socks5h://user:pass@127.0.0.1:9050",
            "socks5h://user@127.0.0.1:9050",
            "socks5h://127.0.0.1:9050/path",
            "socks5h://127.0.0.1:9050?token=1",
            "socks5h://127.0.0.1:9050#frag",
            "socks5h://example.com:9050",
            "socks5h://10.0.0.1:9050",
            "socks5h://127.0.0.1",
            "socks5h://127.0.0.1:0",
            "socks5h://127.0.0.1:65536",
            "socks5h://127.0.0.1:not-a-port",
        ]
        for value in invalid:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    socks5_proxy_from_environment({"SCOPE_SCAN_SOCKS_PROXY": value})


class Socks5ConnectTests(unittest.TestCase):
    def test_handshake_uses_remote_domain_resolution(self) -> None:
        server = _FakeSocks5Server()
        try:
            sock = socks5_connect("example.com", 443, 5.0, proxy=server.proxy)
            sock.close()
        finally:
            server.wait()
        self.assertEqual(server.greeting, b"\x05\x01\x00")
        self.assertEqual(server.address_type, 0x03)
        self.assertEqual(server.request_host, "example.com")
        self.assertEqual(server.request_port, 443)

    def test_environment_proxy_is_used_when_proxy_is_omitted(self) -> None:
        server = _FakeSocks5Server()
        try:
            with patch.dict(
                os.environ,
                {"SCOPE_SCAN_SOCKS_PROXY": f"socks5h://127.0.0.1:{server.port}"},
                clear=True,
            ):
                sock = socks5_connect(_VALID_ONION, 80, 5.0)
                sock.close()
        finally:
            server.wait()
        self.assertEqual(server.request_host, _VALID_ONION)
        self.assertEqual(server.request_port, 80)

    def test_reply_error_is_reported(self) -> None:
        server = _FakeSocks5Server(reply_code=0x05)
        try:
            with self.assertRaises(OSError) as caught:
                socks5_connect("example.com", 80, 5.0, proxy=server.proxy)
        finally:
            server.wait()
        self.assertIn("connection refused", str(caught.exception))

    def test_truncated_reply_is_reported(self) -> None:
        server = _FakeSocks5Server(truncate_method_reply=True)
        try:
            with self.assertRaises(OSError) as caught:
                socks5_connect("example.com", 80, 5.0, proxy=server.proxy)
        finally:
            server.wait()
        self.assertIn("truncated", str(caught.exception))

    def test_invalid_arguments_are_rejected(self) -> None:
        proxy = SOCKS5Proxy(host="127.0.0.1", port=9050)
        with self.assertRaises(ValueError):
            socks5_connect("", 80, 5.0, proxy=proxy)
        with self.assertRaises(ValueError):
            socks5_connect("bad host", 80, 5.0, proxy=proxy)
        with self.assertRaises(ValueError):
            socks5_connect("example.com", 0, 5.0, proxy=proxy)
        with self.assertRaises(ValueError):
            socks5_connect("example.com", 80, 0, proxy=proxy)
        with self.assertRaises(ValueError):
            socks5_connect("example.com", 80, -1.0, proxy=proxy)
        with self.assertRaises(ValueError):
            socks5_connect("example.com", 80, 5.0, proxy=SOCKS5Proxy(host="example.com", port=9050))


class OpenHttpConnectionTests(unittest.TestCase):
    def test_http_request_through_socks_returns_200(self) -> None:
        server = _FakeSocks5Server(serve_http=True)
        connection: http.client.HTTPConnection | None = None
        try:
            connection = open_http_connection(_VALID_ONION, 80, False, 5.0, proxy=server.proxy)
            connection.request("GET", "/")
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(response.read(), b"ok")
        finally:
            if connection is not None:
                connection.close()
            server.wait()
        self.assertEqual(server.address_type, 0x03)
        self.assertEqual(server.request_host, _VALID_ONION)
        self.assertIn(b"GET / HTTP/1.1", server.http_request)
        self.assertIn(_VALID_ONION.encode("ascii"), server.http_request)

    def test_onion_target_requires_a_proxy(self) -> None:
        with self.assertRaises(ValueError):
            open_http_connection(_VALID_ONION, 80, False, 5.0)

    def test_proxy_is_refused_for_non_onion_targets(self) -> None:
        with self.assertRaises(ValueError):
            open_http_connection("example.com", 80, False, 5.0, proxy=SOCKS5Proxy(host="127.0.0.1", port=9050))

    def test_invalid_direct_target_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            open_http_connection("bad host", 80, False, 5.0)
        with self.assertRaises(ValueError):
            open_http_connection("example.com", 0, False, 5.0)

    def test_https_wraps_socket_with_server_hostname(self) -> None:
        raw_socket = Mock(spec=socket.socket)
        wrapped_socket = Mock(spec=ssl.SSLSocket)
        context = Mock(spec=ssl.SSLContext)
        context.wrap_socket.return_value = wrapped_socket
        connection = Mock()
        proxy = SOCKS5Proxy(host="127.0.0.1", port=9050)
        with (
            patch("scope_scanner.onion.socks5_connect", return_value=raw_socket) as connect,
            patch("scope_scanner.onion.http.client.HTTPSConnection", return_value=connection) as factory,
        ):
            result = open_http_connection(
                _VALID_ONION,
                443,
                True,
                5.0,
                ssl_context=context,
                proxy=proxy,
            )
        connect.assert_called_once_with(_VALID_ONION, 443, 5.0, proxy)
        context.wrap_socket.assert_called_once_with(raw_socket, server_hostname=_VALID_ONION)
        self.assertIs(result.sock, wrapped_socket)
        factory.assert_called_once_with(_VALID_ONION, 443, timeout=5.0, context=context)

    def test_https_creates_default_context_when_missing(self) -> None:
        raw_socket = Mock(spec=socket.socket)
        context = Mock(spec=ssl.SSLContext)
        context.wrap_socket.return_value = Mock(spec=ssl.SSLSocket)
        proxy = SOCKS5Proxy(host="127.0.0.1", port=9050)
        with (
            patch("scope_scanner.onion.socks5_connect", return_value=raw_socket),
            patch("scope_scanner.onion.http.client.HTTPSConnection", return_value=Mock()),
            patch("scope_scanner.onion.ssl.create_default_context", return_value=context) as create_context,
        ):
            open_http_connection(_VALID_ONION, 443, True, 5.0, proxy=proxy)
        create_context.assert_called_once_with()
        context.wrap_socket.assert_called_once_with(raw_socket, server_hostname=_VALID_ONION)

    def test_http_connection_attaches_raw_socket(self) -> None:
        raw_socket = Mock(spec=socket.socket)
        connection = Mock()
        proxy = SOCKS5Proxy(host="127.0.0.1", port=9050)
        with (
            patch("scope_scanner.onion.socks5_connect", return_value=raw_socket),
            patch("scope_scanner.onion.http.client.HTTPConnection", return_value=connection) as factory,
        ):
            result = open_http_connection(_VALID_ONION, 80, False, 5.0, proxy=proxy)
        factory.assert_called_once_with(_VALID_ONION, 80, timeout=5.0)
        self.assertIs(result.sock, raw_socket)


if __name__ == "__main__":
    unittest.main()
