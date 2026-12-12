from __future__ import annotations

import argparse
import http.client
import json
import ssl
from urllib.parse import urlsplit

from .onion import is_onion_host, open_http_connection, socks5_proxy_from_environment


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("url")
    args = parser.parse_args()
    parsed = urlsplit(args.url)
    host = parsed.hostname or ""
    secure = parsed.scheme == "https"
    port = parsed.port or (443 if secure else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += f"?{parsed.query}"
    connection: http.client.HTTPConnection
    if is_onion_host(host):
        try:
            connection = open_http_connection(
                host,
                port,
                secure,
                20,
                ssl_context=ssl.create_default_context() if secure else None,
                proxy=socks5_proxy_from_environment(),
            )
        except (OSError, ssl.SSLError, ValueError) as exc:
            print(json.dumps({"status": 0, "headers": {}, "error": f"{type(exc).__name__}: {exc}"}))
            return 1
    elif secure:
        # Default SSL context verifies certificates and hostnames.
        connection = http.client.HTTPSConnection(  # nosemgrep
            host, port, timeout=20, context=ssl.create_default_context()
        )
    else:
        connection = http.client.HTTPConnection(host, port, timeout=20)
    try:
        connection.request("GET", path, headers={"User-Agent": "ScopeScan anonymity-detection-assessment"})
        response = connection.getresponse()
        response.read(131072)
        headers = {key.lower(): value for key, value in response.getheaders()}
        print(json.dumps({"status": response.status, "headers": headers, "error": None}))
        return 0
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        print(json.dumps({"status": 0, "headers": {}, "error": f"{type(exc).__name__}: {exc}"}))
        return 1
    finally:
        connection.close()


if __name__ == "__main__":
    raise SystemExit(main())
