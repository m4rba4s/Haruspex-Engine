from __future__ import annotations

import argparse
import json
import socket


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("target")
    args = parser.parse_args()
    try:
        records = socket.getaddrinfo(args.target, None, type=socket.SOCK_STREAM)
        addresses = sorted({record[4][0] for record in records})
    except Exception as exc:
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}))
        return 1
    print(json.dumps({"addresses": addresses}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
