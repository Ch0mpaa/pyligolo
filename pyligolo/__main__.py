"""CLI entry point: ``python3 -m pyligolo --connect host:port [--ignore-cert]``."""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .agent import run


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="pyligolo",
        description="Pure-python ligolo-ng agent (v0.9.3 protocol).",
    )
    ap.add_argument("-connect", "--connect", required=True, metavar="host:port",
                    help="ligolo-ng proxy endpoint, e.g. 10.10.14.5:11601")
    ap.add_argument("-ignore-cert", "--ignore-cert", action="store_true",
                    help="skip TLS certificate validation (self-signed proxy)")
    ap.add_argument("-accept-fingerprint", "--accept-fingerprint", default=None,
                    help="require this SHA-256 peer-cert fingerprint (hex)")
    ap.add_argument("-retry", "--retry", action="store_true",
                    help="auto-retry on initial connection failure")
    ap.add_argument("-retry-delay", "--retry-delay", type=float, default=5.0)
    ap.add_argument("-no-reconnect", "--no-reconnect", dest="reconnect",
                    action="store_false", help="do not auto-reconnect after disconnect")
    ap.add_argument("-reconnect-delay", "--reconnect-delay", type=float, default=20.0)
    ap.add_argument("-version", "--version", action="version", version=f"pyligolo {__version__}")
    args = ap.parse_args(argv)
    try:
        run(
            args.connect,
            ignore_cert=args.ignore_cert,
            accept_fingerprint=args.accept_fingerprint,
            retry=args.retry,
            retry_delay=args.retry_delay,
            reconnect=args.reconnect,
            reconnect_delay=args.reconnect_delay,
        )
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
