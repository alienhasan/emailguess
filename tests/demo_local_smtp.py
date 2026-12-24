#!/usr/bin/env python3
"""
Offline demo of the real pipeline against local SMTP test servers.

Outbound port 25 is blocked on many networks (and MX records cannot point at loopback),
so this script starts three MiniSmtpServer instances on 127.0.0.1 / .2 / .3 and routes
DNS at them.  Everything else is the shipped code path: real EHLO, MAIL FROM, catch-all
probe and RCPT TO probing over real TCP sockets.

    python tests/demo_local_smtp.py

  valid.test      -> specific mailboxes accepted (250), everything else 550
  catchall.test   -> accepts every RCPT (catch-all, so nothing is "Valid")
  grey.test       -> rejects the probe, greylists (451) the candidates
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for path in (ROOT, HERE):
    if path not in sys.path:
        sys.path.insert(0, path)

import emailguess  # noqa: E402
from test_emailguess import MiniSmtpServer, free_port  # noqa: E402

ACCEPTED = {"yotam@valid.test", "yotam.cohen@valid.test", "ycohen@valid.test"}


def main() -> int:
    port = free_port()
    servers = [
        MiniSmtpServer("127.0.0.1", port,
                       rcpt_rule=lambda a: 550 if a.startswith("verify-")
                       else (250 if a in ACCEPTED else 550)),
        MiniSmtpServer("127.0.0.2", port, rcpt_rule=lambda a: 250),
        MiniSmtpServer("127.0.0.3", port,
                       rcpt_rule=lambda a: 550 if a.startswith("verify-") else 451),
    ]
    for server in servers:
        server.start()

    routing = {"valid.test": ["127.0.0.1"],
               "catchall.test": ["127.0.0.2"],
               "grey.test": ["127.0.0.3"]}
    emailguess.SMTP_PORT = port
    emailguess.resolve_mx = lambda domain: list(routing.get(domain, []))

    print(f"local SMTP servers on 127.0.0.1/.2/.3:{port}\n")
    try:
        return emailguess.main([
            "Yotam Cohen/valid.test, Yotam Cohen/catchall.test, Yotam Cohen/grey.test"
        ])
    finally:
        for server in servers:
            server.stop()


if __name__ == "__main__":
    sys.exit(main())
