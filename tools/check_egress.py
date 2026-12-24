#!/usr/bin/env python3
"""
Diagnose whether this host can actually reach a domain's MX hosts on TCP/25.

    python tools/check_egress.py joindaisy.com

Why: when every candidate comes back "Connection Failed", the cause is usually the network
(port 25 egress blocked by an ISP, cloud provider or sandbox), not the domain and not the code.
This tool separates those cases:

  * resolves the MX records
  * TCP-connects to each MX on port 25 (and, for reference, on 587/465)
  * opens a real SMTP session (EHLO/HELO + MAIL FROM) per reachable MX
  * runs the egress canary

It NEVER sends RCPT TO, so it does not probe any mailbox and produces no address verdict.
Exit codes: 0 egress works, 2 TCP/25 blocked, 3 egress works but these MXs do not answer,
1 usage error or no MX records.
"""

import os
import socket
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import emailguess  # noqa: E402

USAGE = "Usage: python tools/check_egress.py <domain>"
REFERENCE_PORTS = (587, 465)     # informational only; MX delivery is port 25


def _tcp_probe(host, port, timeout=4):
    started = time.time()
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.close()
        return True, f"open in {(time.time() - started) * 1000:.0f} ms"
    except OSError as exc:
        return False, f"{type(exc).__name__}: {exc} after {(time.time() - started) * 1000:.0f} ms"


def check(domain: str) -> int:
    """Print a connectivity report for domain's MX hosts.  Returns the exit code."""
    domain = (domain or "").strip().lower().lstrip("@").rstrip(".")
    print(f"Domain: {domain}")

    mx_hosts = emailguess.resolve_mx(domain)
    if not mx_hosts:
        print("  MX records: none (no mail service for this domain, or DNS resolution failed)")
        return 1
    print("  MX records (preference order): " + ", ".join(mx_hosts))

    sessions_ok = 0
    for host in mx_hosts:
        ok, detail = _tcp_probe(host, emailguess.SMTP_PORT)
        print(f"  {host}:{emailguess.SMTP_PORT} TCP -> {'OK' if ok else 'FAIL'} ({detail})")
        for port in REFERENCE_PORTS:
            ok_ref, detail_ref = _tcp_probe(host, port, timeout=2)
            print(f"      reference {host}:{port} -> "
                  f"{'open' if ok_ref else 'closed/filtered'} ({detail_ref})")
        if not ok:
            continue
        session, error = emailguess._open_session(host, retries=0)
        if session is None:
            print(f"      SMTP session -> FAIL ({error})")
            continue
        sessions_ok += 1
        print("      SMTP session -> OK (EHLO/HELO + MAIL FROM accepted; no RCPT sent)")
        try:
            session.quit()
        except Exception:
            session.close()

    reachable, detail = emailguess.check_egress()
    print(f"  Egress canary: {'OK' if reachable else 'FAILED'} ({detail})")

    if sessions_ok:
        print("VERDICT: SMTP egress works - emailguess can verify addresses for this domain.")
        return 0
    if not reachable:
        print("VERDICT: outbound TCP/25 is blocked on this host, so SMTP verification is")
        print("         impossible here. Run emailguess on a host/network with port 25 egress")
        print("         (e.g. a VPS), or ask the provider/ISP to unblock port 25.")
        return 2
    print("VERDICT: egress works but these MX hosts did not answer - retry later or from")
    print("         another host.")
    return 3


def main(argv=None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if len(arguments) != 1:
        print(USAGE, file=sys.stderr)
        return 1
    return check(arguments[0])


if __name__ == "__main__":
    sys.exit(main())
