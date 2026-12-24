#!/usr/bin/env python3
"""
Test suite for emailguess.

Two layers:

  * Pure unit tests (candidate generation, syntax filter, MX cache, response taxonomy).
  * Real-SMTP tests against MiniSmtpServer, a small loopback SMTP server defined below.
    These drive the REAL verify_batch_smtp() path: real TCP sockets, real EHLO/HELO,
    MAIL FROM, RCPT TO exchange, real reply codes.  Only DNS is redirected (resolve_mx is
    replaced with local MX hosts) and SMTP_PORT points at the test server, because
    outbound port 25 is frequently blocked and MX records cannot point at loopback.

Run:
    python tests/test_emailguess.py -v
"""

import io
import os
import socket
import socketserver
import subprocess
import sys
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import emailguess  # noqa: E402

SCRIPT = os.path.join(ROOT, "emailguess.py")


# =========================================================================== #
# Mini SMTP server (test-only, stdlib only)
# =========================================================================== #
REPLY_TEXT = {
    250: "2.1.0 OK",
    251: "2.1.5 User not local; will forward",
    252: "2.1.5 Cannot VRFY user, but will accept message",
    421: "4.4.2 Service closing transmission channel",
    450: "4.2.0 Temporarily rejected",
    451: "4.7.1 Greylisted, please try again later",
    550: "5.1.1 No such user here",
    552: "5.2.2 Mailbox full",
    554: "5.7.1 Rejected",
}


def _extract_address(line):
    start = line.find("<")
    end = line.find(">", start + 1)
    if start == -1 or end == -1:
        return ""
    return line[start + 1:end].strip().lower()


class _SmtpHandler(socketserver.StreamRequestHandler):
    def handle(self):
        srv = self.server
        with srv.lock:
            srv.connections += 1
            srv.current_connections += 1
            srv.peak_connections = max(srv.peak_connections, srv.current_connections)
        try:
            self.connection.settimeout(15)
            if not self._say(f"{srv.greeting_code} mini-smtp test server ESMTP"):
                return
            in_data = False
            while True:
                raw = self.rfile.readline()
                if not raw:
                    return
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                if in_data:
                    if line == ".":
                        in_data = False
                        if not self._say("250 2.0.0 queued"):
                            return
                    continue
                verb = line.split(" ", 1)[0].upper() if line else ""
                if verb == "EHLO":
                    if srv.helo_code == 250:
                        if not self._say("250-mini-smtp"): return
                        if not self._say("250 SIZE 1048576"): return
                    elif not self._say(f"{srv.helo_code} EHLO rejected"): return
                elif verb == "HELO":
                    if not self._say(f"{srv.helo_code} HELO"): return
                elif verb == "MAIL":
                    with srv.lock:
                        srv.mail_count += 1
                        srv.mail_from_log.append(_extract_address(line))
                    if not self._say(f"{srv.mail_code} sender"): return
                elif verb == "RCPT":
                    address = _extract_address(line)
                    with srv.lock:
                        srv.rcpt_log.append(address)
                    if srv.delay:
                        time.sleep(srv.delay)
                    code = srv.rcpt_rule(address) if srv.rcpt_rule else 250
                    if not self._say(f"{code} {REPLY_TEXT.get(code, 'reply')}"): return
                    if srv.close_after_rcpt_code is not None and code == srv.close_after_rcpt_code:
                        return                      # simulate the server dropping the session
                    if srv.drop_rule is not None and srv.drop_rule(address):
                        return                      # drop only for some recipients
                elif verb in ("RSET", "NOOP"):
                    if not self._say("250 2.0.0 OK"): return
                elif verb == "QUIT":
                    self._say("221 2.0.0 Bye")
                    return
                else:
                    if not self._say("500 5.5.1 Unrecognized command"): return
        except (OSError, socket.timeout):
            return
        finally:
            with srv.lock:
                srv.current_connections -= 1

    def _say(self, text):
        try:
            self.wfile.write((text + "\r\n").encode())
            self.wfile.flush()
            return True
        except (OSError, socket.timeout):
            return False


class MiniSmtpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, host="127.0.0.1", port=0, rcpt_rule=None, mail_code=250,
                 helo_code=250, greeting_code=220, delay=0.0, close_after_rcpt_code=None,
                 drop_rule=None):
        self.rcpt_rule = rcpt_rule
        self.drop_rule = drop_rule
        self.mail_code = mail_code
        self.helo_code = helo_code
        self.greeting_code = greeting_code
        self.delay = delay
        self.close_after_rcpt_code = close_after_rcpt_code
        self.lock = threading.Lock()
        self.rcpt_log = []
        self.mail_from_log = []
        self.connections = 0
        self.current_connections = 0
        self.peak_connections = 0
        self.mail_count = 0
        super().__init__((host, port), _SmtpHandler)
        self._thread = threading.Thread(target=self.serve_forever,
                                        kwargs={"poll_interval": 0.05}, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self.shutdown()
        self.server_close()
        self._thread.join(timeout=3)

    @property
    def port(self):
        return self.server_address[1]

    def probes(self):
        with self.lock:
            return [a for a in self.rcpt_log if a.startswith("verify-")]

    def candidate_rcpts(self):
        with self.lock:
            return [a for a in self.rcpt_log if not a.startswith("verify-")]


class DropListener:
    """TCP listener that accepts and immediately closes: forces a connection-error retry."""

    def __init__(self, host="127.0.0.1", port=0):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.accepts = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    @property
    def port(self):
        return self.sock.getsockname()[1]

    def _loop(self):
        while not self._stop.is_set():
            try:
                conn, _addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.accepts += 1
            try:
                conn.close()
            except OSError:
                pass

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        self.sock.close()
        self._thread.join(timeout=3)


def free_port(host="127.0.0.1"):
    sock = socket.socket()
    sock.bind((host, 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


# =========================================================================== #
# Base class: resets module caches and redirects DNS / SMTP port
# =========================================================================== #
class LocalSmtpTestCase(unittest.TestCase):
    def setUp(self):
        emailguess._mx_cache.clear()
        emailguess._catchall_cache.clear()
        emailguess._mx_semaphores.clear()
        emailguess._domain_probe_locks.clear()
        self._saved = (
            emailguess.SMTP_PORT,
            emailguess.SMTP_TIMEOUT,
            emailguess.SMTP_RETRIES,
            emailguess.resolve_mx,
        )

    def tearDown(self):
        (emailguess.SMTP_PORT,
         emailguess.SMTP_TIMEOUT,
         emailguess.SMTP_RETRIES,
         emailguess.resolve_mx) = self._saved
        emailguess._mx_cache.clear()
        emailguess._catchall_cache.clear()
        emailguess._mx_semaphores.clear()
        emailguess._domain_probe_locks.clear()

    def point_at(self, hosts, port, timeout=3, retries=0):
        """Route DNS MX lookups to local test servers and set the SMTP port."""
        emailguess.SMTP_PORT = port
        emailguess.SMTP_TIMEOUT = timeout
        emailguess.SMTP_RETRIES = retries
        if isinstance(hosts, dict):
            mapping = {k: list(v) for k, v in hosts.items()}
            emailguess.resolve_mx = lambda domain: list(mapping.get(domain, []))
        else:
            host_list = list(hosts)
            emailguess.resolve_mx = lambda domain: list(host_list)

    def serve(self, **kwargs):
        server = MiniSmtpServer(**kwargs).start()
        self.addCleanup(server.stop)
        return server

    def run_cli(self, *args, timeout=90):
        return subprocess.run(
            [sys.executable, SCRIPT, *args],
            capture_output=True, text=True, timeout=timeout, cwd=ROOT,
        )


# =========================================================================== #
# 1. Candidate generation
# =========================================================================== #
class TestGenerateEmails(unittest.TestCase):
    def test_ten_patterns_in_order(self):
        self.assertEqual(
            emailguess.generate_possible_emails("Yotam Cohen", "joindaisy.com"),
            [
                "yotam@joindaisy.com",
                "yotam.cohen@joindaisy.com",
                "ycohen@joindaisy.com",
                "yotam_cohen@joindaisy.com",
                "y.cohen@joindaisy.com",
                "yotamcohen@joindaisy.com",
                "yc@joindaisy.com",
                "yotamc@joindaisy.com",
                "y_cohen@joindaisy.com",
                "yotam.c@joindaisy.com",
            ],
        )

    def test_single_token_name(self):
        self.assertEqual(emailguess.generate_possible_emails("Prince", "example.com"),
                         ["prince@example.com"])

    def test_middle_name_uses_first_and_last_token(self):
        candidates = emailguess.generate_possible_emails("Ada Byron Lovelace", "example.org")
        self.assertEqual(len(candidates), 10)
        self.assertEqual(candidates[0], "ada@example.org")
        self.assertEqual(candidates[1], "ada.lovelace@example.org")
        self.assertEqual(candidates[2], "alovelace@example.org")

    def test_lowercase_and_domain_cleanup(self):
        candidates = emailguess.generate_possible_emails("  Elon   MUSK ", "SpaceX.com.")
        self.assertEqual(candidates[0], "elon@spacex.com")
        self.assertIn("emusk@spacex.com", candidates)
        self.assertTrue(all(c == c.lower() for c in candidates))

    def test_duplicates_removed_order_kept(self):
        candidates = emailguess.generate_possible_emails("A B", "example.com")
        self.assertEqual(len(candidates), len(set(candidates)))
        self.assertEqual(candidates[:3], ["a@example.com", "a.b@example.com", "ab@example.com"])

    def test_blank_name_yields_nothing(self):
        self.assertEqual(emailguess.generate_possible_emails("   ", "example.com"), [])


# =========================================================================== #
# 2. Syntax pre-filter
# =========================================================================== #
class TestSyntax(unittest.TestCase):
    def test_regex(self):
        self.assertTrue(emailguess.is_valid_syntax("yotam@joindaisy.com"))
        self.assertTrue(emailguess.is_valid_syntax("first.last+tag@sub.example.co.uk"))
        self.assertFalse(emailguess.is_valid_syntax("no-at-sign.example.com"))
        self.assertFalse(emailguess.is_valid_syntax("user@nodot"))
        self.assertFalse(emailguess.is_valid_syntax("o'brien@example.com"))
        self.assertFalse(emailguess.is_valid_syntax("user name@example.com"))
        self.assertFalse(emailguess.is_valid_syntax(""))

    def test_invalid_syntax_never_touches_network(self):
        calls = []
        saved = emailguess.resolve_mx
        emailguess.resolve_mx = lambda domain: calls.append(domain) or []
        try:
            name, domain, candidates, results = emailguess.process_target("###", "example.com")
        finally:
            emailguess.resolve_mx = saved
        self.assertTrue(candidates)
        self.assertEqual(set(results.values()), {"Invalid"})
        self.assertEqual(calls, [])


# =========================================================================== #
# 3. MX cache
# =========================================================================== #
class FakeRecord:
    def __init__(self, preference, exchange):
        self.preference = preference
        self.exchange = exchange


class TestMxCache(unittest.TestCase):
    def setUp(self):
        emailguess._mx_cache.clear()
        self._saved = emailguess.dns.resolver.resolve

    def tearDown(self):
        emailguess.dns.resolver.resolve = self._saved
        emailguess._mx_cache.clear()

    def _fake(self, records, raise_exc=None):
        calls = []

        def fake(domain, rdtype, lifetime=None):
            calls.append((domain, rdtype, lifetime))
            if raise_exc is not None:
                raise raise_exc
            return records
        emailguess.dns.resolver.resolve = fake
        return calls

    def test_sorted_preference_and_trailing_dot(self):
        calls = self._fake([FakeRecord(20, "mx3.Example.com."),
                            FakeRecord(5, "mx1.example.com."),
                            FakeRecord(10, "MX2.example.com.")])
        self.assertEqual(emailguess.resolve_mx("example.com"),
                         ["mx1.example.com", "mx2.example.com", "mx3.example.com"])
        # cached: second call must not query again
        self.assertEqual(emailguess.resolve_mx("example.com"),
                         ["mx1.example.com", "mx2.example.com", "mx3.example.com"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1], "MX")

    def test_negative_cache(self):
        calls = self._fake(None, raise_exc=emailguess.dns.resolver.NXDOMAIN())
        self.assertEqual(emailguess.resolve_mx("nope.example"), [])
        self.assertEqual(emailguess.resolve_mx("nope.example"), [])
        self.assertEqual(len(calls), 1)

    def test_null_mx_is_invalid_domain(self):
        self._fake([FakeRecord(0, ".")])
        self.assertEqual(emailguess.resolve_mx("example.com"), [])

    def test_cache_is_shared_between_threads(self):
        calls = self._fake([FakeRecord(10, "mx.example.com.")])
        results = []
        threads = [threading.Thread(target=lambda: results.append(
            emailguess.resolve_mx("shared.example"))) for _ in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(results), 12)
        self.assertTrue(all(r == ["mx.example.com"] for r in results))
        self.assertLessEqual(len(calls), 2)     # racy first fill is fine, no unbounded queries


# =========================================================================== #
# 4. Response taxonomy
# =========================================================================== #
class TestTaxonomy(unittest.TestCase):
    def test_codes(self):
        for code in (250, 251, 252):
            self.assertEqual(emailguess.classify_rcpt_code(code), "accepted")
        for code in (550, 551, 552, 553, 554):
            self.assertEqual(emailguess.classify_rcpt_code(code), "rejected")
        for code in (450, 451, 452, 459):
            self.assertEqual(emailguess.classify_rcpt_code(code), "temporary")
        for code in (220, 354, 421, 500, 502, 503, 530):
            self.assertEqual(emailguess.classify_rcpt_code(code), "unknown")

    def test_helo_is_realistic(self):
        self.assertTrue(emailguess.HELO_HOSTNAME)
        self.assertNotIn(emailguess.HELO_HOSTNAME.lower(), ("localhost", "localhost.localdomain"))
        self.assertIn(".", emailguess.HELO_HOSTNAME)


# =========================================================================== #
# 5. Real SMTP verdicts against the local server
# =========================================================================== #
class TestSmtpVerdicts(LocalSmtpTestCase):
    def test_valid_mailbox_251_252_and_single_connection(self):
        codes = {
            "alice@valid.test": 250,
            "alice.smith@valid.test": 550,
            "asmith@valid.test": 251,
            "a.smith@valid.test": 252,
            "alice_smith@valid.test": 552,
        }
        server = self.serve(rcpt_rule=lambda address: codes.get(address, 550))
        self.point_at(["127.0.0.1"], server.port)

        name, domain, candidates, results = emailguess.process_target("Alice Smith", "valid.test")

        self.assertEqual(len(candidates), 10)
        self.assertEqual(results["alice@valid.test"], "Valid")
        self.assertEqual(results["asmith@valid.test"], "Valid")     # 251
        self.assertEqual(results["a.smith@valid.test"], "Valid")     # 252
        self.assertEqual(results["alice.smith@valid.test"], "Invalid Mailbox")
        self.assertEqual(results["alice_smith@valid.test"], "Invalid Mailbox")
        self.assertEqual(results["alicesmith@valid.test"], "Invalid Mailbox")
        self.assertEqual(sum(1 for s in results.values() if s == "Valid"), 3)

        # exactly one session, one EHLO/MAIL FROM, one catch-all probe, ten candidate RCPTs
        self.assertEqual(server.connections, 1)
        self.assertEqual(server.mail_count, 1)
        self.assertEqual(len(server.probes()), 1)
        self.assertTrue(server.probes()[0].endswith("@valid.test"))
        self.assertEqual(len(server.candidate_rcpts()), 10)
        # probe rejected -> domain recorded as non-catch-all
        self.assertIs(emailguess.get_cached_catchall("valid.test"), False)

    def test_catch_all_domain_is_never_valid(self):
        server = self.serve(rcpt_rule=lambda address: 250)
        self.point_at(["127.0.0.1"], server.port)

        _n, _d, _c, results = emailguess.process_target("Yotam Cohen", "catchall.test")
        self.assertEqual(set(results.values()), {"Catch-All"})
        self.assertNotIn("Valid", results.values())
        self.assertEqual(server.connections, 1)
        self.assertEqual(len(server.probes()), 1)
        self.assertEqual(server.candidate_rcpts(), [])          # no wasted candidate probes
        self.assertIs(emailguess.get_cached_catchall("catchall.test"), True)

        # cached catch-all: a second target on the same domain opens no connection at all
        _n, _d, _c, results2 = emailguess.process_target("Bob Jones", "catchall.test")
        self.assertEqual(set(results2.values()), {"Catch-All"})
        self.assertEqual(server.connections, 1)

    def test_greylisted_when_probe_rejected_and_candidates_4xx(self):
        server = self.serve(
            rcpt_rule=lambda address: 550 if address.startswith("verify-") else 451)
        self.point_at(["127.0.0.1"], server.port)

        _n, _d, _c, results = emailguess.process_target("Cara Diaz", "grey.test")
        self.assertEqual(set(results.values()), {"Greylisted"})
        self.assertIs(emailguess.get_cached_catchall("grey.test"), False)
        self.assertEqual(server.connections, 1)
        self.assertEqual(len(server.candidate_rcpts()), 10)

    def test_probe_4xx_makes_domain_inconclusive(self):
        server = self.serve(rcpt_rule=lambda address: 451)
        self.point_at(["127.0.0.1"], server.port)

        _n, _d, _c, results = emailguess.process_target("Cara Diaz", "inconclusive.test")
        self.assertEqual(set(results.values()), {"Unverified"})
        self.assertNotIn("Catch-All", results.values())
        self.assertEqual(len(server.probes()), 1)
        self.assertEqual(server.candidate_rcpts(), [])          # stopped after the probe
        self.assertIsNone(emailguess.get_cached_catchall("inconclusive.test"))

    def test_multi_mx_4xx_falls_back_to_next_mx(self):
        port = free_port()
        mx1 = MiniSmtpServer("127.0.0.1", port,
                             rcpt_rule=lambda a: 550 if a.startswith("verify-") else 451).start()
        mx2 = MiniSmtpServer("127.0.0.2", port,
                             rcpt_rule=lambda a: 550 if a.startswith("verify-") else 250).start()
        self.addCleanup(mx1.stop)
        self.addCleanup(mx2.stop)
        self.point_at(["127.0.0.1", "127.0.0.2"], port)

        _n, _d, _c, results = emailguess.process_target("Dana Fox", "failover.test")

        self.assertEqual(set(results.values()), {"Valid"})
        self.assertEqual(mx1.connections, 1)
        self.assertEqual(mx2.connections, 1)
        self.assertEqual(len(mx2.candidate_rcpts()), 10)        # retried on the second MX
        # catch-all status was settled by the first MX and reused, so no second probe
        self.assertEqual(len(mx1.probes()), 1)
        self.assertEqual(len(mx2.probes()), 0)

    def test_multi_mx_5xx_is_final_and_skips_next_mx(self):
        port = free_port()
        mx1 = MiniSmtpServer("127.0.0.1", port, rcpt_rule=lambda a: 550).start()
        mx2 = MiniSmtpServer("127.0.0.2", port, rcpt_rule=lambda a: 250).start()
        self.addCleanup(mx1.stop)
        self.addCleanup(mx2.stop)
        self.point_at(["127.0.0.1", "127.0.0.2"], port)

        _n, _d, _c, results = emailguess.process_target("Dana Fox", "reject.test")

        self.assertEqual(set(results.values()), {"Invalid Mailbox"})
        self.assertEqual(mx2.connections, 0)                    # permanent reject: no fallback

    def test_multi_mx_connection_failure_falls_back(self):
        port = free_port()
        healthy = MiniSmtpServer("127.0.0.1", port,
                                 rcpt_rule=lambda a: 550 if a.startswith("verify-") else 250).start()
        self.addCleanup(healthy.stop)
        self.point_at(["127.0.0.3", "127.0.0.1"], port)

        _n, _d, _c, results = emailguess.process_target("Dana Fox", "fallback.test")
        self.assertEqual(set(results.values()), {"Valid"})
        self.assertEqual(healthy.connections, 1)

    def test_connection_failed_when_nothing_listens(self):
        port = free_port()
        self.point_at(["127.0.0.3"], port, timeout=1, retries=0)

        _n, _d, _c, results = emailguess.process_target("Dana Fox", "dead.test")
        self.assertEqual(set(results.values()), {"Connection Failed"})

    def test_mail_from_rejected_is_transport_error(self):
        server = self.serve(mail_code=550, rcpt_rule=lambda a: 250)
        self.point_at(["127.0.0.1"], server.port)

        _n, _d, _c, results = emailguess.process_target("Dana Fox", "mailfrom.test")
        self.assertEqual(set(results.values()), {"Connection Failed"})
        self.assertEqual(server.rcpt_log, [])                   # never reached RCPT
        self.assertEqual(server.mail_count, 1)

    def test_helo_rejected_is_transport_error(self):
        server = self.serve(helo_code=550, rcpt_rule=lambda a: 250)
        self.point_at(["127.0.0.1"], server.port)

        _n, _d, _c, results = emailguess.process_target("Dana Fox", "helo.test")
        self.assertEqual(set(results.values()), {"Connection Failed"})
        self.assertEqual(server.mail_count, 0)

    def test_connection_error_is_retried_once(self):
        listener = DropListener().start()
        self.addCleanup(listener.stop)
        self.point_at(["127.0.0.1"], listener.port, timeout=1, retries=1)

        _n, _d, _c, results = emailguess.process_target("Dana Fox", "retry.test")
        self.assertEqual(set(results.values()), {"Connection Failed"})
        self.assertEqual(listener.accepts, 2)                   # retries=1 -> 2 attempts

    def test_421_closes_session_and_rest_becomes_connection_failed(self):
        server = self.serve(rcpt_rule=lambda a: 550 if a.startswith("verify-") else 421,
                            close_after_rcpt_code=421)
        self.point_at(["127.0.0.1"], server.port)

        results = emailguess.verify_batch_smtp(
            "closing.test", ["127.0.0.1"], ["a@closing.test", "b@closing.test", "c@closing.test"])
        self.assertEqual(results["a@closing.test"], "Greylisted")
        self.assertEqual(results["b@closing.test"], "Connection Failed")
        self.assertEqual(results["c@closing.test"], "Connection Failed")
        self.assertEqual(server.connections, 1)

    def test_mid_batch_disconnect_marks_remaining_connection_failed(self):
        server = self.serve(rcpt_rule=lambda a: 550,
                            drop_rule=lambda a: a.startswith("a@"))
        self.point_at(["127.0.0.1"], server.port)

        results = emailguess.verify_batch_smtp(
            "mid.test", ["127.0.0.1"], ["a@mid.test", "b@mid.test", "c@mid.test"])
        self.assertEqual(results["a@mid.test"], "Invalid Mailbox")
        self.assertEqual(results["b@mid.test"], "Connection Failed")
        self.assertEqual(results["c@mid.test"], "Connection Failed")


# =========================================================================== #
# 6. CLI behaviour, reporting, concurrency
# =========================================================================== #
class TestCli(LocalSmtpTestCase):
    def test_missing_argument(self):
        result = self.run_cli()
        self.assertEqual(result.returncode, 1)
        self.assertIn("Usage:", result.stderr)

    def test_extra_arguments(self):
        result = self.run_cli("a/b.com", "c/d.com")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Usage:", result.stderr)

    def test_no_such_flag_as_no_smtp(self):
        # there is no --no-smtp / dry-run switch: the token is just a malformed entry
        result = self.run_cli("--no-smtp")
        self.assertEqual(result.returncode, 1)
        self.assertIn("WARNING: skipping entry without '/'", result.stderr)
        self.assertIn("Usage:", result.stderr)

    def test_no_dry_run_or_mock_path_in_source(self):
        source = open(SCRIPT, encoding="utf-8").read().lower()
        for banned in ("--no-smtp", "no_smtp", "dry-run", "dry_run", "mock", "fake_smtp",
                       "skip_verification"):
            self.assertNotIn(banned, source, f"{banned!r} must not exist in emailguess.py")

    def test_smoke_invalid_domain_no_network_verdict(self):
        start = time.time()
        result = self.run_cli("Test User/invalid..domain")
        elapsed = time.time() - start
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(">>> Test User | invalid..domain", result.stdout)
        self.assertIn("Invalid Domain", result.stdout)
        self.assertNotIn("[Valid]", result.stdout)
        self.assertNotIn("OK [", result.stdout)
        self.assertIn("SUCCESS: 0 valid email(s)", result.stdout)
        self.assertEqual(result.stdout.count("FINAL SUMMARY"), 1)
        self.assertLess(elapsed, 20)

    def test_malformed_entry_skipped_others_processed(self):
        result = self.run_cli("Test User/example.com, junk, morejunk")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("WARNING: skipping entry without '/'", result.stderr)
        self.assertIn(">>> Test User | example.com", result.stdout)
        self.assertEqual(result.stdout.count("FINAL SUMMARY"), 1)

    def test_no_usable_entries(self):
        result = self.run_cli(" , ")
        self.assertEqual(result.returncode, 1)
        self.assertIn("no usable", result.stderr)

    def test_output_format_single_target(self):
        codes = {"alice@fmt.test": 250, "asmith@fmt.test": 550}
        server = self.serve(rcpt_rule=lambda a: codes.get(a, 550))
        self.point_at(["127.0.0.1"], server.port)

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = emailguess.main(["Alice Smith/fmt.test"])
        self.assertEqual(code, 0)
        out = stdout.getvalue()

        lines = out.splitlines()
        block = lines[:lines.index("-" * 50)]
        self.assertEqual(block, [">>> Alice Smith | fmt.test"])
        self.assertEqual(lines[lines.index("-" * 50) + 1], "OK [Valid] alice@fmt.test")
        self.assertIn("NO [Invalid Mailbox] alice.smith@fmt.test", lines)
        self.assertIn("NO [Invalid Mailbox] as@fmt.test", lines)
        self.assertIn("SUCCESS: 1 valid email(s)", lines)
        self.assertIn("=" * 60, lines)
        self.assertEqual(out.count("FINAL SUMMARY"), 1)
        # candidate order preserved
        order = [line.split("] ", 1)[1] for line in lines
                 if line.startswith(("OK [", "NO ["))]
        self.assertEqual(order, emailguess.generate_possible_emails("Alice Smith", "fmt.test"))
        # final summary lists the verified address under VALID only
        self.assertIn("  [Alice Smith @ fmt.test] -> alice@fmt.test", out)
        self.assertIn("VALID (1):", out)
        self.assertIn("UNVERIFIED / INCONCLUSIVE", out)

    def test_inconclusive_results_never_in_valid_section(self):
        server = self.serve(rcpt_rule=lambda a: 250)          # catch-all domain
        self.point_at(["127.0.0.1"], server.port)
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            emailguess.main(["Yotam Cohen/ca.test"])
        out = stdout.getvalue()
        self.assertIn("VALID (0):", out)
        self.assertIn("(none)", out)
        valid_section = out.split("UNVERIFIED / INCONCLUSIVE")[0]
        self.assertNotIn("-> ", valid_section)
        self.assertIn("(Catch-All)", out)

    def test_targets_run_concurrently_fast_finishes_first(self):
        port = free_port()
        slow = MiniSmtpServer("127.0.0.1", port, delay=0.05,
                              rcpt_rule=lambda a: 550 if a.startswith("verify-") else 250).start()
        fast = MiniSmtpServer("127.0.0.2", port,
                              rcpt_rule=lambda a: 550 if a.startswith("verify-") else 250).start()
        self.addCleanup(slow.stop)
        self.addCleanup(fast.stop)
        self.point_at({"slow.test": ["127.0.0.1"], "fast.test": ["127.0.0.2"]}, port)

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            emailguess.main(["Slow Person/slow.test, Fast Person/fast.test"])
        out = stdout.getvalue()
        self.assertEqual(out.count("FINAL SUMMARY"), 1)
        self.assertLess(out.index(">>> Fast Person | fast.test"),
                        out.index(">>> Slow Person | slow.test"))
        # summary still follows input order, not completion order
        self.assertLess(out.index("[Slow Person @ slow.test]"),
                        out.index("[Fast Person @ fast.test]"))

    def test_per_mx_semaphore_caps_concurrent_connections(self):
        port = free_port()
        server = MiniSmtpServer("127.0.0.1", port, delay=0.01,
                                rcpt_rule=lambda a: 550 if a.startswith("verify-") else 550).start()
        self.addCleanup(server.stop)
        self.point_at(["127.0.0.1"], port)
        entries = [(f"Person{i} Test", "cap.test") for i in range(6)]

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            emailguess.run(entries)

        self.assertEqual(server.connections, 6)
        self.assertLessEqual(server.peak_connections, emailguess.MAX_CONNECTIONS_PER_MX)
        self.assertEqual(emailguess.MAX_CONNECTIONS_PER_MX, 2)

    def test_shared_domain_cache_across_targets(self):
        server = self.serve(rcpt_rule=lambda a: 550 if a.startswith("verify-") else 250)
        self.point_at(["127.0.0.1"], server.port)

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            emailguess.run([("Alice Smith", "shared.test"), ("Bob Jones", "shared.test")])

        self.assertEqual(len(server.probes()), 1)               # catch-all probe once per domain
        self.assertEqual(server.connections, 2)                 # one session per target
        self.assertEqual(len(server.candidate_rcpts()), 20)
        self.assertEqual(stdout.getvalue().count("FINAL SUMMARY"), 1)

    def test_concurrent_targets_on_catch_all_domain_probe_once(self):
        server = self.serve(rcpt_rule=lambda a: 250)
        self.point_at(["127.0.0.1"], server.port)

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            emailguess.run([(f"Person{i} Test", "ca-multi.test") for i in range(4)])

        out = stdout.getvalue()
        self.assertEqual(len(server.probes()), 1)      # one probe despite four parallel targets
        self.assertEqual(server.connections, 1)        # cached catch-all: no extra sessions
        self.assertEqual(out.count("VALID (0)"), 1)
        self.assertEqual(out.count("(Catch-All)"), 40)  # 4 targets x 10 candidates


# =========================================================================== #
# 7. Transport diagnostics (port-25 egress block reporting)
# =========================================================================== #
class TestTransportDiagnosis(LocalSmtpTestCase):
    def setUp(self):
        super().setUp()
        emailguess._egress_cache.clear()
        emailguess._mx_failures.clear()
        self._canary = (emailguess.EGRESS_CANARY_HOST,
                        emailguess.EGRESS_CANARY_PORT,
                        emailguess.EGRESS_CANARY_TIMEOUT)

    def tearDown(self):
        (emailguess.EGRESS_CANARY_HOST,
         emailguess.EGRESS_CANARY_PORT,
         emailguess.EGRESS_CANARY_TIMEOUT) = self._canary
        emailguess._egress_cache.clear()
        emailguess._mx_failures.clear()
        super().tearDown()

    def _use_canary(self, host, port, timeout=1):
        emailguess.EGRESS_CANARY_HOST = host
        emailguess.EGRESS_CANARY_PORT = port
        emailguess.EGRESS_CANARY_TIMEOUT = timeout

    def test_check_egress_reachable_and_unreachable(self):
        server = self.serve(rcpt_rule=lambda a: 250)
        ok, detail = emailguess.check_egress(host="127.0.0.1", port=server.port, timeout=2)
        self.assertTrue(ok)
        self.assertIn("reachable", detail)

        closed = free_port()
        ok, detail = emailguess.check_egress(host="127.0.0.1", port=closed, timeout=1)
        self.assertFalse(ok)
        self.assertIn("failed", detail)

    def test_blocked_egress_is_explained_without_inventing_verdicts(self):
        closed = free_port()
        self.point_at(["127.0.0.3"], closed, timeout=1, retries=0)   # MX unreachable
        self._use_canary("127.0.0.1", closed)

        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = emailguess.main(["Yotam Cohen/joindaisy.test"])
        self.assertEqual(code, 0)

        stdout, stderr = out.getvalue(), err.getvalue()
        self.assertIn("Connection Failed", stdout)
        self.assertNotIn("OK [", stdout)                    # nothing promoted to Valid
        self.assertIn("VALID (0):", stdout)
        self.assertIn("SMTP TRANSPORT DIAGNOSIS", stderr)
        self.assertIn("Egress canary FAILED", stderr)
        self.assertIn("blocking", stderr)
        self.assertIn("joindaisy.test", stderr)
        self.assertIn("127.0.0.3", stderr)

    def test_working_egress_blames_the_mx_not_the_network(self):
        canary_server = self.serve(rcpt_rule=lambda a: 250)
        self._use_canary("127.0.0.1", canary_server.port)
        closed = free_port()
        self.point_at(["127.0.0.3"], closed, timeout=1, retries=0)

        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            emailguess.main(["Yotam Cohen/joindaisy.test"])
        stderr = err.getvalue()
        self.assertIn("Egress canary OK", stderr)
        self.assertNotIn("blocking", stderr)
        self.assertIn("did not answer", stderr)

    def test_no_diagnosis_when_there_is_no_transport_failure(self):
        server = self.serve(rcpt_rule=lambda a: 250)
        self.point_at(["127.0.0.1"], server.port)
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            emailguess.main(["Yotam Cohen/ok.test"])
        self.assertNotIn("SMTP TRANSPORT DIAGNOSIS", err.getvalue())

    def test_helo_ignores_placeholder_fqdns(self):
        original = emailguess.socket.getfqdn
        try:
            emailguess.socket.getfqdn = lambda *a, **k: "HASAN.localdomain"
            self.assertEqual(emailguess._default_helo_hostname(),
                             emailguess.FALLBACK_HELO_HOSTNAME)
            emailguess.socket.getfqdn = lambda *a, **k: "localhost"
            self.assertEqual(emailguess._default_helo_hostname(),
                             emailguess.FALLBACK_HELO_HOSTNAME)
            emailguess.socket.getfqdn = lambda *a, **k: "mail.acme-example.com"
            self.assertEqual(emailguess._default_helo_hostname(), "mail.acme-example.com")
        finally:
            emailguess.socket.getfqdn = original


class TestEgressTool(LocalSmtpTestCase):
    @classmethod
    def setUpClass(cls):
        tools_dir = os.path.join(ROOT, "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        import check_egress as tool
        cls.tool = tool

    def setUp(self):
        super().setUp()
        self._tool_ports = self.tool.REFERENCE_PORTS
        self.tool.REFERENCE_PORTS = ()          # keep the test fast
        self._canary = (emailguess.EGRESS_CANARY_HOST,
                        emailguess.EGRESS_CANARY_PORT,
                        emailguess.EGRESS_CANARY_TIMEOUT)
        emailguess._egress_cache.clear()

    def tearDown(self):
        self.tool.REFERENCE_PORTS = self._tool_ports
        (emailguess.EGRESS_CANARY_HOST,
         emailguess.EGRESS_CANARY_PORT,
         emailguess.EGRESS_CANARY_TIMEOUT) = self._canary
        emailguess._egress_cache.clear()
        super().tearDown()

    def test_reports_working_egress_and_session(self):
        server = self.serve(rcpt_rule=lambda a: 550 if a.startswith("verify-") else 250)
        self.point_at(["127.0.0.1"], server.port)
        emailguess.EGRESS_CANARY_HOST = "127.0.0.1"
        emailguess.EGRESS_CANARY_PORT = server.port

        out = io.StringIO()
        with redirect_stdout(out):
            code = self.tool.check("joindaisy.test")
        text = out.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("SMTP session -> OK", text)
        self.assertIn("VERDICT: SMTP egress works", text)
        self.assertEqual(server.rcpt_log, [])       # diagnostic never sends RCPT

    def test_reports_blocked_egress(self):
        closed = free_port()
        self.point_at(["127.0.0.3"], closed, timeout=1, retries=0)
        emailguess.EGRESS_CANARY_HOST = "127.0.0.1"
        emailguess.EGRESS_CANARY_PORT = closed

        out = io.StringIO()
        with redirect_stdout(out):
            code = self.tool.check("joindaisy.test")
        text = out.getvalue()
        self.assertEqual(code, 2)
        self.assertIn("TCP -> FAIL", text)
        self.assertIn("VERDICT: outbound TCP/25 is blocked", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
