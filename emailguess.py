#!/usr/bin/env python3
"""
emailguess - guess and SMTP-verify professional email addresses.

Usage:
    python emailguess.py "Yotam Cohen/joindaisy.com, Elon Musk/spacex.com"

Pipeline per target:
    1. generate_possible_emails()  -> 10 candidate patterns (lowercased, order preserved)
    2. EMAIL_REGEX syntax filter   -> syntactically invalid candidates never touch the network
    3. resolve_mx()                -> DNS MX lookup, thread-safe cache (negatives cached too)
    4. verify_batch_smtp()         -> ONE SMTP session per MX: EHLO/HELO + MAIL FROM once,
                                      catch-all probe once per domain, then batched RCPT TO
                                      for every pending candidate; multi-MX fallback
    5. per-target report + FINAL SUMMARY with only SMTP-verified results

Verification is mandatory.  Nothing is reported as "Valid" unless an SMTP server answered
RCPT TO with 250 / 251 / 252 for that exact address on a non-catch-all domain.  There is no
flag, mode or option that skips SMTP: syntax and DNS checks are pre-filters, never verdicts.
"""

from __future__ import annotations

import random
import re
import smtplib
import socket
import sys
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed

import dns.exception
import dns.resolver

# --------------------------------------------------------------------------- #
# Tunables (module level so callers/tests can adjust them before a run)
# --------------------------------------------------------------------------- #
EMAIL_REGEX = re.compile(r'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$')

MAIL_FROM = "test@example.com"   # envelope sender for every probe session
SMTP_PORT = 25                   # MX port
SMTP_TIMEOUT = 5                 # seconds per socket operation
SMTP_RETRIES = 1                 # extra attempts, connection errors only
SMTP_RETRY_BACKOFF = 0.3         # seconds between connection attempts

MAX_WORKERS = 10                 # concurrent targets
MAX_CONNECTIONS_PER_MX = 2       # concurrent SMTP connections per MX host

ACCEPTED_CODES = (250, 251, 252)
REJECTED_CODES = (550, 551, 552, 553, 554)
TEMP_CODE_RANGE = (450, 459)     # inclusive; anything else is "unknown" -> Unverified

# Fallback HELO name when the local FQDN is unusable (bare hostname, localhost, loopback,
# mDNS/placeholder zones).  Reassign HELO_HOSTNAME before a run to use a real FQDN of your own.
FALLBACK_HELO_HOSTNAME = "mail.example.com"
UNUSABLE_HELO_SUFFIXES = (".localdomain", ".local", ".localhost", ".internal")


def _default_helo_hostname() -> str:
    """Realistic HELO/EHLO name: the local FQDN, or a sane constant if that is unusable."""
    try:
        fqdn = socket.getfqdn()
    except OSError:
        fqdn = ""
    fqdn = (fqdn or "").strip().rstrip(".")
    if (
        fqdn
        and "." in fqdn
        and fqdn.lower() not in ("localhost", "localhost.localdomain")
        and not fqdn.startswith("127.")
        and not fqdn.lower().endswith(UNUSABLE_HELO_SUFFIXES)
    ):
        return fqdn
    return FALLBACK_HELO_HOSTNAME


# HELO/EHLO identity.  Never "localhost" and never empty: many servers reject that.  Importers
# may reassign this before calling run()/main() to use a different identity.
HELO_HOSTNAME = _default_helo_hostname()

# Diagnostic canary: a TCP connect to a well-known public MX on port 25 tells us whether this
# host has SMTP egress at all.  It is only used to EXPLAIN transport failures, never as a verdict.
EGRESS_CANARY_HOST = "gmail-smtp-in.l.google.com"
EGRESS_CANARY_PORT = 25
EGRESS_CANARY_TIMEOUT = 3

# --------------------------------------------------------------------------- #
# Status taxonomy - every candidate ends in exactly one of these
# --------------------------------------------------------------------------- #
STATUS_VALID = "Valid"                          # RCPT 250/251/252, domain not catch-all
STATUS_INVALID = "Invalid"                      # syntax failure
STATUS_INVALID_DOMAIN = "Invalid Domain"        # no MX records
STATUS_INVALID_MAILBOX = "Invalid Mailbox"      # RCPT 5xx (permanent reject)
STATUS_CATCH_ALL = "Catch-All"                  # domain accepts random addresses
STATUS_GREYLISTED = "Greylisted"                # every MX answered 4xx for that address
STATUS_CONNECTION_FAILED = "Connection Failed"  # no SMTP session could be established
STATUS_UNVERIFIED = "Unverified"                # inconclusive for any other reason

INCONCLUSIVE_STATUSES = (
    STATUS_CATCH_ALL,
    STATUS_GREYLISTED,
    STATUS_UNVERIFIED,
    STATUS_CONNECTION_FAILED,
)

# --------------------------------------------------------------------------- #
# Thread-safe caches
# --------------------------------------------------------------------------- #
_mx_cache: dict[str, list[str]] = {}        # domain -> MX hostnames sorted by preference
_catchall_cache: dict[str, bool] = {}       # domain -> True (catch-all) / False (not)
_cache_lock = threading.Lock()              # guards BOTH caches on read and write

_mx_semaphores: dict[str, threading.Semaphore] = {}   # mx host -> semaphore
_domain_probe_locks: dict[str, threading.Lock] = {}   # domain -> catch-all probe lock
_sem_lock = threading.Lock()

# Diagnostics (never verdicts): why transport failed, per domain/MX, and the egress canary.
_mx_failures: dict[str, dict[str, str]] = {}        # domain -> {mx host: error text}
_egress_cache: dict[str, tuple[bool, str]] = {}      # "host:port" -> (reachable, detail)

_print_lock = threading.Lock()              # keeps target reports from interleaving


# =========================================================================== #
# 1. Candidate generation
# =========================================================================== #
def generate_possible_emails(name: str, domain: str) -> list[str]:
    """Return the candidate addresses for one name/domain pair, lowercased, in order.

    Two or more name tokens -> the 10 documented patterns.  A single token -> only
    "<first>@domain".  Duplicates (possible for one-letter names) are dropped while the
    original order is preserved.
    """
    domain = (domain or "").strip().lower().rstrip(".")
    tokens = [token for token in (name or "").strip().lower().split() if token]
    if not tokens:
        return []

    first = tokens[0]
    last = tokens[-1]

    if len(tokens) == 1:
        patterns = [f"{first}@{domain}"]
    else:
        patterns = [
            f"{first}@{domain}",
            f"{first}.{last}@{domain}",
            f"{first[0]}{last}@{domain}",
            f"{first}_{last}@{domain}",
            f"{first[0]}.{last}@{domain}",
            f"{first}{last}@{domain}",
            f"{first[0]}{last[0]}@{domain}",
            f"{first}{last[0]}@{domain}",
            f"{first[0]}_{last}@{domain}",
            f"{first}.{last[0]}@{domain}",
        ]

    seen: set[str] = set()
    ordered: list[str] = []
    for candidate in patterns:
        if candidate not in seen:
            seen.add(candidate)
            ordered.append(candidate)
    return ordered


# =========================================================================== #
# 2. Syntax pre-filter (never produces "Valid")
# =========================================================================== #
def is_valid_syntax(email: str) -> bool:
    """True if the address matches EMAIL_REGEX.  Pure local check - no network."""
    return EMAIL_REGEX.match(email) is not None


# =========================================================================== #
# 3. MX resolution (cached, thread-safe)
# =========================================================================== #
def resolve_mx(domain: str) -> list[str]:
    """Resolve and return MX hostnames sorted by preference, or [] when none exist.

    Positive and negative results are both cached.  The lock is held for the cache read
    and for the cache write, never while the DNS query is in flight.
    """
    domain = (domain or "").strip().lower().rstrip(".")
    with _cache_lock:
        if domain in _mx_cache:
            return list(_mx_cache[domain])

    hosts: list[str] = []
    try:
        answers = dns.resolver.resolve(domain, "MX", lifetime=5)
        records: list[tuple[int, str]] = []
        for record in answers:
            exchange = str(record.exchange).strip().rstrip(".").lower()
            if not exchange:          # RFC 7505 null MX: the domain accepts no mail
                continue
            records.append((int(record.preference), exchange))
        records.sort(key=lambda item: (item[0], item[1]))
        hosts = [exchange for _, exchange in records]
    except dns.exception.DNSException:
        # NoAnswer / NXDOMAIN / NoNameservers / Timeout / malformed name -> negative cache
        hosts = []

    with _cache_lock:
        _mx_cache[domain] = hosts
    return list(hosts)


def get_cached_catchall(domain: str):
    """Domain catch-all status: True / False / None (never probed successfully)."""
    with _cache_lock:
        return _catchall_cache.get(domain)


def set_cached_catchall(domain: str, value: bool) -> None:
    """Record a definitive catch-all verdict for a domain."""
    with _cache_lock:
        _catchall_cache[domain] = bool(value)


def _mx_semaphore(mx_host: str) -> threading.Semaphore:
    """Per-MX semaphore so one MX never sees more than MAX_CONNECTIONS_PER_MX sessions."""
    with _sem_lock:
        semaphore = _mx_semaphores.get(mx_host)
        if semaphore is None:
            semaphore = threading.Semaphore(MAX_CONNECTIONS_PER_MX)
            _mx_semaphores[mx_host] = semaphore
        return semaphore


def _domain_probe_lock(domain: str) -> threading.Lock:
    """Per-domain lock that serializes the catch-all probe (one probe per domain)."""
    with _sem_lock:
        lock = _domain_probe_locks.get(domain)
        if lock is None:
            lock = threading.Lock()
            _domain_probe_locks[domain] = lock
        return lock


# =========================================================================== #
# 4. SMTP response taxonomy
# =========================================================================== #
def classify_rcpt_code(code: int) -> str:
    """Classify an SMTP reply code: accepted | rejected | temporary | unknown."""
    if code in ACCEPTED_CODES:
        return "accepted"
    if code in REJECTED_CODES:
        return "rejected"
    if TEMP_CODE_RANGE[0] <= code <= TEMP_CODE_RANGE[1]:
        return "temporary"
    return "unknown"


def _as_text(value) -> str:
    """Decode an smtplib reply payload for messages and diagnostics."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def _close_session(session) -> None:
    """QUIT politely, fall back to a hard close.  Never raises."""
    if session is None:
        return
    try:
        session.quit()
    except Exception:
        try:
            session.close()
        except Exception:
            pass


# =========================================================================== #
# 5. SMTP session + batched verification
# =========================================================================== #
def _open_session(mx_host: str, port=None, timeout=None, retries=None):
    """Open one SMTP session to mx_host and reach the MAIL FROM state.

    Returns (session, None) on success or (None, error_text) when the session could not
    be used.  Connection errors are retried `retries` times with SMTP_RETRY_BACKOFF pause;
    a rejected EHLO/HELO or MAIL FROM is a transport error, never a mailbox verdict, and is
    not retried - the caller simply moves on to the next MX.
    """
    port = SMTP_PORT if port is None else port
    timeout = SMTP_TIMEOUT if timeout is None else timeout
    retries = SMTP_RETRIES if retries is None else retries
    attempts = max(1, int(retries) + 1)
    last_error = "no attempt made"

    for attempt in range(attempts):
        session = None
        try:
            session = smtplib.SMTP(local_hostname=HELO_HOSTNAME, timeout=timeout)
            session.connect(mx_host, port)
            session.ehlo_or_helo_if_needed()
            code, resp = session.mail(MAIL_FROM)
            if code not in (250, 251):
                _close_session(session)
                return None, f"MAIL FROM rejected: {code} {_as_text(resp)}"
            return session, None
        except smtplib.SMTPHeloError as exc:
            _close_session(session)
            return None, f"HELO/EHLO rejected: {exc.smtp_code} {_as_text(exc.smtp_error)}"
        except (smtplib.SMTPConnectError, smtplib.SMTPServerDisconnected,
                smtplib.SMTPResponseException) as exc:
            last_error = f"connection error: {type(exc).__name__}: {exc}"
        except (OSError, socket.timeout) as exc:
            last_error = f"connection error: {type(exc).__name__}: {exc}"
        except smtplib.SMTPException as exc:
            last_error = f"SMTP error: {type(exc).__name__}: {exc}"
        _close_session(session)
        if attempt + 1 < attempts:
            time.sleep(SMTP_RETRY_BACKOFF)

    return None, last_error


def _safe_rcpt(session, address: str):
    """Send RCPT TO for one address.  Returns (code, message); code None = connection dead."""
    try:
        code, resp = session.rcpt(address)
        return code, _as_text(resp)
    except smtplib.SMTPResponseException as exc:
        # The server answered, just not with a plain reply line.
        return exc.smtp_code, _as_text(exc.smtp_error)
    except (smtplib.SMTPServerDisconnected, smtplib.SMTPException,
            OSError, socket.timeout) as exc:
        return None, f"{type(exc).__name__}: {exc}"


def _catchall_probe_address(domain: str) -> str:
    """Random address that cannot exist: verify-<12 hex chars>@domain."""
    return f"verify-{random.getrandbits(48):012x}@{domain}"


def verify_batch_smtp(domain: str, mx_hosts: list[str], candidates: list[str],
                      timeout=None, retries=None, port=None) -> dict[str, str]:
    """Verify candidates for ONE domain by real SMTP RCPT TO probing.

    One TCP connection per MX: EHLO/HELO once, MAIL FROM once, the catch-all probe once per
    domain, then RCPT TO for every still-pending candidate on that same connection.

    Outcomes:
      * 250/251/252 on a candidate           -> "Valid"
      * 550/551/552/553/554 on a candidate   -> "Invalid Mailbox" (final, no next MX)
      * 450-459 on a candidate               -> retry on the next MX; "Greylisted" only if
                                                every MX answered 4xx for that address
                                                (421 also closes that session)
      * catch-all probe accepted             -> whole domain cached as catch-all, every
                                                candidate "Catch-All", no further probes
      * catch-all probe 4xx / unknown        -> domain inconclusive -> "Unverified"
      * connect/EHLO/MAIL FROM failure       -> transport error: try the next MX
    """
    results: dict[str, str] = {}
    if not candidates:
        return results
    if not mx_hosts:
        return {email: STATUS_INVALID_DOMAIN for email in candidates}

    catchall_state = get_cached_catchall(domain)      # True / False / None
    if catchall_state is True:
        # A catch-all domain cannot be verified by SMTP: every RCPT would be accepted.
        return {email: STATUS_CATCH_ALL for email in candidates}

    pending = list(candidates)
    inconclusive: dict[str, set[str]] = {email: set() for email in candidates}

    # Exactly one catch-all probe per domain, even when several targets for the same domain
    # run concurrently: while the status is unknown the probe is serialized behind a
    # per-domain lock and the cache is re-checked while holding it.
    probe_lock = None
    if catchall_state is None:
        probe_lock = _domain_probe_lock(domain)
        probe_lock.acquire()
        catchall_state = get_cached_catchall(domain)
        if catchall_state is True:
            probe_lock.release()
            return {email: STATUS_CATCH_ALL for email in pending}

    def release_probe_lock() -> None:
        nonlocal probe_lock
        if probe_lock is not None:
            probe_lock.release()
            probe_lock = None

    try:
        for mx_host in mx_hosts:
            if not pending:
                break

            with _mx_semaphore(mx_host):
                session, _error = _open_session(mx_host, port=port, timeout=timeout,
                                                retries=retries)
                if session is None:
                    # Transport failure: not a mailbox verdict for anybody, try the next MX.
                    # Keep the reason for the diagnostic report at the end of the run.
                    with _cache_lock:
                        _mx_failures.setdefault(domain, {})[mx_host] = _error or "connect failed"
                    for email in pending:
                        inconclusive[email].add("connfail")
                    continue

                try:
                    # ---- catch-all probe: once per domain, one RCPT on this connection ----
                    if catchall_state is None:
                        probe_code, _probe_msg = _safe_rcpt(session,
                                                            _catchall_probe_address(domain))
                        if probe_code is None:
                            for email in pending:
                                inconclusive[email].add("connfail")
                            continue

                        probe_kind = classify_rcpt_code(probe_code)
                        if probe_kind == "accepted":
                            set_cached_catchall(domain, True)
                            release_probe_lock()
                            for email in pending:
                                results[email] = STATUS_CATCH_ALL
                            pending = []
                            break
                        if probe_kind == "rejected":
                            set_cached_catchall(domain, False)
                            catchall_state = False
                            release_probe_lock()
                        else:
                            # 4xx (greylisting / rate limit) or an unexpected probe reply: the
                            # domain cannot be classified, so no candidate may be reported
                            # Valid and none may be called Catch-All either.  Nothing is
                            # cached, so a later target may probe again.
                            for email in pending:
                                results[email] = STATUS_UNVERIFIED
                            release_probe_lock()
                            pending = []
                            break

                    # ---- batched RCPT probing on the SAME connection ----
                    still_pending: list[str] = []
                    probed_here: set[str] = set()
                    connection_dead = False

                    for email in pending:
                        if connection_dead:
                            still_pending.append(email)
                            continue

                        code, _msg = _safe_rcpt(session, email)
                        probed_here.add(email)

                        if code is None:
                            connection_dead = True
                            inconclusive[email].add("connfail")
                            still_pending.append(email)
                            continue

                        if code == 421:
                            # 4xx but outside 450-459: the server is closing the channel.
                            # Retryable, so keep the address pending for the next MX, and
                            # stop using this session.
                            inconclusive[email].add("temporary")
                            still_pending.append(email)
                            connection_dead = True
                            continue

                        kind = classify_rcpt_code(code)
                        if kind == "accepted":
                            # The only path to "Valid".  Domain is known not to be catch-all.
                            results[email] = STATUS_VALID
                        elif kind == "rejected":
                            # Permanent: final for this address, never retried on another MX.
                            results[email] = STATUS_INVALID_MAILBOX
                        elif kind == "temporary":
                            inconclusive[email].add("temporary")
                            still_pending.append(email)
                        else:
                            inconclusive[email].add("unknown")
                            still_pending.append(email)

                    # Candidates never reached on this MX (connection died mid-batch) are
                    # transport failures for this MX only; they stay pending for the next one.
                    for email in still_pending:
                        if email not in probed_here:
                            inconclusive[email].add("connfail")

                    pending = still_pending
                finally:
                    _close_session(session)
    finally:
        release_probe_lock()

    for email in pending:
        seen = inconclusive[email]
        if seen == {"temporary"}:
            results[email] = STATUS_GREYLISTED
        elif seen == {"connfail"}:
            results[email] = STATUS_CONNECTION_FAILED
        else:
            results[email] = STATUS_UNVERIFIED

    return results


# =========================================================================== #
# 6. Per-target pipeline
# =========================================================================== #
def process_target(name: str, domain: str, timeout=None, retries=None, port=None):
    """Run the full pipeline for one target.

    Returns (name, domain, candidates, results) where candidates keeps generation order
    and results maps every candidate to exactly one status.
    """
    candidates = generate_possible_emails(name, domain)
    results: dict[str, str] = {}
    valid_syntax: list[str] = []

    for email in candidates:
        if is_valid_syntax(email):
            valid_syntax.append(email)
        else:
            results[email] = STATUS_INVALID        # no DNS, no SMTP

    if valid_syntax:
        mx_hosts = resolve_mx(domain)
        if not mx_hosts:
            for email in valid_syntax:
                results[email] = STATUS_INVALID_DOMAIN
        else:
            results.update(
                verify_batch_smtp(domain, mx_hosts, valid_syntax,
                                  timeout=timeout, retries=retries, port=port)
            )

    ordered = {email: results.get(email, STATUS_UNVERIFIED) for email in candidates}
    return name, domain, candidates, ordered


# =========================================================================== #
# 7. Reporting
# =========================================================================== #
def format_target_report(name: str, domain: str, candidates: list[str],
                         results: dict[str, str]) -> str:
    """Render one target block, preserving candidate order."""
    lines = [f">>> {name} | {domain}", "-" * 50]
    valid_count = 0
    for email in candidates:
        status = results.get(email, STATUS_UNVERIFIED)
        if status == STATUS_VALID:
            valid_count += 1
            lines.append(f"OK [{status}] {email}")
        else:
            lines.append(f"NO [{status}] {email}")
    lines.append(f"SUCCESS: {valid_count} valid email(s)")
    lines.append("=" * 60)
    return "\n".join(lines)


def print_report(report: str) -> None:
    """Print a whole target block atomically so concurrent targets never interleave."""
    with _print_lock:
        print(report, flush=True)


def print_final_summary(rows: list[tuple[str, str, str, str]]) -> None:
    """Print the FINAL SUMMARY: verified addresses first, inconclusive results apart."""
    valid = [row for row in rows if row[3] == STATUS_VALID]
    inconclusive = [row for row in rows if row[3] in INCONCLUSIVE_STATUSES]

    lines = ["=" * 60, "FINAL SUMMARY", "=" * 60]
    lines.append(f"VALID ({len(valid)}):")
    if valid:
        for name, domain, email, _status in valid:
            lines.append(f"  [{name} @ {domain}] -> {email}")
    else:
        lines.append("  (none)")

    lines.append(f"UNVERIFIED / INCONCLUSIVE ({len(inconclusive)}):")
    if inconclusive:
        for name, domain, email, status in inconclusive:
            lines.append(f"  [{name} @ {domain}] -> {email} ({status})")
    else:
        lines.append("  (none)")

    with _print_lock:
        print("\n".join(lines), flush=True)


# =========================================================================== #
# 8. Transport diagnostics (explains failures; never changes a verdict)
# =========================================================================== #
def check_egress(host=None, port=None, timeout=None) -> tuple[bool, str]:
    """TCP-connect to a well-known MX to test whether this host has SMTP egress at all.

    Returns (reachable, detail).  Diagnostic only: this result never marks a candidate Valid,
    Invalid or anything else, and it never replaces a real RCPT TO exchange.  Cached per process.
    """
    host = EGRESS_CANARY_HOST if host is None else host
    port = EGRESS_CANARY_PORT if port is None else port
    timeout = EGRESS_CANARY_TIMEOUT if timeout is None else timeout
    key = f"{host}:{port}"
    with _cache_lock:
        if key in _egress_cache:
            return _egress_cache[key]

    started = time.time()
    try:
        connection = socket.create_connection((host, port), timeout=timeout)
        connection.close()
        result = (True, f"TCP {host}:{port} reachable in {time.time() - started:.1f}s")
    except OSError as exc:
        result = (False, f"TCP {host}:{port} failed: {type(exc).__name__}: {exc}")
    with _cache_lock:
        _egress_cache[key] = result
    return result


def report_transport_diagnosis(rows) -> None:
    """Explain on stderr why candidates ended as Connection Failed.  Verdicts are unchanged.

    Separates two very different situations: "this network blocks outbound TCP/25" (nothing can
    be verified here, run elsewhere) from "this domain's MX hosts did not answer" (retry later).
    """
    failed = [row for row in rows if row[3] == STATUS_CONNECTION_FAILED]
    if not failed:
        return

    domains = sorted({row[1] for row in failed})
    with _cache_lock:
        failures = {domain: dict(_mx_failures.get(domain, {})) for domain in domains}

    lines = ["", "SMTP TRANSPORT DIAGNOSIS (stderr only - the verdicts above are unchanged):"]
    for domain in domains:
        lines.append(f"  {domain}: no SMTP session could be opened to any MX host")
        for mx_host, error in failures.get(domain, {}).items():
            lines.append(f"    - {mx_host}: {error}")

    reachable, detail = check_egress()
    if reachable:
        lines.append(f"  Egress canary OK: {detail}")
        lines.append("  -> SMTP egress works, but this domain's MX hosts did not answer (server down,")
        lines.append("     geo-blocked, or silently dropping this IP). Retry later or from another host.")
    else:
        lines.append(f"  Egress canary FAILED: {detail}")
        lines.append("  -> This host cannot open TCP/25 to any mail server, so the network is blocking")
        lines.append("     SMTP egress. No SMTP verification is possible here: the candidates above are")
        lines.append("     'Connection Failed', which does NOT mean the addresses are bad.")
        lines.append("  -> Fix: run emailguess from a host/network that allows outbound TCP/25 (a VPS,")
        lines.append("     or ask the provider to unblock port 25), then re-run the same command.")
    with _print_lock:
        print("\n".join(lines), file=sys.stderr, flush=True)


# =========================================================================== #
# 9. CLI
# =========================================================================== #
USAGE = 'Usage: python emailguess.py "<name>/<domain>, <name>/<domain>, ..."'


def parse_entries(raw: str) -> list[tuple[str, str]]:
    """Parse the comma-separated "<name>/<domain>" list, skipping bad entries with a warning."""
    entries: list[tuple[str, str]] = []
    for chunk in raw.split(","):
        item = chunk.strip()
        if not item:
            print(f"WARNING: skipping empty entry in {raw!r}", file=sys.stderr)
            continue
        if "/" not in item:
            print(f"WARNING: skipping entry without '/': {item!r} "
                  f"(expected '<name>/<domain>')", file=sys.stderr)
            continue
        name, _, domain = item.rpartition("/")
        name = name.strip()
        domain = domain.strip().lower().lstrip("@").rstrip(".")
        if not name or not domain:
            print(f"WARNING: skipping incomplete entry: {item!r} "
                  f"(expected '<name>/<domain>')", file=sys.stderr)
            continue
        entries.append((name, domain))
    return entries


def run(entries: list[tuple[str, str]]) -> list[tuple[str, str, str, str]]:
    """Verify every target concurrently, printing each block as it finishes."""
    collected: dict[int, list[tuple[str, str, str, str]]] = {}
    workers = max(1, min(len(entries), MAX_WORKERS))
    with _cache_lock:
        _mx_failures.clear()

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(process_target, name, domain): (index, name, domain)
            for index, (name, domain) in enumerate(entries)
        }
        for future in as_completed(futures):
            index, name, domain = futures[future]
            try:
                name, domain, candidates, results = future.result()
            except Exception as exc:               # one bad target never aborts the run
                print(f">>> {name} | {domain}", file=sys.stderr)
                print(f"ERROR: target failed: {type(exc).__name__}: {exc}", file=sys.stderr)
                continue
            print_report(format_target_report(name, domain, candidates, results))
            collected[index] = [
                (name, domain, email, results.get(email, STATUS_UNVERIFIED))
                for email in candidates
            ]

    rows = [row for index in sorted(collected) for row in collected[index]]
    print_final_summary(rows)
    report_transport_diagnosis(rows)
    return rows


def main(argv=None) -> int:
    """CLI entry point.  Returns the process exit code."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    if len(arguments) != 1:
        print(USAGE, file=sys.stderr)
        if arguments:
            print(f"ERROR: expected exactly 1 argument, got {len(arguments)}.", file=sys.stderr)
        else:
            print("ERROR: missing '<name>/<domain>' list argument.", file=sys.stderr)
        return 1

    entries = parse_entries(arguments[0])
    if not entries:
        print(USAGE, file=sys.stderr)
        print("ERROR: no usable '<name>/<domain>' entries in the argument.", file=sys.stderr)
        return 1

    run(entries)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        sys.exit(130)
    except Exception:
        traceback.print_exc()
        sys.exit(1)
