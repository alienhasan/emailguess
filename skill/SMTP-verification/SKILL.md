---
name: SMTP-verification
description: "Guess and SMTP-verify work emails via RCPT probing."
version: 1.1.0
author: alienhasan
license: MIT
platforms: [linux, macos, windows]
metadata:
  hermes:
    tags: [Email, SMTP, RCPT, DNS, MX, Catch-All, CLI, Python]
    homepage: https://github.com/alienhasan/emailguess
prerequisites:
  commands: [python3]
---

# SMTP Verification (`emailguess`)

`emailguess` turns `"Name/domain"` pairs into candidate professional email addresses and then
**proves** them with real SMTP `RCPT TO` probing. There is no dry-run, no mock and no
`--no-smtp` switch: a candidate becomes `Valid` only when an MX answers `250`, `251` or `252`
for that exact address on a domain that is not catch-all.

Use this skill whenever a task needs verified work addresses (lead lists, outreach lists,
"is this person's email real?" checks) rather than regex-guessed ones.

## Project layout

```
emailguess/
├── emailguess.py                  # the whole tool: CLI + DNS + SMTP engine
├── requirements.txt               # dnspython (only runtime dependency)
├── README.md                      # usage, accuracy notes, caveats
├── setup.sh                       # venv + deps + installs this skill
├── skill/SMTP-verification/       # source of this skill (copied by setup.sh)
│   └── SKILL.md
├── tools/check_egress.py          # is TCP/25 egress open on this host? (diagnostic)
└── tests/
    ├── test_emailguess.py         # 47 unit + real-SMTP tests (local SMTP server)
    └── demo_local_smtp.py         # offline demo of the output format
```

Default install locations: repo at `~/emailguess`, skill at
`~/.hermes/skills/email/SMTP-verification/`.

## How it works

1. **`generate_possible_emails(name, domain)`** — lowercases, takes `first = tokens[0]`,
   `last = tokens[-1]`, then emits the 10 patterns in order: `first@`, `first.last@`,
   `flast@`, `first_last@`, `f.last@`, `firstlast@`, `fl@`, `firstl@`, `f_last@`, `first.l@`.
   One-token names get only `first@`. Duplicates (one-letter names) are dropped, order kept.
2. **Syntax filter** — `^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$`. Failures are
   `Invalid` immediately and never trigger DNS or SMTP.
3. **`resolve_mx(domain)`** — `dns.resolver.resolve(domain, "MX", lifetime=5)`, sorted by
   preference, trailing dots stripped, null MX (`0 .`) treated as no mail. Cached in
   `_mx_cache` under `_cache_lock` (reads *and* writes); negatives cached as `[]`.
4. **`verify_batch_smtp(domain, mx_hosts, candidates)`** — for each MX in preference order:
   one TCP session, `EHLO`/`HELO` once, `MAIL FROM:<test@example.com>` once, one catch-all
   probe (`verify-<12 hex>@domain`) per domain, then `RCPT TO` for every pending candidate
   **on that same connection**. No per-address connections.
5. **`process_target` / `run` / `main`** — targets run in `ThreadPoolExecutor(max_workers=min(n, 10))`,
   blocks print as futures complete (guarded by a print lock), then one `FINAL SUMMARY` and, if
   any candidate ended `Connection Failed`, an `SMTP TRANSPORT DIAGNOSIS` block on stderr.

### Session and verdict rules

- **Accepted** `250/251/252` → `Valid` (only on a non-catch-all domain).
- **Permanent reject** `550/551/552/553/554` → `Invalid Mailbox`, final, never retried on another MX.
- **Temporary** `450–459` → candidate stays pending and the next MX is tried; `Greylisted` only
  if *every* MX answered 4xx for that address. `421` also drops the session (server is closing).
- **Catch-all probe accepted** → domain cached `True`, every candidate `Catch-All`, no further probes.
- **Catch-all probe 4xx** → domain cannot be classified → candidates `Unverified`,
  and the domain is *not* cached as catch-all.
- **Connect / EHLO / HELO / MAIL FROM failure** → transport error, not a verdict: try the next MX.
  Nothing left → `Connection Failed` (or `Unverified` when 4xx and transport errors are mixed).
- **Retries** — `SMTP_RETRIES = 1` extra attempt per MX, connection errors only, 0.3 s backoff.
- **Per-MX politeness** — `threading.Semaphore(MAX_CONNECTIONS_PER_MX = 2)` per MX host, so one
  MX never sees more than 2 concurrent sessions (prevents greylisting / false negatives).
- **HELO identity** — `socket.getfqdn()` when it is a real FQDN, else `mail.example.com`
  (`FALLBACK_HELO_HOSTNAME`); placeholder zones (`.localdomain`, `.local`, `.localhost`,
  `.internal`), `localhost` and bare hostnames fall back; never empty.
- **Transport diagnosis** — `_mx_failures` records each MX connect/EHLO/MAIL FROM error and
  `check_egress()` TCP-connects to a canary MX (`gmail-smtp-in.l.google.com:25`); both explain
  `Connection Failed` on stderr and never alter a verdict.
- Cache state: `_mx_cache`, `_catchall_cache` (both under `_cache_lock`), `_mx_semaphores` (under `_sem_lock`).

### Status taxonomy

| Status | Meaning |
| --- | --- |
| `Valid` | RCPT 250/251/252 and the domain is not catch-all |
| `Invalid` | failed the syntax regex |
| `Invalid Domain` | no usable MX records |
| `Invalid Mailbox` | RCPT 5xx |
| `Catch-All` | domain accepts random addresses; SMTP result worthless |
| `Greylisted` | every MX answered 4xx for this address |
| `Connection Failed` | no SMTP session could be established |
| `Unverified` | inconclusive (probe 4xx, partial 4xx, unknown codes) |

## Setup

```bash
cd ~/emailguess
bash setup.sh                 # venv (auto-picks a python with venv+ensurepip) + deps + skill install
source .venv/bin/activate
```

`setup.sh` is the automatic skill installer: it copies `skill/SMTP-verification/` to
`${HERMES_SKILLS_DIR:-~/.hermes/skills}/${HERMES_SKILL_CATEGORY:-email}/SMTP-verification/`
and verifies `SKILL.md` exists with `name: SMTP-verification`. Overrides:
`PYTHON_BIN`, `VENV_DIR`, `HERMES_SKILLS_DIR`, `HERMES_SKILL_CATEGORY`.

Manual install (already have a venv):

```bash
pip install -r requirements.txt
mkdir -p ~/.hermes/skills/email && cp -R skill/SMTP-verification ~/.hermes/skills/email/
```

## Commands

```bash
# one target
python emailguess.py "Yotam Cohen/joindaisy.com"

# several targets, verified concurrently
python emailguess.py "Yotam Cohen/joindaisy.com, Elon Musk/spacex.com"

# syntax-only path, no network needed (expect Invalid Domain)
python emailguess.py "Test User/invalid..domain"

# full test suite (unit + real SMTP against a local loopback server)
python tests/test_emailguess.py -v

# diagnose egress when everything is "Connection Failed"
python tools/check_egress.py joindaisy.com      # exit 0 ok, 2 = TCP/25 blocked, 3 = MX down
```

Output block per target, candidates in generation order:

```
>>> Yotam Cohen | joindaisy.com
--------------------------------------------------
OK [Valid] yotam@joindaisy.com
NO [Invalid Mailbox] yotam.cohen@joindaisy.com
NO [Catch-All] ycohen@joindaisy.com
SUCCESS: 1 valid email(s)
============================================================
```

`FINAL SUMMARY` lists verified addresses under `VALID (n):` as `[name @ domain] -> email`, and
keeps `Catch-All`, `Greylisted`, `Connection Failed` and `Unverified` under
`UNVERIFIED / INCONCLUSIVE (n):` with the status in parentheses.

## Tuning knobs (module constants in `emailguess.py`)

`SMTP_TIMEOUT=5`, `SMTP_RETRIES=1`, `SMTP_RETRY_BACKOFF=0.3`, `MAIL_FROM="test@example.com"`,
`MAX_WORKERS=10`, `MAX_CONNECTIONS_PER_MX=2`, `HELO_HOSTNAME`, `SMTP_PORT=25`.
Tests reassign `SMTP_PORT` / `resolve_mx` / caches on the module rather than editing the file.

## Pitfalls and lessons

- **Port 25 egress blocked = every candidate `Connection Failed`.** This is the #1 false alarm:
  the tool looks broken but DNS works and the network quietly drops TCP/25. Confirmed on the
  Hermes WSL host: `joindaisy.com` resolves to five Google MX hosts, and outbound 443/587/465
  to other hosts connect fine, but every MX on :25 times out (IPv6 has no route -> `Errno 101`),
  so all 10 candidates for `Yotam Cohen/joindaisy.com` end `Connection Failed` with 0 valid.
  Nothing in the code can fix that: verification REQUIRES an SMTP `RCPT TO` reply, so the only
  correct outputs are `Connection Failed`/`Unverified`, never `Valid`.
  Diagnose, in order:
  1. `python tools/check_egress.py joindaisy.com` — reads MX, TCP-probes :25 (+587/465), opens
     a real EHLO/MAIL FROM session per MX, runs the canary. Exit 2 = blocked.
  2. Read the `SMTP TRANSPORT DIAGNOSIS` block the CLI prints on stderr — it lists every MX with
     its error and the canary result, and says whether the network or the MX is at fault.
  3. Fix the environment, not the code: run on a host with TCP/25 egress (small VPS is the usual
     answer: `git clone`, `bash setup.sh`, same command), or ask the provider/ISP to unblock
     port 25 (VPS providers often have an "unblock SMTP" form).
  Do NOT "fix" it by trusting MX or syntax alone, by probing :587/:465, or by adding a
  dry-run/Verifier-API path — all of those are forbidden and would produce false `Valid`s.
- **Catch-all domains** make SMTP verdicts meaningless; they are detected once per domain and
  every candidate is `Catch-All`. Never treat `Catch-All` as a valid address.
- **Greylisting / rate limits** surface as `Greylisted` or `Unverified` — retry later instead of
  raising `MAX_CONNECTIONS_PER_MX` to force verdicts out of a rate-limiting server.
- **`test@example.com` as MAIL FROM** is rejected by some servers (SPF/HELO policy); that is a
  transport error (`Connection Failed`), not `Invalid Mailbox`. Change `MAIL_FROM` to a domain
  you control when probing strict servers.
- **A 5xx catch-all probe** marks the domain non-catch-all and is cached domain-wide, so later
  MX hosts skip the probe. A **4xx probe** is inconclusive and deliberately not cached.
- **Don't widen the accepted-code list**: only `250/251/252` mean accepted. Replies outside the
  three lists (e.g. `500`, `503`, `530`, or 2xx/3xx codes other than 250/251/252) classify as
  `unknown` → `Unverified`; `550–554` only are `Invalid Mailbox`.
- **Testing without port 25**: use `tests/test_emailguess.py`'s `MiniSmtpServer` on loopback and
  point `SMTP_PORT` + `resolve_mx` at it; that is the only sanctioned way to get real SMTP
  verdicts offline. Never add a dry-run flag to the CLI. `HERMES` note: this WSL host has no
  TCP/25 egress, so a live `Yotam Cohen/joindaisy.com` run here can only ever say
  `Connection Failed` — prove correctness on loopback (47 tests) and prove the network cause with
  `tools/check_egress.py`, then report both facts.
- **Authorization**: active RCPT probing is unsolicited mail infrastructure probing. Only run it
  against domains you own or are expressly allowed to test.

## Verification checklist

- [x] imports: stdlib + `dnspython` only
- [x] one TCP session per MX per target (single `_open_session` in `verify_batch_smtp`)
- [x] catch-all probe once per domain, result cached, cached catch-all domains open no session
- [x] 5xx → `Invalid Mailbox`, 4xx → next MX → `Greylisted`/`Unverified`, 250/251/252 → `Valid`
- [x] per-MX semaphore (2) and `ThreadPoolExecutor(max_workers=min(n, 10))`
- [x] no `--no-smtp`, dry-run, mock or fake-SMTP path anywhere in `emailguess.py`
- [x] syntax-invalid candidates never touch DNS or SMTP
- [x] `Connection Failed` is explained on stderr (per-MX errors + egress canary), never upgraded
- [x] `tools/check_egress.py` separates "network blocks TCP/25" from "MX did not answer"
- [x] `python tests/test_emailguess.py` → 47 tests OK
