# emailguess

`emailguess` guesses and **verifies** professional email addresses from `"Name/domain"` pairs.
For every target it generates the usual corporate patterns (`first@`, `first.last@`, `flast@`, …),
filters them by syntax locally, resolves the domain's MX records, and then proves each remaining
candidate with a real SMTP `RCPT TO` exchange over one batched connection per MX — detecting
catch-all domains, honouring every reply code (250/251/252 vs 4xx vs 5xx), falling back through
MX hosts in preference order and rate-limiting itself per MX so servers are not hammered.
A candidate is reported as `Valid` **only** when an MX answered `250`, `251` or `252` for that
exact address on a domain that is not catch-all; there is no dry-run, mock or `--no-smtp` path in
the tool, by design.

## Install

```bash
cd emailguess
pip install -r requirements.txt      # dnspython is the only runtime dependency
```

Or let the setup script do everything (virtualenv, dependencies, and the `SMTP-verification`
Hermes skill):

```bash
bash setup.sh
source .venv/bin/activate
```

`setup.sh` creates `.venv` with the first `python3` that can build one (`venv` + `ensurepip`),
installs `requirements.txt`, then copies `skill/SMTP-verification/` into
`${HERMES_SKILLS_DIR:-~/.hermes/skills}/${HERMES_SKILL_CATEGORY:-email}/SMTP-verification/`
and checks that `SKILL.md` landed with the expected `name:` field. Overrides: `PYTHON_BIN`,
`VENV_DIR`, `HERMES_SKILLS_DIR`, `HERMES_SKILL_CATEGORY`.

Python 3.10+ (developed and tested on 3.14). Runtime imports: `re`, `smtplib`, `socket`, `sys`,
`time`, `threading`, `random`, `concurrent.futures`, `traceback` + `dnspython`.

## Usage

```bash
# single target
python emailguess.py "Yotam Cohen/joindaisy.com"

# several targets, verified concurrently (max 10 at a time)
python emailguess.py "Yotam Cohen/joindaisy.com, Elon Musk/spacex.com"

# syntax-only path — no DNS, no SMTP, finishes instantly
python emailguess.py "Test User/invalid..domain"
```

Exactly one positional argument: a comma-separated list of `<name>/<domain>`. Entries without a
`/` are skipped with a warning and do not abort the run; wrong argument count prints usage and
exits `1`.

Per-target block (candidates stay in generation order):

```
>>> Yotam Cohen | joindaisy.com
--------------------------------------------------
OK [Valid] yotam@joindaisy.com
NO [Invalid Mailbox] yotam.cohen@joindaisy.com
NO [Catch-All] ycohen@joindaisy.com
...
SUCCESS: 1 valid email(s)
============================================================
```

The run ends with a single `FINAL SUMMARY`. Verified addresses are listed under `VALID (n):` as
`[name @ domain] -> email`; everything inconclusive is listed separately under
`UNVERIFIED / INCONCLUSIVE (n):` with its status in parentheses, so a `Catch-All`, `Greylisted`,
`Connection Failed` or `Unverified` address can never be mistaken for a verified one.

### Output legend

| Marker | Status | Meaning |
| --- | --- | --- |
| `OK [Valid]` | `Valid` | RCPT answered 250 / 251 / 252 on a non-catch-all domain |
| `NO [Invalid]` | `Invalid` | failed the syntax regex (no network call was made) |
| `NO [Invalid Domain]` | `Invalid Domain` | no usable MX records (including RFC 7505 null MX) |
| `NO [Invalid Mailbox]` | `Invalid Mailbox` | RCPT answered 550 / 551 / 552 / 553 / 554 (permanent) |
| `NO [Catch-All]` | `Catch-All` | the domain accepted a random address; SMTP verdicts are worthless there |
| `NO [Greylisted]` | `Greylisted` | every MX answered 4xx for this address |
| `NO [Connection Failed]` | `Connection Failed` | no SMTP session could be established with any MX |
| `NO [Unverified]` | `Unverified` | inconclusive: catch-all probe 4xx, mixed 4xx/transport errors, or unknown reply codes |

## Accuracy notes

**Catch-all detection.** On the first usable session for a domain, `emailguess` sends
`RCPT TO:<verify-xxxxxxxxxxxx@domain>` (12 random hex chars, one extra RCPT on the existing
connection — no extra connection). If the server accepts it, the whole domain is cached as
catch-all and every candidate is reported `Catch-All` instead of `Valid`; further probes and
sessions for that domain are skipped. If the probe is rejected, the domain is cached as
non-catch-all and probing continues. If the probe answers 4xx, the domain is simply
inconclusive: nothing is cached, and candidates are `Unverified` — never `Catch-All`, never
`Valid`. A per-domain lock makes sure concurrent targets on the same domain still send exactly
one probe.

**4xx vs 5xx.** `550–554` on a candidate is a permanent `Invalid Mailbox` and ends that address
immediately (no retry, no other MX). `450–459` is temporary: the address stays pending and the
next MX is tried; `Greylisted` is reported only if *every* MX answered 4xx for it. `421`
(server closing the channel) is treated as temporary for that address and ends the session, so
remaining candidates move to the next MX. Any other reply code (2xx/3xx/5xx outside the lists,
e.g. 500/503) is `unknown` → `Unverified` after all MX are exhausted. Only `250/251/252` produce
`Valid`.

**Multi-MX fallback.** MX hosts are tried in ascending preference order. A 5xx from the primary
is final and the next MX is never contacted. A 4xx or any transport failure (connect, EHLO/HELO,
MAIL FROM, mid-batch disconnect) falls through to the next MX; candidates that never got a
verdict become `Greylisted` (all 4xx), `Connection Failed` (all transport failures) or
`Unverified` (mixed). MAIL FROM/HELO failures are transport errors, never mailbox verdicts.

**Per-MX rate limiting.** Each MX host gets a `threading.Semaphore(2)`
(`MAX_CONNECTIONS_PER_MX`), so a target list that shares a domain never opens more than two
concurrent sessions to the same MX. That is an accuracy feature: hammering an MX triggers
greylisting and rate limits, which shows up as false `Greylisted`/`Unverified` results. Targets
themselves run in `ThreadPoolExecutor(max_workers=min(len(entries), 10))` and each block is
printed as soon as its future completes.

**HELO identity.** `HELO_HOSTNAME` is `socket.getfqdn()` when that is a real FQDN, otherwise
`mail.example.com` (`FALLBACK_HELO_HOSTNAME`). Placeholder zones (`.localdomain`, `.local`,
`.localhost`, `.internal`, bare hostnames, `localhost`, loopback) count as unusable because
strict MTAs reject them; the name is never empty. Many servers reject a bare or local HELO. Reassign `emailguess.HELO_HOSTNAME` before a run if you
want a specific identity. `MAIL FROM` is `test@example.com` (`MAIL_FROM`).

**Caching and thread safety.** `_mx_cache` and `_catchall_cache` are module-level dicts guarded
by `_cache_lock` on both read and write; negative MX results are cached as `[]`; the per-MX
semaphores and per-domain probe locks are guarded by `_sem_lock`. Syntax-invalid candidates
never reach DNS or SMTP, and a cached catch-all domain opens no SMTP session at all.

## Troubleshooting: every candidate is `Connection Failed`

If a run ends with `SUCCESS: 0 valid email(s)` and every candidate is `Connection Failed`, the
tool could not open an SMTP session at all. That is a network/transport problem, not a mailbox
verdict — nothing was learned about the addresses. Confirm with:

```bash
python tools/check_egress.py joindaisy.com
```

It resolves the MX records, TCP-connects to each MX on port 25 (and shows 587/465 for
reference), opens a real SMTP session (`EHLO/HELO` + `MAIL FROM`) and runs the egress canary.
It never sends `RCPT TO`, so it probes no mailbox. Exit code `0` means egress works, `2` means
outbound TCP/25 is blocked on this host.

Typical blocked-host output:

```
Domain: joindaisy.com
  MX records (preference order): aspmx.l.google.com, alt1.aspmx.l.google.com, ...
  aspmx.l.google.com:25 TCP -> FAIL (TimeoutError: timed out after 4001 ms)
  Egress canary: FAILED (TCP gmail-smtp-in.l.google.com:25 failed: ...)
VERDICT: outbound TCP/25 is blocked on this host, so SMTP verification is
         impossible here. Run emailguess on a host/network with port 25 egress
         (e.g. a VPS), or ask the provider/ISP to unblock port 25.
```

The run itself also prints an `SMTP TRANSPORT DIAGNOSIS` block on stderr whenever candidates end
as `Connection Failed`, listing each MX and its error plus the egress-canary result, so
"could not connect" is never confused with "address does not exist". Verdicts are never changed
by the diagnosis: `Connection Failed` stays `Connection Failed`.

Why this happens: most consumer ISPs and many cloud providers (and sandboxes/CI) drop outbound
TCP/25 to stop spam. DNS still resolves, ports 443/587/465 may work for other services, only
port 25 is filtered. The server is not at fault and neither is the code.

What to do:

1. Run the same command on a host with TCP/25 egress (a small VPS is the usual answer) and
   `git clone` + `bash setup.sh` there.
2. Or ask the provider/ISP to unblock port 25 for the machine (many VPS providers have a
   "unblock SMTP" form or require a support ticket).
3. Do **not** expect the tool to fall back to MX-only or syntax-only answers: by design there is
   no path that reports `Valid` without an SMTP `RCPT TO` reply.

## Testing

```bash
python tests/test_emailguess.py -v        # 47 tests: unit + real SMTP over loopback
python tests/demo_local_smtp.py           # offline demo of the full output format
```

The suite covers candidate generation, the syntax regex, MX parsing/sorting/caching, the reply
code taxonomy, and every SMTP verdict path against a small loopback SMTP server
(`MiniSmtpServer`, stdlib only): 250/251/252 acceptance, 550 rejection, catch-all domains
(cached, never `Valid`, one probe per domain even with parallel targets), 451 greylisting,
4xx catch-all probes, multi-MX fallback (4xx and connection failure) versus 5xx finality, MAIL
FROM and HELO rejection, mid-batch disconnects, 421, connection-error retries, the per-MX
semaphore cap, concurrent completion order and the output/summary format. It also covers the
transport diagnostics (blocked-egress notice, working-egress notice, no notice on success), the
HELO placeholder fallback, and `tools/check_egress.py`. Only DNS is redirected in those tests
(loopback cannot be an MX) - the SMTP conversation is real.

## Caveats

* **Catch-all servers return false positives.** A domain that accepts every recipient makes
  SMTP verification meaningless. `emailguess` detects this with a random-address probe and
  labels those candidates `Catch-All` instead of `Valid` — treat them as unverified, because
  that is what they are.
* **Greylisting and rate limiting** intentionally delay or defer probes. Expect `Greylisted`
  and `Unverified` results on strict servers; retry later rather than raising concurrency.
* **`test@example.com` as MAIL FROM may be rejected** by servers that check SPF / HELO policy or
  block `example.com`. That is a transport error: the result is `Connection Failed`, not
  `Invalid Mailbox`. Change `MAIL_FROM` to an address on a domain you control for strict servers.
* **Port 25 egress is often blocked** (residential ISPs, cloud VMs, sandboxes). Symptom: DNS
  MX lookups succeed but every candidate ends `Connection Failed`. Run
  `python tools/check_egress.py <domain>` to confirm, then run the tool from a host that allows
  outbound TCP/25. The tool reports the failure honestly and never promotes an unverified
  address to `Valid`.
* **Active email probing** sends unsolicited SMTP traffic to third-party mail servers. Use it
  only on domains and addresses you own or are explicitly authorized to test, and respect the
  target's policies and local law.
* **Results are point-in-time.** Mailboxes change; a `Valid` answer means the MX accepted the
  address at that moment, not that a human reads the mailbox.

## Repository layout

```
emailguess/
├── emailguess.py                  # entire tool: CLI, DNS, SMTP engine, reporting, diagnostics
├── requirements.txt               # dnspython
├── README.md
├── .gitignore
├── setup.sh                       # venv + deps + installs the SMTP-verification skill
├── skill/SMTP-verification/
│   └── SKILL.md                   # Hermes skill: architecture, commands, pitfalls
├── tools/
│   └── check_egress.py            # diagnose TCP/25 egress: is this host allowed to probe?
└── tests/
    ├── test_emailguess.py         # 47 unit + real-SMTP tests
    └── demo_local_smtp.py         # offline demo against local test servers
```
