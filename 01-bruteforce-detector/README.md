# 01 — SSH Brute-Force Detector

Identifies source addresses exhibiting brute-force or password-spraying
behaviour in OpenSSH authentication logs, and separately flags any source
whose attempts were followed by a successful authentication.

**Dataset**: [LogHub — SSH](https://github.com/logpai/loghub) (`SSH_2k.log`)
**Also tested against**: `/var/log/auth.log` on Debian/Ubuntu, `secure` on RHEL

## Usage

```bash
python detect_bruteforce.py --input sample_data/ssh_sample.log \
    --threshold 5 --window 60 --format json
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--input` | *(required)* | path to the log file; `-` reads stdin |
| `--threshold` | `5` | failed attempts within the window before an address is reported |
| `--window` | `60` | rolling window length in minutes |
| `--format` | `json` | `json` or `csv` |
| `--min-users` | `3` | distinct usernames before an address is additionally classed as spraying |
| `--allowlist` | *(none)* | file of CIDR ranges to exclude, one per line |
| `--year` | current | year to assume, since syslog timestamps omit it |

Output goes to stdout; the parse summary goes to stderr, so redirecting
stdout yields clean machine-readable results.

### Example output

```json
{
  "source_ip": "192.0.2.147",
  "failed_attempts": 12,
  "distinct_users": 4,
  "targeted_users": ["root", "admin", "test", "oracle"],
  "classification": "password_spraying",
  "successful_login": false,
  "first_seen": "2026-08-15T03:12:44",
  "last_seen": "2026-08-15T03:14:02"
}
```

## Detection logic

The detector consumes the log as a stream and keeps per-source state only,
so memory use is bounded by the number of distinct addresses seen rather
than by file size.

**1. Parse.** Three OpenSSH message forms carry the signal:

- `Failed password for <user> from <ip> port <n> ssh2` — failed attempt
  against an existing account
- `Failed password for invalid user <user> from <ip> port <n> ssh2` —
  failed attempt against an account that does not exist
- `Accepted password for <user> from <ip> port <n> ssh2` — success

The invalid-user variant is captured separately from the ordinary failure
because it is a much stronger signal: a legitimate user mistyping a
password still targets an account that exists, whereas enumeration does
not. Syslog timestamps carry no year, so the year is supplied by `--year`
and a rollover is assumed when the month sequence decreases.

**2. Aggregate.** Failures are held per source address in a deque trimmed
to the rolling window, so an address that fails steadily but slowly never
accumulates a reportable count. Alongside the count, the detector tracks
the set of usernames targeted, first and last timestamps, and whether an
`Accepted` line appeared from the same address.

**3. Classify.** An address exceeding `--threshold` failures inside the
window is reported. It is labelled `password_spraying` when it also
exceeded `--min-users` distinct usernames, and `brute_force` when the
attempts concentrated on one or two accounts. The two shapes warrant
different responses — spraying suggests a target list and often precedes
a wider campaign, while a single-account focus suggests the account itself
was chosen deliberately.

**4. Escalate on success.** An `Accepted` line from a reported address sets
`successful_login`. This is the field that turns a noise report into an
incident, and it is why the tool does not stop at counting failures.

## Threshold rationale

**Attempt count — default 5.** Three effects set the floor. Interactive
users who mistype rarely exceed three consecutive failures before
succeeding or stopping. `MaxAuthTries` defaults to 6 in OpenSSH, so a
single connection can produce up to six failures without any repeat
dialling. And many environments lock accounts at 5 or 10 attempts, so a
detection threshold above the lockout value fires only after the damage
is already visible elsewhere. Five sits above ordinary human error and at
or below the common lockout policy.

> **Verify against your own data before trusting this number.** Run the
> tool across a quiet period of your log with `--threshold 1` and look at
> the distribution of per-source failure counts. The legitimate population
> should fall away sharply; place the threshold just above where it does.
> Record what you measured here — the measurement is the argument, not the
> default value.

**Window — default 60 minutes.** Long enough to catch an attacker pacing
attempts to stay under a naive per-minute rate limit, short enough that a
week of unrelated single failures from one NAT gateway does not aggregate
into a false report. Automated tooling that fires hundreds of attempts a
second is caught by any window; the 60-minute figure is chosen for the
deliberately slowed case in between.

**Distinct users — default 3.** Below three, a shared credential expiring
across two service accounts is indistinguishable from spraying. Three or
more distinct usernames from one source within the window is not a pattern
ordinary usage produces.

## False positives

**NAT and shared egress.** A corporate gateway, VPN concentrator, or
university network presents many users behind one address. Aggregate
failures then reflect population size, not attack. Partially mitigated by
the `--min-users` split — spraying and a busy gateway look different in
username *diversity per failure* — but a large enough gateway will still
report. Known egress ranges belong in `--allowlist`.

**Expired service credentials.** A backup job or monitoring agent holding
a rotated password retries on a fixed schedule and can accumulate hundreds
of failures. The signature is distinctive: one username, one source,
perfectly regular intervals. Not currently filtered automatically;
interval regularity would be the natural next signal.

**Misconfigured clients after a password change.** A phone or laptop with
a saved credential retries on reconnect. Bursty rather than regular, and
usually resolves within a day.

**Port scanners and internet background noise.** Internet-facing hosts see
continuous low-volume probing that is technically brute force but not
targeted activity. Real, not false, but high volume and low value — worth
separating by reputation or volume so it does not bury the specific case.

## Limitations

**Low-and-slow campaigns.** An attacker pacing attempts below the
threshold within each window is invisible by construction. Any
count-in-window detector has this blind spot; catching it requires
baselining per-account failure rates over days rather than counting inside
an hour.

**Distributed sources.** Attempts spread across a botnet never accumulate
against a single address. Detecting this requires pivoting on the targeted
*account* rather than the source, which is a different aggregation and a
natural extension of this tool.

**Non-password authentication.** Only password authentication is parsed.
Failed public-key attempts, certificate failures, and PAM-level rejections
produce different messages and are not counted.

**Log integrity is assumed.** An attacker with root can edit the log the
detector reads. Nothing here validates that the log was not tampered with;
that guarantee has to come from remote forwarding or append-only storage.

**Single-host view.** The tool reads one log. The same source hitting one
account across fifty hosts, each below threshold, is missed. Correlation
across hosts is out of scope here — the next tool in this repository
addresses normalisation, which is the prerequisite for it.

## Testing

```bash
python -m pytest test_detect.py -v
```

Covers a well-formed failure line, a well-formed success line, a truncated
line, a line with an unparseable timestamp, and the window boundary where
an attempt ages out of the count.
