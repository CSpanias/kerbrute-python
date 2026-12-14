# kerbrute-python

A Python port of [Kerbrute](https://github.com/ropnop/kerbrute), based on
[CSpanias/kerbrute](https://github.com/CSpanias/kerbrute). Run it from source
without building a binary. This port has been tested with a local mock KDC;
real Active Directory testing is still needed. Throughput may differ
significantly from the Go version.

## Installation

Use [uv](https://docs.astral.sh/uv/) to install the tool from GitHub.
Choose HTTPS:

```shell
uv tool install git+https://github.com/CSpanias/kerbrute-python.git
```

Or SSH:

```shell
uv tool install git+ssh://git@github.com/CSpanias/kerbrute-python.git
```

If the command is not on your PATH, run `uv tool update-shell`.

Without uv, use Python 3.11 or newer and clone the repository:

```shell
git clone https://github.com/CSpanias/kerbrute-python.git
cd kerbrute-python
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

In PowerShell, activate with `.venv\Scripts\Activate.ps1` instead. An editable
installation picks up changes pulled into the checkout without rebuilding;
repeat the install command if dependencies or package metadata change.
Use `kerbrute-python --version` to display the installed version.

## Usage

Only test systems you are authorized to assess. Password attempts can lock
accounts. Use `--safe` to stop after the KDC reports a locked or disabled
account. In-flight requests cannot be recalled.

```shell
kerbrute-python userenum -D example.test --domain-controller dc.example.test -O users.txt -W usernames.txt
kerbrute-python passwordspray -D example.test -S -W usernames.txt PASSWORD
kerbrute-python passwordspray -D example.test -S -U -W usernames.txt
kerbrute-python bruteuser -D example.test -W passwords.txt alice
kerbrute-python bruteforce -D example.test -S -W combos.txt
```

The wordlist is required and can be specified before or after the command;
use `-W -` to read standard input. Username and password arguments remain
positional where required. Shortcuts use uppercase letters: `-H` for help,
`-D` for domain, `-W` for wordlist, `-O` for output, `-V` for verbose,
`-S` for safe mode, `-T` for threads, and `-U` for user-as-password.
Conflicting options use their long names. The old lowercase shortcuts,
`--dc`, `--user-as-pass`, and positional wordlists are no longer supported.

`--domain-controller` may include a port, for example `dc.example.test:88` or `[::1]:88`.
Without it, the tool discovers KDCs using Kerberos UDP DNS SRV records.
Requests use UDP, with TCP fallback on connection failure or a response that
is too large. `--timeout` sets the timeout per network attempt in seconds
(default: five). Login tests can require two Kerberos exchanges per candidate.

`-T` or `--threads` controls concurrent workers (default: ten). `--delay` specifies
milliseconds before each attempt and forces one worker. `bruteuser` also
forces safe mode and stops scheduling new attempts after the first success;
already in-flight attempts may still finish. Use `-V` or `--verbose` for unsuccessful attempts.
Inputs are UTF-8 files or `-` for stdin, which uses Python's stdin encoding.
Combo lines use `username:password`.
The first colon separates the username and password.

### Username enumeration

`userenum` sends a Kerberos AS-REQ without a password for each candidate.
The KDC can indicate that pre-authentication is required, suggesting the
username exists, or report that the principal is unknown. An AS-REP also
indicates an account exists and does not require pre-authentication. Locked or
disabled accounts can produce a separate response. KDC configuration and
security controls can affect these responses.

Because no password is supplied, enumeration normally does not increment the
Active Directory failed-password counter or cause an account lockout. It can
still generate Kerberos audit events, trigger security monitoring, and place
load on a domain controller. Password testing is different and can lock
accounts. See the [Kerbrute notes](https://x7331.gitbook.io/boxes/tl-dr/active-directory/ad-tools/kerbrute)
for further context.

For `userenum`, `-O` or `--output` writes sorted, lowercase, unique usernames
without the domain. Duplicate candidates are checked case-insensitively using a temporary
on-disk SQLite database. This database contains usernames and normally gets
removed on exit, but can remain in the system temporary directory after a
forced termination. Ensure the temporary directory has suitable access
restrictions and enough space.

On interruption or a fatal error, completed enumeration results go to
`users.txt.partial` instead, leaving an existing `users.txt` untouched.
Forced termination cannot save partial results. A live progress display
appears on terminal stderr. For regular files, percentages and ETA count
completed or skipped input lines; stdin and other streams have unknown totals.
Redirected stdout remains suitable for logging, and redirected stderr does not
receive live progress.

`--hash-file` appends AS-REP hashes captured during `userenum` to a file.
`--downgrade` requests RC4 for compatibility with supported hash-cracking
workflows. Hashes and password-testing logs are sensitive; protect those files.
For other commands, `-O` or `--output` writes the console log, including successful
credentials. For an account without pre-authentication, a failed AES decrypt
using the default salt is reported as inconclusive because the account may use
a different salt.

## Licensing

**Ported code:** Material derived from Kerbrute is licensed under
[Apache-2.0](LICENSE). See [NOTICE](NOTICE) for attribution.

**Progress display:** The independently developed progress display and its
tests are licensed under [MIT](LICENSE-MIT). This does not replace the Apache
terms for inherited material.

**Impacket:** The Kerberos dependency has separate terms in
[LICENSE-IMPACKET](LICENSE-IMPACKET).
