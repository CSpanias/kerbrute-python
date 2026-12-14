# kerbrute-python

A Python port of [Kerbrute](https://github.com/ropnop/kerbrute), based on
[CSpanias/kerbrute](https://github.com/CSpanias/kerbrute). Run it from source
without building a binary. This port has been tested with a local mock KDC;
real Active Directory testing is still needed. Throughput may differ
significantly from the Go version.

## Installation

Use Python 3.11 or newer. From a clone of this repository:

```shell
python -m venv .venv
```

Activate the virtual environment with `source .venv/bin/activate` on Linux,
or `.venv\Scripts\Activate.ps1` in PowerShell, then install:

```shell
python -m pip install -e .
```

Changes pulled into the checkout are picked up without rebuilding. Repeat the
install command when dependencies or package metadata change. Alternatively,
run `python -m kerbrute_python` in place of `kerbrute-python` below.
Use `kerbrute-python --version` to display the installed version.

## Usage

Only test systems you are authorized to assess. Password attempts can lock
accounts. Use `--safe` to stop after the KDC reports a locked or disabled
account. In-flight requests cannot be recalled.

```shell
kerbrute-python userenum -d example.test --dc dc.example.test -o users.txt usernames.txt
kerbrute-python passwordspray -d example.test --safe usernames.txt PASSWORD
kerbrute-python passwordspray -d example.test --safe --user-as-pass usernames.txt
kerbrute-python bruteuser -d example.test passwords.txt alice
kerbrute-python bruteforce -d example.test --safe combos.txt
```

`--dc` may include a port, for example `dc.example.test:88` or `[::1]:88`.
Without it, the tool discovers KDCs using Kerberos UDP DNS SRV records.
Requests use UDP, with TCP fallback on connection failure or a response that
is too large. `--timeout` sets the timeout per network attempt in seconds
(default: five). Login tests can require two Kerberos exchanges per candidate.

`-t` controls concurrent workers (default: ten). `--delay` specifies
milliseconds before each attempt and forces one worker. `bruteuser` also
forces safe mode and stops scheduling new attempts after the first success;
already in-flight attempts may still finish. Use `-v` for unsuccessful attempts.
Inputs are UTF-8 files or `-` for stdin, which uses Python's stdin encoding.
Combo lines use `username:password`.
The first colon separates the username and password.

For `userenum`, `-o` writes sorted, lowercase, unique usernames without the
domain. Duplicate candidates are checked case-insensitively using a temporary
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
For other commands, `-o` writes the console log, including successful
credentials. For an account without pre-authentication, a failed AES decrypt
using the default salt is reported as inconclusive because the account may use
a different salt.

## Tests

```shell
python -m unittest discover -s tests -v
```

The tests use a local mock KDC and do not contact an Active Directory server.

## Licensing

Code derived from Kerbrute is available under Apache-2.0. The independent
progress display in `src/kerbrute_python/progress.py` and its tests are
available under MIT. See [LICENSE](LICENSE), [LICENSE-MIT](LICENSE-MIT),
and [NOTICE](NOTICE). Apache-2.0 continues to apply to inherited material;
the MIT license does not replace those terms. The Impacket dependency has
separate terms in [LICENSE-IMPACKET](LICENSE-IMPACKET).
