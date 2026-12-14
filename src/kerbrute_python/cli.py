"""Command-line workflows adapted from Kerbrute, licensed under Apache-2.0."""

import argparse
import contextlib
import math
import os
import queue
import signal
import sqlite3
import stat
import sys
import threading
import time
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from importlib.metadata import version
from pathlib import Path
from typing import TextIO

from impacket.krb5 import constants
from rich.console import Console

from kerbrute_python.kerberos import KerberosClient, KerberosFailure, Result, find_controllers
from kerbrute_python.progress import EnumProgress
from kerbrute_python.usernames import (
    SeenUsernames,
    format_combo,
    format_username,
    write_usernames,
)


@dataclass(frozen=True)
class InputEnd:
    error: OSError | UnicodeError | ValueError | None = None


def _arguments() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False, argument_default=argparse.SUPPRESS)
    common.add_argument("-H", "--help", action="help", help="show this help message and exit")
    common.add_argument("-D", "--domain", help="full domain name")
    common.add_argument(
        "--domain-controller", dest="dc", metavar="HOST[:PORT]",
        help="domain controller, optionally host:port",
    )
    common.add_argument("-W", "--wordlist", help="required input list; use - for stdin")
    common.add_argument("-O", "--output", help="user list for userenum; log file otherwise")
    common.add_argument("-V", "--verbose", action="store_true", help="show failed attempts")
    common.add_argument("-S", "--safe", action="store_true", help="stop on account lockout")
    common.add_argument("-T", "--threads", type=int, help="concurrent workers")
    common.add_argument("--delay", type=int, help="milliseconds between attempts; uses one worker")
    common.add_argument("--timeout", type=float, help="KDC network timeout in seconds")
    common.add_argument("--downgrade", action="store_true", help="request RC4 encryption")
    common.add_argument("--hash-file", help="append captured AS-REP hashes to a file")
    parser = argparse.ArgumentParser(
        prog="kerbrute-python",
        description="Kerberos account enumeration and authentication testing",
        parents=[common],
        add_help=False,
        allow_abbrev=False,
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {version('kerbrute-python')}"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser(
        "userenum", parents=[common], add_help=False, allow_abbrev=False,
        help="enumerate usernames",
    )
    spray = commands.add_parser(
        "passwordspray", parents=[common], add_help=False, allow_abbrev=False,
        help="test one password",
    )
    spray.add_argument("-U", "--user-as-password", dest="user_as_pass", action="store_true")
    spray.add_argument("password", nargs="?")
    bruteuser = commands.add_parser(
        "bruteuser", parents=[common], add_help=False, allow_abbrev=False,
        help="test one user's passwords",
    )
    bruteuser.add_argument("username")
    commands.add_parser(
        "bruteforce", parents=[common], add_help=False, allow_abbrev=False,
        help="test username:password pairs",
    )
    return parser


class Output:
    def __init__(self, verbose: bool, log: TextIO | None, hashes: TextIO | None):
        self.verbose = verbose
        self.log = log
        self.hashes = hashes

    def message(self, message: str, *, debug: bool = False) -> None:
        if debug and not self.verbose:
            return
        line = f"{time.strftime('%Y/%m/%d %H:%M:%S')} >  {message}"
        print(line, flush=True)
        if self.log is not None:
            print(line, file=self.log, flush=True)

    def hash(self, username: str, value: str) -> None:
        self.message(f"[+] {username} has no pre-auth required. AS-REP hash:\n{value}")
        if self.hashes is not None:
            print(value, file=self.hashes, flush=True)


def _count_lines(path: Path, stop: threading.Event) -> int:
    count = 0
    last = b""
    with path.open("rb") as source:
        while chunk := source.read(256 * 1024):
            if stop.is_set():
                raise InterruptedError("interrupted while counting input lines")
            count += chunk.count(b"\n")
            last = chunk[-1:]
    return count + bool(last and last != b"\n")


def _read_input(path: str, items: queue.Queue, stop: threading.Event) -> None:
    def put(item: str | InputEnd) -> bool:
        while not stop.is_set():
            try:
                items.put(item, timeout=0.1)
                return True
            except queue.Full:
                continue
        return False

    try:
        source = sys.stdin if path == "-" else open(path, encoding="utf-8", newline="\n")
        with contextlib.nullcontext(source) if path == "-" else source:
            for line in source:
                if not put(line.removesuffix("\n").removesuffix("\r")):
                    return
        put(InputEnd())
    except (OSError, UnicodeError, ValueError) as error:
        put(InputEnd(error))


def _candidate(args: argparse.Namespace, line: str) -> tuple[str, str | None]:
    if args.command == "bruteuser":
        return format_username(args.username), line
    if args.command == "bruteforce":
        return format_combo(line)
    username = format_username(line)
    if not username:
        raise ValueError("Bad username: blank")
    if args.command == "userenum":
        return username, None
    return username, username if args.user_as_pass else args.password


def _validate_paths(args: argparse.Namespace) -> None:
    input_path = Path(args.wordlist) if args.wordlist != "-" else None
    if input_path is not None:
        input_path.stat()
    output_paths = []
    if args.output:
        output_paths.append(Path(args.output))
        if args.command == "userenum":
            output_paths.append(Path(args.output + ".partial"))
    if args.hash_file:
        output_paths.append(Path(args.hash_file))
    for index, path in enumerate(output_paths):
        if path.is_dir():
            raise ValueError(f"output path {str(path)!r} is a directory")
        for other in ([input_path] if input_path else []) + output_paths[:index]:
            if path.resolve() == other.resolve() or (
                path.exists() and other.exists() and os.path.samefile(path, other)
            ):
                raise ValueError(f"output path {str(path)!r} conflicts with {str(other)!r}")


def _attempt(
    client: KerberosClient, candidate: tuple[str, str | None], stop: threading.Event, delay: int
) -> Result | None:
    if stop.wait(delay / 1000):
        return None
    username, password = candidate
    return client.enumerate(username) if password is None else client.login(username, password)


def _run(args: argparse.Namespace, client: KerberosClient, output: Output) -> None:
    stop = threading.Event()
    interrupted = threading.Event()
    old_handlers = {}

    def interrupt(_signum, _frame):
        interrupted.set()
        stop.set()

    for signum in (signal.SIGINT, signal.SIGTERM):
        old_handlers[signum] = signal.signal(signum, interrupt)
    start = time.monotonic()
    users: set[str] = set()
    tested = skipped = valid = 0
    failure: str | None = None
    succeeded_early = False
    input_done = False
    futures: dict[Future, tuple[str, str | None]] = {}
    seen = None

    try:
        total = None
        if args.command == "userenum" and args.wordlist != "-":
            input_path = Path(args.wordlist)
            if sys.stderr.isatty() and stat.S_ISREG(input_path.stat().st_mode):
                print("Counting input lines for progress...", file=sys.stderr, flush=True)
                total = _count_lines(input_path, stop)
        if args.command == "userenum":
            seen = SeenUsernames()
        start = time.monotonic()
        items: queue.Queue = queue.Queue(maxsize=max(32, args.threads * 2))
        reader = threading.Thread(target=_read_input, args=(args.wordlist, items, stop), daemon=True)
        reader.start()
        console = Console(stderr=True)
        progress_context = (
            EnumProgress(console, total)
            if args.command == "userenum"
            else contextlib.nullcontext(None)
        )
        with progress_context as progress, ThreadPoolExecutor(max_workers=args.threads) as executor:
            while True:
                completed = [future for future in futures if future.done()]
                for future in completed:
                    username, password = futures.pop(future)
                    try:
                        result = future.result()
                    except KerberosFailure as error:
                        tested += 1
                        revoked = error.code == constants.ErrorCodes.KDC_ERR_CLIENT_REVOKED.value
                        skew = error.code == constants.ErrorCodes.KRB_AP_ERR_SKEW.value
                        if revoked and not (args.safe or args.command == "bruteuser"):
                            output.message(f"[!] {username} - account locked or disabled")
                        elif skew:
                            output.message(f"[!] {username} - clock skew too great", debug=True)
                        else:
                            failure = str(error)
                            stop.set()
                        continue
                    except Exception as error:
                        failure = f"request for {username} failed: {error}"
                        stop.set()
                        continue
                    if result is None:
                        continue
                    tested += 1
                    if result.valid:
                        valid += 1
                        if password is None:
                            users.add(username.lower())
                            if result.asrep_hash:
                                output.hash(username, result.asrep_hash)
                            output.message(f"[+] VALID USERNAME:       {username}@{args.domain}")
                        else:
                            suffix = f" ({result.warning})" if result.warning else ""
                            output.message(
                                f"[+] VALID LOGIN:       {username}@{args.domain}:{password}{suffix}"
                            )
                            if args.command == "bruteuser":
                                succeeded_early = True
                                stop.set()
                    else:
                        if result.warning:
                            output.message(f"[!] {username} - {result.warning}")
                        else:
                            output.message(f"[!] {username} - invalid", debug=True)
                if progress is not None:
                    progress.update(tested + skipped, tested, valid, time.monotonic() - start)
                if (input_done or stop.is_set()) and not futures:
                    break
                if not stop.is_set() and not input_done and len(futures) < args.threads:
                    try:
                        item = items.get(timeout=0.05)
                    except queue.Empty:
                        continue
                    if isinstance(item, InputEnd):
                        input_done = True
                        if item.error:
                            failure = f"read input: {item.error}"
                            stop.set()
                        continue
                    try:
                        candidate = _candidate(args, item)
                        if seen is not None and not seen.add(candidate[0]):
                            skipped += 1
                            continue
                    except ValueError as error:
                        skipped += 1
                        output.message(f"[!] Skipping input: {error}", debug=True)
                        continue
                    futures[executor.submit(_attempt, client, candidate, stop, args.delay)] = candidate
                elif futures:
                    wait(futures, timeout=0.05, return_when=FIRST_COMPLETED)
        if interrupted.is_set():
            failure = "interrupted"
        elif stop.is_set() and not succeeded_early and failure is None:
            failure = "stopped before completion"
    except (OSError, UnicodeError, ValueError, sqlite3.Error) as error:
        failure = str(error)
        stop.set()
    finally:
        stop.set()
        if seen is not None:
            try:
                seen.close()
            except (OSError, sqlite3.Error) as error:
                failure = f"{failure}; close username store: {error}" if failure else (
                    f"close username store: {error}"
                )
        for signum, handler in old_handlers.items():
            signal.signal(signum, handler)

    if args.command == "userenum" and args.output:
        path = Path(args.output + ".partial" if failure else args.output)
        try:
            write_usernames(path, users)
        except OSError as error:
            output_error = f"write username list {path}: {error}"
            if not failure:
                failure = output_error
                try:
                    write_usernames(Path(args.output + ".partial"), users)
                except OSError as partial_error:
                    failure += f"; write partial results: {partial_error}"
                else:
                    output.message(f"Incomplete username list saved to {args.output}.partial")
            else:
                failure += f"; {output_error}"
        else:
            if failure:
                output.message(f"Incomplete username list saved to {path}")
    if failure:
        raise KerberosFailure(failure)
    kind = "usernames" if args.command == "userenum" else "logins"
    label = "valid" if args.command == "userenum" else "successes"
    output.message(f"Done! Tested {tested} {kind} ({valid} {label}) in {time.monotonic() - start:.3f} seconds")


def main(argv: list[str] | None = None) -> int:
    parser = _arguments()
    args = parser.parse_args(argv)
    for name, value in {
        "domain": None, "dc": None, "output": None, "verbose": False, "safe": False,
        "threads": 10, "delay": 0, "timeout": 5.0, "downgrade": False, "hash_file": None,
    }.items():
        if not hasattr(args, name):
            setattr(args, name, value)
    if not args.domain:
        parser.error("--domain is required")
    if not getattr(args, "wordlist", None):
        parser.error("--wordlist is required")
    if args.threads < 1:
        parser.error("--threads must be at least one")
    if not 0 <= args.delay <= int(threading.TIMEOUT_MAX * 1000):
        parser.error("--delay must be non-negative and within the supported timeout range")
    if args.timeout <= 0 or not math.isfinite(args.timeout) or args.timeout > threading.TIMEOUT_MAX:
        parser.error("--timeout must be a positive finite number")
    if args.command == "passwordspray":
        if not args.user_as_pass and args.password is None:
            parser.error("passwordspray requires a password or --user-as-password")
        if args.user_as_pass and args.password is not None:
            parser.error("do not specify a password with --user-as-password")
    if args.command == "bruteuser":
        try:
            if not format_username(args.username):
                raise ValueError("Bad username: blank")
        except ValueError as error:
            parser.error(str(error))
    if args.delay:
        args.threads = 1
    try:
        _validate_paths(args)
        endpoints = find_controllers(args.domain, args.dc)
        client = KerberosClient(args.domain, endpoints, args.timeout, args.downgrade)
        with contextlib.ExitStack() as stack:
            log = None
            if args.output and args.command != "userenum":
                log = stack.enter_context(open(args.output, "w", encoding="utf-8"))
            hashes = None
            if args.hash_file:
                hashes = stack.enter_context(open(args.hash_file, "a", encoding="utf-8"))
            output = Output(args.verbose, log, hashes)
            output.message("Using KDC(s): " + ", ".join(f"{e.host}:{e.port}" for e in endpoints))
            if args.delay:
                output.message(f"Delay set: {args.delay}ms; using one worker")
            _run(args, client, output)
    except (KerberosFailure, OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
