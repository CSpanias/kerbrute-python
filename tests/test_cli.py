"""End-to-end tests against a local mock KDC."""

import contextlib
import io
import os
import queue
import subprocess
import sys
import tempfile
import threading
import unittest
from importlib.metadata import version
from pathlib import Path
from unittest.mock import patch

from kerbrute_python import cli
from kerbrute_python.usernames import write_usernames
from test_kerberos import MockKDC, PASSWORD


class CLITests(unittest.TestCase):
    def test_version_flag_and_help(self) -> None:
        command = [sys.executable, "-m", "kerbrute_python"]
        result = subprocess.run(command + ["--version"], text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), f"kerbrute-python {version('kerbrute-python')}")
        result = subprocess.run(command + ["--help"], text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--version", result.stdout)
        result = subprocess.run(command + ["version"], text=True, capture_output=True, timeout=15)
        self.assertNotEqual(result.returncode, 0)

    def test_flag_names_and_placement(self) -> None:
        parser = cli._arguments()
        for arguments in (
            ["-D", "example.test", "-W", "users.txt", "-O", "out.txt", "-T", "2", "-V", "-S", "userenum"],
            ["userenum", "--domain", "example.test", "--wordlist", "users.txt",
             "--output", "out.txt", "--threads", "2", "--verbose", "--safe"],
        ):
            with self.subTest(arguments=arguments):
                args = parser.parse_args(arguments)
                self.assertEqual((args.domain, args.wordlist, args.output, args.threads),
                                 ("example.test", "users.txt", "out.txt", 2))
                self.assertTrue(args.verbose)
                self.assertTrue(args.safe)
        for arguments in (
            ["userenum", "-d", "example.test"],
            ["userenum", "-o", "out.txt"],
            ["userenum", "-t", "2"],
            ["userenum", "-v"],
            ["userenum", "-h"],
            ["userenum", "--dc", "example.test"],
            ["passwordspray", "--user-as-pass"],
            ["userenum", "users.txt"],
        ):
            with self.subTest(arguments=arguments), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    parser.parse_args(arguments)
                self.assertEqual(error.exception.code, 2)

    def test_wordlist_required_and_uppercase_help(self) -> None:
        command = [sys.executable, "-m", "kerbrute_python"]
        missing = subprocess.run(
            command + ["userenum", "-D", "example.test"],
            text=True, capture_output=True, timeout=15,
        )
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("--wordlist is required", missing.stderr)
        for arguments in (["-H"], ["userenum", "-H"]):
            with self.subTest(arguments=arguments):
                result = subprocess.run(command + arguments, text=True, capture_output=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("-W, --wordlist WORDLIST", result.stdout)

    def run_cli(self, server: MockKDC, *arguments: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [
                sys.executable, "-m", "kerbrute_python", "-D", "example.test",
                "--domain-controller", f"127.0.0.1:{server.endpoint.port}", *arguments,
            ],
            text=True,
            capture_output=True,
            timeout=15,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )

    def test_all_commands(self) -> None:
        with tempfile.TemporaryDirectory() as directory, MockKDC() as server:
            root = Path(directory)
            usernames = root / "input.txt"
            usernames.write_text("Alice\nALICE\nmissing\n", encoding="utf-8")
            output = root / "users.txt"
            result = self.run_cli(server, "userenum", "-O", str(output), "-W", str(usernames))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(output.read_text(), "alice\n")
            self.assertIn("Tested 2 usernames (1 valid)", result.stdout)
            self.assertNotIn("Progress:", result.stderr)

            result = self.run_cli(server, "-W", str(usernames), "userenum")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Tested 2 usernames (1 valid)", result.stdout)

            log = root / "spray.log"
            result = self.run_cli(
                server, "passwordspray", "-O", str(log), "--wordlist", str(usernames), PASSWORD
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("VALID LOGIN", result.stdout)
            self.assertIn("VALID LOGIN", log.read_text())

            passwords = root / "passwords.txt"
            passwords.write_text(f"wrong\n{PASSWORD}\nwrong-again\n", encoding="utf-8")
            result = self.run_cli(server, "bruteuser", "-T", "1", "-W", str(passwords), "alice")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Tested 2 logins (1 successes)", result.stdout)

            combos = root / "combos.txt"
            combos.write_text(f"alice:wrong\nalice:{PASSWORD}\n", encoding="utf-8")
            result = self.run_cli(server, "bruteforce", "-W", str(combos))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Tested 2 logins (1 successes)", result.stdout)

    def test_file_line_count_matches_reader_with_crlf_and_bare_cr(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.txt"
            path.write_bytes(b"alice\r\nbob\rcarol\nlast")
            stop = threading.Event()
            items = queue.Queue()
            cli._read_input(str(path), items, stop)
            lines = [items.get_nowait(), items.get_nowait(), items.get_nowait()]
            self.assertEqual(lines, ["alice", "bob\rcarol", "last"])
            self.assertEqual(cli._count_lines(path, stop), len(lines))
            self.assertIsInstance(items.get_nowait(), cli.InputEnd)

    def test_safe_mode_preserves_partial_results(self) -> None:
        with tempfile.TemporaryDirectory() as directory, MockKDC() as server:
            root = Path(directory)
            usernames = root / "input.txt"
            usernames.write_text("alice\nlocked\nmissing\n", encoding="utf-8")
            output = root / "users.txt"
            output.write_text("old\n", encoding="utf-8")
            result = self.run_cli(
                server, "userenum", "-S", "-T", "1", "-O", str(output), "-W", str(usernames)
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("KDC_ERR_CLIENT_REVOKED", result.stderr)
            self.assertEqual(output.read_text(), "old\n")
            self.assertEqual(Path(f"{output}.partial").read_text(), "alice\n")
            self.assertEqual(server.requests, 2)

    def test_rejects_output_or_hash_that_overwrites_input(self) -> None:
        with tempfile.TemporaryDirectory() as directory, MockKDC() as server:
            path = Path(directory) / "input.txt"
            path.write_text("alice\n", encoding="utf-8")
            for option in ("-O", "--hash-file"):
                with self.subTest(option=option):
                    result = self.run_cli(server, "userenum", option, str(path), "-W", str(path))
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("conflicts", result.stderr)
                    self.assertEqual(path.read_text(), "alice\n")
            self.assertEqual(server.requests, 0)

    def test_hash_output_and_delay(self) -> None:
        with tempfile.TemporaryDirectory() as directory, MockKDC() as server:
            root = Path(directory)
            path = root / "input.txt"
            path.write_text("nopa\nmissing\n", encoding="utf-8")
            hashes = root / "hashes.txt"
            result = self.run_cli(
                server, "userenum", "-T", "4", "--delay", "100", "--hash-file",
                str(hashes), "-W", str(path),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("using one worker", result.stdout)
            self.assertTrue(hashes.read_text().startswith("$krb5asrep$23$nopa@EXAMPLE.TEST:"))
            self.assertGreaterEqual(server.request_times[1] - server.request_times[0], 0.09)

    def test_user_as_pass_and_safe_bruteuser(self) -> None:
        with tempfile.TemporaryDirectory() as directory, MockKDC() as server:
            root = Path(directory)
            usernames = root / "input.txt"
            usernames.write_text("alice\n", encoding="utf-8")
            server.password = "alice"
            for flag in ("-U", "--user-as-password"):
                with self.subTest(flag=flag):
                    result = self.run_cli(server, "passwordspray", flag, "-W", str(usernames))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("alice@example.test:alice", result.stdout)
            result = self.run_cli(server, "bruteuser", "-W", str(usernames), "locked")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("KDC_ERR_CLIENT_REVOKED", result.stderr)

    def test_stdin_userenum(self) -> None:
        with tempfile.TemporaryDirectory() as directory, MockKDC() as server:
            output = Path(directory) / "users.txt"
            result = subprocess.run(
                [
                    sys.executable, "-m", "kerbrute_python", "userenum", "-D", "example.test",
                    "--domain-controller", f"127.0.0.1:{server.endpoint.port}",
                    "-O", str(output), "-W", "-",
                ],
                input="alice\nALICE\nmissing\n", text=True, capture_output=True, timeout=15,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(output.read_text(), "alice\n")
            self.assertIn("Tested 2 usernames (1 valid)", result.stdout)

    def test_interruption_unblocks_open_stdin_and_saves_partial(self) -> None:
        with tempfile.TemporaryDirectory() as directory, MockKDC() as server:
            output = Path(directory) / "users.txt"
            script = (
                "import signal,sys,threading;"
                "from kerbrute_python.cli import main;"
                "threading.Timer(1.0, lambda: signal.raise_signal(signal.SIGINT)).start();"
                "sys.exit(main(sys.argv[1:]))"
            )
            process = subprocess.Popen(
                [
                    sys.executable, "-c", script, "userenum", "-D", "example.test",
                    "--domain-controller", f"127.0.0.1:{server.endpoint.port}",
                    "-O", str(output), "-W", "-",
                ],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            )
            try:
                process.wait(timeout=8)
                self.assertNotEqual(process.returncode, 0)
                self.assertTrue(Path(f"{output}.partial").exists())
                self.assertFalse(output.exists())
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                for stream in (process.stdin, process.stdout, process.stderr):
                    if stream is not None:
                        stream.close()

    def test_output_failure_saves_partial(self) -> None:
        with tempfile.TemporaryDirectory() as directory, MockKDC() as server:
            root = Path(directory)
            input_path = root / "input.txt"
            input_path.write_text("alice\n", encoding="utf-8")
            output_path = root / "output.txt"
            output_path.write_text("previous\n", encoding="utf-8")
            calls = 0

            def failing_write(path, users):
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise OSError("simulated failure")
                write_usernames(path, users)

            with patch.object(cli, "write_usernames", side_effect=failing_write):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    result = cli.main([
                        "userenum", "-D", "example.test", "--domain-controller",
                        f"127.0.0.1:{server.endpoint.port}",
                        "-O", str(output_path), "-W", str(input_path),
                    ])
            self.assertNotEqual(result, 0)
            self.assertEqual(output_path.read_text(), "previous\n")
            self.assertEqual(Path(f"{output_path}.partial").read_text(), "alice\n")


if __name__ == "__main__":
    unittest.main()
