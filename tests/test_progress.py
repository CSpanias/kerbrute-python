"""Tests for the MIT-licensed progress display."""

import contextlib
import io
import unittest

from rich.console import Console

from kerbrute_python.progress import EnumProgress


class ProgressTests(unittest.TestCase):
    def test_nonterminal_output_has_no_progress_noise(self) -> None:
        output = io.StringIO()
        console = Console(file=output, force_terminal=False)
        with EnumProgress(console, 10) as progress:
            progress.update(5, 4, 1, 2.0)
            progress.print("[+] VALID USERNAME: alice@example.test")
        self.assertEqual(output.getvalue(), "[+] VALID USERNAME: alice@example.test\n")

    def test_terminal_preserves_messages_and_clears_live_display(self) -> None:
        output = io.StringIO()
        console = Console(file=output, force_terminal=True, width=160)
        with EnumProgress(console, 10) as progress:
            progress.update(5, 4, 1, 2.0)
            progress.print("[+] VALID USERNAME: alice@example.test")
        rendered = output.getvalue()
        self.assertIn("VALID USERNAME: alice@example.test", rendered)
        self.assertIn("5/10", rendered)
        self.assertIn("4 tested | 1 valid | 2.0 tests/s | ETA 0:00:02", rendered)
        self.assertIn("\r", rendered)

    def test_unknown_total_has_no_estimated_completion(self) -> None:
        output = io.StringIO()
        console = Console(file=output, force_terminal=True, width=160)
        with EnumProgress(console, None) as progress:
            progress.update(5, 5, 1, 2.0)
        self.assertIn("5 tested | 1 valid | 2.5 tests/s | ETA unknown", output.getvalue())

    def test_stdout_messages_coexist_with_live_progress(self) -> None:
        class Terminal(io.StringIO):
            def isatty(self) -> bool:
                return True

        terminal = Terminal()
        console = Console(file=terminal, force_terminal=True, width=160)
        with contextlib.redirect_stdout(terminal):
            with EnumProgress(console, 10) as progress:
                progress.update(1, 1, 1, 1.0)
                print("VALID USERNAME: alice")
                progress.update(2, 2, 2, 2.0)
                print("VALID USERNAME: bob")
        rendered = terminal.getvalue()
        self.assertEqual(rendered.count("VALID USERNAME: alice"), 1)
        self.assertEqual(rendered.count("VALID USERNAME: bob"), 1)
        self.assertIn("\r", rendered)


if __name__ == "__main__":
    unittest.main()
