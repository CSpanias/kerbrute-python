"""Tests for Apache-2.0 licensed username handling."""

import os
import tempfile
import unittest
from pathlib import Path

from kerbrute_python.usernames import SeenUsernames, format_combo, format_username
from kerbrute_python.usernames import validate_output, write_usernames


class UsernameTests(unittest.TestCase):
    def test_normalization_and_combo_parsing(self) -> None:
        self.assertEqual(format_username("Alice@example.test"), "Alice")
        self.assertEqual(format_combo("Alice@example.test:p:a"), ("Alice", "p:a"))
        for value in ("", "a@b@c"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                format_username(value)
        for value in ("alice", "alice:", "@example.test:pw"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                format_combo(value)

    def test_duplicate_detection_is_case_insensitive(self) -> None:
        with SeenUsernames() as seen:
            self.assertTrue(seen.add("Alice"))
            self.assertFalse(seen.add("ALICE"))
            self.assertTrue(seen.add("Bob"))
            for index in range(5000):
                self.assertTrue(seen.add(f"user{index}"))
            self.assertFalse(seen.add("USER0"))

    def test_sorted_unique_output_and_input_protection(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "input.txt"
            input_path.write_text("Alice\n", encoding="utf-8")
            output = root / "users.txt"
            validate_output(input_path, output)
            write_usernames(output, {"Bob", "alice", "ALICE"})
            self.assertEqual(output.read_bytes(), b"alice\nbob\n")
            with self.assertRaises(ValueError):
                validate_output(input_path, input_path)
            partial = root / "other.txt.partial"
            os.link(input_path, partial)
            with self.assertRaises(ValueError):
                validate_output(input_path, root / "other.txt")


if __name__ == "__main__":
    unittest.main()
