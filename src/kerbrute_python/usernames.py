"""Username handling adapted from Kerbrute, licensed under Apache-2.0."""

import os
import sqlite3
import tempfile
from pathlib import Path


def format_username(username: str) -> str:
    if not username:
        raise ValueError("Bad username: blank")
    parts = username.split("@")
    if len(parts) > 2:
        raise ValueError("Bad username: too many @ signs")
    return parts[0]


def format_combo(combo: str) -> tuple[str, str]:
    username, separator, password = combo.partition(":")
    if not separator:
        raise ValueError("Bad format: missing ':'")
    username = format_username(username)
    if not username:
        raise ValueError("Bad username: blank")
    if not password:
        raise ValueError("Password is blank")
    return username, password


class SeenUsernames:
    """Track case-insensitive candidates without storing the list in memory."""

    def __init__(self) -> None:
        self._directory = tempfile.TemporaryDirectory(prefix="kerbrute-userenum-")
        try:
            self._connection = sqlite3.connect(Path(self._directory.name) / "seen.db")
        except sqlite3.Error:
            self._directory.cleanup()
            raise
        try:
            self._connection.execute("CREATE TABLE seen (username TEXT PRIMARY KEY)")
        except sqlite3.Error:
            self._connection.close()
            self._directory.cleanup()
            raise
        self._pending = 0

    def add(self, username: str) -> bool:
        cursor = self._connection.execute(
            "INSERT INTO seen (username) VALUES (?) ON CONFLICT DO NOTHING",
            (username.lower(),),
        )
        added = cursor.rowcount == 1
        if added:
            self._pending += 1
            if self._pending == 5000:
                self._connection.commit()
                self._pending = 0
        return added

    def close(self) -> None:
        try:
            self._connection.close()
        finally:
            self._directory.cleanup()

    def __enter__(self) -> "SeenUsernames":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def validate_output(input_path: Path, output_path: Path) -> None:
    for path in (output_path, Path(f"{output_path}.partial")):
        if path.resolve() == input_path.resolve() or (
            path.exists() and input_path.exists() and os.path.samefile(path, input_path)
        ):
            raise ValueError("username output must not overwrite the input list")
        if path.is_dir():
            raise ValueError(f"username output {str(path)!r} is a directory")


def write_usernames(path: Path, usernames: set[str]) -> None:
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=path.parent,
            prefix=".kerbrute-users-", delete=False,
        ) as output:
            temporary_path = Path(output.name)
            for username in sorted({user.lower() for user in usernames}):
                output.write(f"{username}\n")
        os.replace(temporary_path, path)
    finally:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()
