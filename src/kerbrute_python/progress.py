"""Live progress display, licensed under MIT."""

from datetime import timedelta
import sys

from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
)


class EnumProgress:
    def __init__(self, console: Console, total: int | None) -> None:
        self._progress = Progress(
            SpinnerColumn(),
            TextColumn("[cyan]Enumerating"),
            BarColumn(),
            TaskProgressColumn(),
            MofNCompleteColumn(),
            TextColumn(
                "{task.fields[tested]} tested | {task.fields[valid]} valid | "
                "{task.fields[rate]:.1f} tests/s | ETA {task.fields[eta]}"
            ),
            console=console,
            transient=True,
            disable=not console.is_terminal,
            redirect_stdout=console.is_terminal and sys.stdout.isatty(),
            redirect_stderr=False,
        )
        self._total = total
        self._task = self._progress.add_task(
            "Enumerating", total=total, tested=0, valid=0, rate=0.0, eta="unknown",
        )

    def __enter__(self) -> "EnumProgress":
        self._progress.start()
        return self

    def update(self, completed: int, tested: int, valid: int, elapsed: float) -> None:
        rate = tested / elapsed if elapsed > 0 else 0.0
        eta = "unknown"
        if self._total is not None and completed > 0:
            seconds = max(0, round(elapsed * (self._total - completed) / completed))
            eta = str(timedelta(seconds=seconds))
        self._progress.update(
            self._task, completed=completed, tested=tested, valid=valid, rate=rate, eta=eta,
        )

    def print(self, message: str) -> None:
        self._progress.console.print(message, markup=False, highlight=False)

    def __exit__(self, *_: object) -> None:
        self._progress.stop()
