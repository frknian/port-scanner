"""Thread-safe terminal progress bar for scan operations.

The bar renders on a single terminal line using carriage returns and is
updated from the scanner's completion loop. All public methods are
protected by a lock so the bar stays consistent even when callbacks are
invoked from multiple threads.
"""

from __future__ import annotations

import sys
import threading
import time
from typing import TextIO

BAR_WIDTH = 30
FILLED = "█"
EMPTY = "░"
# Redraw at most this often on interactive terminals to avoid flicker.
RENDER_INTERVAL = 0.05


def format_duration(seconds: float) -> str:
    """Human-friendly duration: '2.3s' below a minute, '1m05s' above."""
    if seconds < 0:
        seconds = 0.0
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, secs = divmod(int(seconds), 60)
    return f"{minutes}m{secs:02d}s"


class ProgressBar:
    """Real-time progress indicator with percentage, counts and ETA.

    Parameters:
        total: Number of work units (e.g. ports) to track.
        label: Text shown before the bar.
        width: Width of the bar itself in characters.
        stream: Output stream; defaults to stderr so stdout stays clean.
        enabled: When False every method becomes a cheap no-op.
        unit: Noun shown in the counter (e.g. 'ports', 'hosts').
    """

    def __init__(
        self,
        total: int,
        label: str = "",
        width: int = BAR_WIDTH,
        stream: TextIO | None = None,
        enabled: bool = True,
        unit: str = "ports",
    ) -> None:
        self.total = max(total, 1)
        self.label = label
        self.width = width
        self.stream = stream if stream is not None else sys.stderr
        self.enabled = enabled and total > 0
        self.unit = unit
        self._done = 0
        self._lock = threading.Lock()
        self._start = time.monotonic()
        self._last_render = 0.0
        # Throttle redraws only on real terminals; files/pipes get every
        # update which keeps the behaviour deterministic and testable.
        isatty = getattr(self.stream, "isatty", None)
        self._throttle = bool(isatty and isatty())
        if self.enabled:
            self._render(force=True)

    @property
    def done(self) -> int:
        """Number of completed work units."""
        return self._done

    def advance(self, steps: int = 1) -> None:
        """Mark ``steps`` work units as completed and redraw the bar."""
        if not self.enabled:
            return
        with self._lock:
            self._done = min(self._done + steps, self.total)
            self._render()

    def write(self, message: str) -> None:
        """Print a message above the bar without corrupting its line."""
        if not self.enabled:
            print(message)
            return
        with self._lock:
            self.stream.write(f"\r\033[K{message}\n")
            self._render(force=True)

    def finish(self) -> None:
        """Render the final 100% state and move to a fresh line."""
        if not self.enabled:
            return
        with self._lock:
            self._done = self.total
            self._render(force=True)
            self.stream.write("\n")
            self.stream.flush()

    # ------------------------------------------------------------------
    # internals
    # ------------------------------------------------------------------

    def _render(self, force: bool = False) -> None:
        now = time.monotonic()
        if (
            not force
            and self._throttle
            and now - self._last_render < RENDER_INTERVAL
            and self._done < self.total
        ):
            return
        self._last_render = now
        ratio = self._done / self.total
        filled = int(self.width * ratio)
        bar = FILLED * filled + EMPTY * (self.width - filled)
        elapsed = now - self._start
        prefix = f"{self.label} " if self.label else ""
        line = (
            f"\r\033[K{prefix}|{bar}| {ratio * 100:5.1f}% | "
            f"{self._done}/{self.total} {self.unit} | "
            f"elapsed {format_duration(elapsed)} | ETA {self._eta(elapsed)}"
        )
        self.stream.write(line)
        self.stream.flush()

    def _eta(self, elapsed: float) -> str:
        if self._done == 0:
            return "--"
        remaining = elapsed * (self.total - self._done) / self._done
        return format_duration(remaining)
