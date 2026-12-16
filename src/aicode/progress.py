"""Live terminal spinner and continuous elapsed-seconds timer."""

from __future__ import annotations

import sys
import threading
import time
from typing import TextIO

_UTF_FRAMES = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
_ASCII_FRAMES = ("|", "/", "-", "\\")


class TerminalProgress:
    """Context manager displaying a live loader and elapsed seconds on stderr."""

    def __init__(
        self,
        initial_message: str = "Scanning project...",
        stream: TextIO | None = None,
        enabled: bool | None = None,
        interval: float = 0.1,
    ) -> None:
        self.stream: TextIO = stream if stream is not None else sys.stderr
        if enabled is None:
            self.enabled = hasattr(self.stream, "isatty") and self.stream.isatty()
        else:
            self.enabled = enabled
        self.interval = max(0.02, interval)
        self._message = initial_message
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._start_time = 0.0
        self._elapsed_final: float | None = None
        self._last_len = 0
        self._frames = self._select_frames()

    def _select_frames(self) -> tuple[str, ...]:
        encoding = (getattr(self.stream, "encoding", "") or "").lower()
        return _UTF_FRAMES if "utf" in encoding else _ASCII_FRAMES

    def update(self, message: str) -> None:
        """Update the current status label shown next to the timer."""
        with self._lock:
            self._message = message

    @property
    def elapsed(self) -> float:
        """Elapsed seconds since start()."""
        if self._elapsed_final is not None:
            return self._elapsed_final
        return time.perf_counter() - self._start_time if self._start_time else 0.0

    def _write_frame(self, frame: str) -> None:
        elapsed = time.perf_counter() - self._start_time
        with self._lock:
            msg = self._message
        text = f"{frame} {msg} {elapsed:.1f}s"
        padding = " " * max(0, self._last_len - len(text))
        self._last_len = max(self._last_len, len(text))
        try:
            self.stream.write(f"\r{text}{padding}")
            self.stream.flush()
        except OSError:
            pass

    def _clear_line(self) -> None:
        if self._last_len <= 0:
            return
        try:
            self.stream.write("\r" + (" " * self._last_len) + "\r")
            self.stream.flush()
        except OSError:
            pass
        self._last_len = 0

    def _loop(self) -> None:
        idx = 0
        while not self._stop_event.is_set():
            self._write_frame(self._frames[idx % len(self._frames)])
            idx += 1
            self._stop_event.wait(self.interval)

    def start(self) -> TerminalProgress:
        self._start_time = time.perf_counter()
        self._elapsed_final = None
        if not self.enabled:
            return self
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> float:
        elapsed = time.perf_counter() - self._start_time if self._start_time else 0.0
        self._elapsed_final = elapsed
        if self.enabled:
            self._stop_event.set()
            if self._thread is not None:
                self._thread.join(timeout=0.5)
                self._thread = None
            self._clear_line()
        return elapsed

    def __enter__(self) -> TerminalProgress:
        return self.start()

    def __exit__(self, *_exc: object) -> None:
        self.stop()
