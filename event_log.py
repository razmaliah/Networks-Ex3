"""The run log (protocol.md, section 9): one JSON object per line.

The dashboard reads it together with the PCAP: losses appear only here, because a dropped message is never sent.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any


class EventLog:
    """Writes events to a file. Safe to use from the main thread and the send-queue thread together."""

    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        # Line buffering: every event reaches the disk at once, also if the program is killed in the middle.
        self._file = path.open("w", encoding="utf-8", newline="\n", buffering=1)
        self._lock = threading.Lock()
        # Both clocks are read once. Every event time is computed from the monotonic clock, so the order of the
        # events is correct even if the computer's clock is adjusted during the run.
        self._start_wall = time.time()
        self._start = time.perf_counter()

    def write(self, event: str, conn: int | None, **fields: Any) -> None:
        with self._lock:
            if self._file.closed:
                return
            elapsed = time.perf_counter() - self._start
            record = {"time": round(self._start_wall + elapsed, 6), "t": round(elapsed, 6),
                      "conn": conn, "event": event, **fields}
            self._file.write(json.dumps(record, ensure_ascii=False) + "\n")

    def close(self) -> None:
        with self._lock:
            self._file.close()


def default_log_path(side: str) -> Path:
    """logs/client_20261229_101500.jsonl: a new file for each run, so an old log is never overwritten."""
    return Path("logs") / f"{side}_{datetime.now():%Y%m%d_%H%M%S}.jsonl"
