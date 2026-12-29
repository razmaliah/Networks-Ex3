"""The receiving side of a transfer: ordering, cumulative ACKs and the maximum size (protocol.md, sections 4 and 5).

Like sender.py, this class has no socket: it gets messages and says how to answer them.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from messages import (RECEIVER_WINDOW, STATUS_DUPLICATE, STATUS_GAP, STATUS_NEW, STATUS_STALE, Message)

# Dynamic message size: after this many messages in order, move to the next percentage of the configured maximum.
MESSAGES_PER_SIZE = 20
SIZE_CYCLE_PERCENT = (100, 50, 75)


class Receiver:
    """Rebuilds the file. It is written to <output>.part, which gets its final name only after the SHA-256 check."""

    def __init__(self, output: Path, maximum_msg_size: int, dynamic: bool):
        self._output = output
        self._part = output.with_name(output.name + ".part")
        output.parent.mkdir(parents=True, exist_ok=True)
        self._file = self._part.open("wb")
        self._hash = hashlib.sha256()
        self.bytes_received = 0

        self._maximum_msg_size = maximum_msg_size
        self.dynamic = dynamic
        self.max_msg_size = maximum_msg_size
        self.size_ver = 0
        self._received_since_change = 0

        self.last_in_order = -1                 # the value of "ack"
        self._early: dict[int, bytes] = {}      # messages that arrived before an earlier one, by sequence number

    def on_data(self, message: Message) -> str | None:
        """Handles one DATA message. Returns its status, or None if it breaks the rules and gets no answer."""
        seq = message["seq"]
        if seq <= self.last_in_order:
            return STATUS_DUPLICATE
        if message["size_ver"] != self.size_ver or seq > self.last_in_order + RECEIVER_WINDOW:
            return STATUS_STALE
        if len(message.data) > self.max_msg_size:
            return None  # the client knows this size version, so it had to respect it
        if seq in self._early:
            return STATUS_DUPLICATE

        self._early[seq] = message.data
        if seq != self.last_in_order + 1:
            return STATUS_GAP
        while (data := self._early.pop(self.last_in_order + 1, None)) is not None:
            self._write(data)
        return STATUS_NEW

    def _write(self, data: bytes) -> None:
        self._file.write(data)
        self._hash.update(data)
        self.bytes_received += len(data)
        self.last_in_order += 1
        self._received_since_change += 1

    def update_size(self) -> tuple[int, int] | None:
        """Dynamic size: changes the maximum if it is time to. Returns (old, new) if it changed."""
        # Only with nothing stored ahead of a gap: after a change the client numbers those messages again.
        if not self.dynamic or self._received_since_change < MESSAGES_PER_SIZE or self._early:
            return None
        self._received_since_change = 0
        self.size_ver += 1
        old = self.max_msg_size
        percent = SIZE_CYCLE_PERCENT[self.size_ver % len(SIZE_CYCLE_PERCENT)]
        self.max_msg_size = max(1, self._maximum_msg_size * percent // 100)
        return old, self.max_msg_size

    def finish(self, fin: Message) -> dict[str, object]:
        """Compares the received file with the original. Returns the fields of FIN/ACK."""
        self._file.close()
        checksum = self._hash.hexdigest()
        is_identical = self.bytes_received == fin["bytes"] and checksum == fin["sha256"]
        if is_identical:
            self._part.replace(self._output)
        else:
            self._part.unlink(missing_ok=True)
        return {"ok": is_identical, "bytes": self.bytes_received, "sha256": checksum}

    def abandon(self) -> None:
        """The transfer stopped in the middle: a partial file is not left behind."""
        self._file.close()
        self._part.unlink(missing_ok=True)
