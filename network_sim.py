"""The simulated network (protocol.md, section 7): loss and delay of DATA messages, before they are really sent.

On localhost nothing is lost and the delay is close to zero. The loss happens on the sending side on purpose: a
dropped message never reaches the network, so the log and the PCAP tell the same story.
"""

from __future__ import annotations

import random
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable

from config import JITTER_MS
from event_log import EventLog


@dataclass(frozen=True)
class Transmission:
    """One attempt to send one DATA message."""

    conn: int
    seq: int
    attempt: int
    size_ver: int
    length: int
    datagram: bytes

    def log_fields(self) -> dict[str, int]:
        return {"seq": self.seq, "attempt": self.attempt, "size_ver": self.size_ver, "len": self.length}


class SimulatedNetwork:
    """Drops or delays each transmission, and sends it from a thread of its own.

    A separate thread is what makes the window meaningful: if the client itself slept before each message, it could
    not read ACKs meanwhile and would have only one message on its way at any moment.
    """

    def __init__(self, send: Callable[[bytes], None], log: EventLog, loss_prob: float, delay_ms: float, seed: int,
                 drop: tuple[int, ...] = ()):
        self._send = send
        self._log = log
        self._loss_prob = loss_prob
        self._delay_ms = delay_ms
        self._seed = seed
        self._drop = frozenset(drop)

        self._queue: deque[tuple[float, Transmission]] = deque()  # (when to send, what), in order of sending
        self._last_send_time = 0.0
        self._closed = False
        self._changed = threading.Condition()  # guards everything above, and is held while sending
        self._thread = threading.Thread(target=self._send_when_due, name="send-queue", daemon=True)
        self._thread.start()

    def transmit(self, item: Transmission) -> bool:
        """Hands over one message. Returns False if the simulated network dropped it."""
        self._log.write("QUEUED", item.conn, **item.log_fields())
        # A generator of its own for each transmission: the result depends only on the message and not on how many
        # numbers were drawn before it, so CUBIC and Compound lose exactly the same messages.
        chance = random.Random(f"{self._seed}:{item.size_ver}:{item.seq}:{item.attempt}")
        is_lost = chance.random() < self._loss_prob
        if is_lost or (item.attempt == 1 and item.seq in self._drop):
            self._log.write("DROPPED", item.conn, **item.log_fields())
            return False

        with self._changed:
            if not self._delay_ms:
                self._send_now(item)
                return True
            delay = max(0.0, self._delay_ms + chance.uniform(-JITTER_MS, JITTER_MS)) / 1000
            # A queue, not independent delays: a message never overtakes the one before it.
            self._last_send_time = max(self._last_send_time, time.perf_counter() + delay)
            self._queue.append((self._last_send_time, item))
            self._changed.notify()
        return True

    def cancel_waiting(self) -> None:
        """Removes the messages that were not sent yet. After this returns, none of them can be sent anymore."""
        with self._changed:
            for _send_time, item in self._queue:
                self._log.write("CANCELLED", item.conn, **item.log_fields())
            self._queue.clear()

    def close(self) -> None:
        with self._changed:
            self._closed = True
            self._queue.clear()
            self._changed.notify()
        self._thread.join()

    def _send_now(self, item: Transmission) -> None:
        self._log.write("SENT", item.conn, **item.log_fields())
        self._send(item.datagram)

    def _send_when_due(self) -> None:
        """The thread: sleeps until the first message in the queue is due, sends it, and repeats."""
        while True:
            with self._changed:
                while not self._queue and not self._closed:
                    self._changed.wait()
                if self._closed:
                    return
                remaining = self._queue[0][0] - time.perf_counter()
                if remaining <= 0:
                    self._send_now(self._queue.popleft()[1])
                    continue
            # The lock is released while sleeping. The queue is checked again afterwards, since it may have been
            # cancelled; a message that was added meanwhile is always due later than the first one. time.sleep and
            # not wait(timeout), whose precision on Windows is about 15 ms, more than the jitter.
            time.sleep(remaining)
