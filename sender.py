"""The sending side of a transfer: segmentation, sliding window, timer and retransmission (protocol.md, 4 to 6).

This class only decides what to send and when. Reading from the socket and waiting are done in client.py, so the
rules can be tested without a network.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable

from congestion import CongestionControl, WindowChange
from event_log import EventLog
from messages import DATA, STATUS_GAP, STATUS_NEW, Message, encode
from network_sim import SimulatedNetwork, Transmission

DUPLICATE_ACKS_FOR_LOSS = 3
MAX_ATTEMPTS = 10  # consecutive attempts of the same message, before giving up


class TransferError(Exception):
    """The transfer cannot continue. The text is shown to the user."""


@dataclass
class Segment:
    """A message that was sent and not acknowledged yet."""

    offset: int  # position of its first byte in the file
    data: bytes
    first_sent: float
    attempts: int = 0


@dataclass
class Statistics:
    transmissions: int = 0
    dropped: int = 0
    retransmissions: int = 0
    timeouts: int = 0
    fast_retransmits: int = 0
    size_changes: int = 0


class Sender:
    def __init__(self, conn: int, payload: bytes, max_msg_size: int, window_size: int, rwnd: int, timeout: float,
                 congestion: CongestionControl, network: SimulatedNetwork, log: EventLog,
                 report: Callable[[str], None] = lambda text: None, clock: Callable[[], float] = time.perf_counter):
        self._conn = conn
        self._payload = payload
        self._max_msg_size = max_msg_size
        self._window_size = window_size
        self._rwnd = rwnd
        self._timeout = timeout
        self._congestion = congestion
        self._network = network
        self._log = log
        self._report = report
        self._clock = clock

        self._size_ver = 0
        self._unacknowledged: dict[int, Segment] = {}  # by sequence number, oldest first
        self._base = 0          # sequence number of the oldest unacknowledged message (or of the next one to send)
        self._base_offset = 0   # the first byte of the file that was not acknowledged
        self._next_seq = 0
        self._next_offset = 0   # the first byte of the file that was not cut into a message yet

        self._duplicate_acks = 0
        self._recover_until = -1  # after a loss: the highest message sent before it was detected
        self._timeouts_in_a_row = 0
        self.deadline: float | None = None  # when the timer expires; None while it is stopped
        self.stats = Statistics()
        self._log_window([WindowChange(0, congestion.window, "start")])

    @property
    def is_done(self) -> bool:
        return self._base_offset == len(self._payload)

    @property
    def last_acknowledged(self) -> int:
        return self._base - 1

    # ------------------------------------------------------------ sending

    def fill_window(self) -> None:
        """Sends new messages for as long as the window allows."""
        while len(self._unacknowledged) < self._allowed_in_flight() and self._next_offset < len(self._payload):
            data = self._payload[self._next_offset:self._next_offset + self._max_msg_size]
            seq = self._next_seq
            self._unacknowledged[seq] = Segment(self._next_offset, data, first_sent=self._clock())
            self._next_seq += 1
            self._next_offset += len(data)
            self._transmit(seq)

    def _allowed_in_flight(self) -> int:
        return max(1, min(self._window_limit(), int(self._congestion.window)))

    def _window_limit(self) -> int:
        """The limits that do not depend on congestion: of the user and of the server."""
        return min(self._window_size, self._rwnd)

    def _transmit(self, seq: int) -> None:
        segment = self._unacknowledged[seq]
        segment.attempts += 1
        datagram = encode(DATA, self._conn, segment.data, seq=seq, len=len(segment.data), attempt=segment.attempts,
                          size_ver=self._size_ver)
        self.stats.transmissions += 1
        self.stats.retransmissions += segment.attempts > 1
        item = Transmission(self._conn, seq, segment.attempts, self._size_ver, len(segment.data), datagram)
        if not self._network.transmit(item):
            self.stats.dropped += 1
            self._report(f"message {seq} (attempt {segment.attempts}) dropped by the simulated network")
        if self.deadline is None:
            self._restart_timer()

    def _restart_timer(self) -> None:
        self.deadline = self._clock() + self._timeout

    # ------------------------------------------------------------ events

    def on_ack(self, message: Message) -> None:
        ack, is_current_size = message["ack"], message["size_ver"] == self._size_ver
        if ack >= self._next_seq:
            self._log.write("IGNORED", self._conn, reason=f"ACK {ack} for a message that was not sent")
            return
        rtt_ms = self._measure_rtt(message)
        self._log.write("ACK", self._conn, ack=ack, **{"for": message["for"]}, status=message["status"],
                        **({} if rtt_ms is None else {"rtt_ms": round(rtt_ms, 3)}))
        if rtt_ms is not None:
            self._congestion.measured_rtt(rtt_ms)
        self._rwnd = message["rwnd"]

        advanced = ack >= self._base
        if advanced:
            self._advance_to(ack)
            if self._base > self._recover_until:  # no growth until everything that was lost is repaired
                self._log_window(self._congestion.on_ack(self._window_limit()), ack=ack)
        elif ack == self._base - 1 and message["status"] == STATUS_GAP and is_current_size and self._unacknowledged:
            self._duplicate_acks += 1
            if self._duplicate_acks == DUPLICATE_ACKS_FOR_LOSS and self._base > self._recover_until:
                self._fast_retransmit(ack)
        # An older ACK that arrived late changes nothing.

        if message["size_ver"] > self._size_ver:
            self._cut_again(message["max_msg_size"], message["size_ver"])
        elif advanced and self._unacknowledged and self._base <= self._recover_until:
            # The retransmission arrived, and the ACK stopped at another message that was lost at the same time.
            self._transmit(self._base)
        self.fill_window()

    def on_timeout(self) -> None:
        """The oldest message was not acknowledged in time."""
        self._timeouts_in_a_row += 1
        if self._timeouts_in_a_row >= MAX_ATTEMPTS:
            raise TransferError(f"message {self._base} was not acknowledged after {MAX_ATTEMPTS} attempts")
        self.stats.timeouts += 1
        self._log.write("TIMEOUT", self._conn, seq=self._base)
        self._report(f"timeout on message {self._base}, sending it again")
        self._log_window(self._congestion.on_timeout(), seq=self._base)
        self._start_recovery()

    def _advance_to(self, ack: int) -> None:
        for seq in range(self._base, ack + 1):
            segment = self._unacknowledged.pop(seq)
            self._base_offset = segment.offset + len(segment.data)
        self._base = ack + 1
        self._duplicate_acks = 0
        self._timeouts_in_a_row = 0
        if self._unacknowledged:
            self._restart_timer()  # now for the next oldest message
        else:
            self.deadline = None

    def _fast_retransmit(self, ack: int) -> None:
        self.stats.fast_retransmits += 1
        self._log.write("FAST_RETRANSMIT", self._conn, seq=self._base, ack=ack)
        self._report(f"{DUPLICATE_ACKS_FOR_LOSS} duplicate ACKs for {ack}, sending message {self._base} again")
        self._log_window(self._congestion.on_loss(), seq=self._base, ack=ack)
        self._start_recovery()

    def _start_recovery(self) -> None:
        self._recover_until = self._next_seq - 1
        self._duplicate_acks = 0
        self._transmit(self._base)
        self._restart_timer()

    def _cut_again(self, max_msg_size: int, size_ver: int) -> None:
        """The server changed the maximum size: everything that was not acknowledged is cut by the new size.

        Without this, a message that was cut by a larger old size could be retransmitted above the new limit.
        """
        self._network.cancel_waiting()
        self._log.write("SIZE", self._conn, old=self._max_msg_size, new=max_msg_size, size_ver=size_ver)
        self._report(f"maximum message size changed from {self._max_msg_size} to {max_msg_size}, "
                     f"continuing from message {self._base}")
        self.stats.size_changes += 1
        self._max_msg_size, self._size_ver = max_msg_size, size_ver
        self._unacknowledged.clear()
        self._next_seq, self._next_offset = self._base, self._base_offset
        self._duplicate_acks = 0
        self._recover_until = -1
        self.deadline = None

    def _measure_rtt(self, message: Message) -> float | None:
        """RTT in ms of the message that caused this ACK, only if it was sent once (otherwise it is unknown which copy
        was acknowledged)."""
        segment = self._unacknowledged.get(message["for"])
        if segment is None or segment.attempts != 1 or message["status"] not in (STATUS_NEW, STATUS_GAP):
            return None
        return (self._clock() - segment.first_sent) * 1000

    def _log_window(self, changes: list[WindowChange], **reference: int) -> None:
        """Writes every change of the congestion window, with the message or the ACK that caused it."""
        for change in changes:
            details = {name: round(value, 3) for name, value in change.details.items()}
            self._log.write("WINDOW", self._conn, old=round(change.old, 3), new=round(change.new, 3), cause=change.cause,
                            **reference, **details)
