"""Congestion control: how many messages the client may have on their way at once (protocol.md, section 6).

Two algorithms with the same interface. The sender reports what happened (an ACK, a loss, a timeout), and gets back the
changes of the window, to write them to the log. Windows are measured in messages and may be fractions; the sender rounds down.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

INITIAL_WINDOW = 2.0
INITIAL_SSTHRESH = 64.0  # high on purpose: slow start should end because of a loss and not because of this number
MINIMUM_SSTHRESH = 2.0
WINDOW_AFTER_TIMEOUT = 1.0


@dataclass(frozen=True)
class WindowChange:
    old: float
    new: float
    cause: str
    details: dict[str, float] = field(default_factory=dict)  # the variables of the algorithm after the change


class CongestionControl:
    """What the two algorithms have in common: slow start, and measuring the RTT."""

    def __init__(self, clock: Callable[[], float] = time.perf_counter):
        self._clock = clock
        self.cwnd = INITIAL_WINDOW
        self.ssthresh = INITIAL_SSTHRESH
        self.rtt: float | None = None       # of the last message that was measured, in ms
        self.base_rtt: float | None = None  # the lowest one so far: the network without queues

    @property
    def window(self) -> float:
        return self.cwnd

    def measured_rtt(self, rtt_ms: float) -> None:
        self.rtt = rtt_ms
        self.base_rtt = rtt_ms if self.base_rtt is None else min(self.base_rtt, rtt_ms)

    def on_ack(self, limit: float) -> list[WindowChange]:
        """An ACK moved the window forward. The window does not grow above `limit`, what the client may really use:
        otherwise it would reach a size that was never tried on the network."""
        if self.cwnd < self.ssthresh:
            # One more for each ACK: two messages leave for every one that arrived, so the window doubles every RTT.
            return self._change("slow_start", cwnd=min(self.cwnd + 1, self.ssthresh, limit))
        return self._avoid_congestion(limit)

    def on_loss(self) -> list[WindowChange]:
        """Three duplicate ACKs: a message was lost, but later ones still arrive."""
        raise NotImplementedError

    def on_timeout(self) -> list[WindowChange]:
        """Nothing was acknowledged for a whole timeout."""
        raise NotImplementedError

    def _avoid_congestion(self, limit: float) -> list[WindowChange]:
        """Growth above ssthresh. This is where the algorithms differ."""
        raise NotImplementedError

    def _change(self, cause: str, **variables: float) -> list[WindowChange]:
        old = self.window
        before = {name: getattr(self, name) for name in variables}
        for name, value in variables.items():
            setattr(self, name, value)
        return [WindowChange(old, self.window, cause, self._details())] if before != variables else []

    def _details(self) -> dict[str, float]:
        return {"ssthresh": self.ssthresh}


class Cubic(CongestionControl):
    """The window is a cubic function of the time since the last congestion event:

        W(t) = C * (t - K)^3 + Wmax        K = cube root of (Wmax * (1 - BETA) / C)

    At t=0 this is BETA * Wmax, the window right after a loss, and at t=K it is back at Wmax.
    """

    C = 0.4
    BETA = 0.7

    def __init__(self, clock: Callable[[], float] = time.perf_counter):
        super().__init__(clock)
        self.wmax: float | None = None  # the window before the last congestion event
        self._k = 0.0
        self._event_time = 0.0

    def _avoid_congestion(self, limit: float) -> list[WindowChange]:
        if self.wmax is None:
            # Slow start ended without any loss, so there is no Wmax to return to: grow from here (K = 0).
            self.wmax, self._event_time = self.cwnd, self._clock()
        t = self._clock() - self._event_time
        target = self.C * (t - self._k) ** 3 + self.wmax
        return self._change("cubic", cwnd=max(self.cwnd, min(target, limit)))

    def on_loss(self) -> list[WindowChange]:
        self._remember_event()
        return self._change("loss", cwnd=self.BETA * self.cwnd)

    def on_timeout(self) -> list[WindowChange]:
        if self.cwnd > WINDOW_AFTER_TIMEOUT:
            self._remember_event()
        else:
            # The retransmission was lost too. Taking Wmax = 1 would forget the window that the network did carry.
            self._event_time = self._clock()
        return self._change("timeout", cwnd=WINDOW_AFTER_TIMEOUT)

    def _remember_event(self) -> None:
        self.wmax = self.cwnd
        self._k = (self.wmax * (1 - self.BETA) / self.C) ** (1 / 3)
        self._event_time = self._clock()
        self.ssthresh = max(self.BETA * self.cwnd, MINIMUM_SSTHRESH)

    def _details(self) -> dict[str, float]:
        return super()._details() | ({} if self.wmax is None else {"wmax": self.wmax})


class Compound(CongestionControl):
    """The window is the sum of two parts:

        cwnd    reacts to losses, like the classic TCP: +1 every RTT, half after a loss
        dwnd    reacts to delay: grows while the RTT is close to the lowest one, shrinks when messages wait in queues

    The estimated number of messages waiting in queues is

        diff = (Expected - Actual) * BaseRTT        Expected = wnd / BaseRTT        Actual = wnd / RTT
    """

    BETA = 0.5
    # The growth of the whole window in one RTT is ALPHA * wnd^POWER.
    ALPHA = 0.5
    POWER = 0.75
    GAMMA = 5.0  # more messages than this in the queues: dwnd shrinks

    def __init__(self, clock: Callable[[], float] = time.perf_counter):
        super().__init__(clock)
        self.dwnd = 0.0
        self._next_delay_check = 0.0

    @property
    def window(self) -> float:
        return self.cwnd + self.dwnd

    def _avoid_congestion(self, limit: float) -> list[WindowChange]:
        room = max(0.0, limit - self.window)
        changes = self._change("additive_increase", cwnd=self.cwnd + min(1 / self.window, room))
        if self.rtt is not None and self._clock() >= self._next_delay_check:
            self._next_delay_check = self._clock() + self.rtt / 1000  # once every RTT
            changes += self._react_to_delay(limit)
        return changes

    def _react_to_delay(self, limit: float) -> list[WindowChange]:
        diff = self.queued_messages()
        if diff >= self.GAMMA:
            return self._change("delay_high", dwnd=max(0.0, self.dwnd - diff))
        # Minus 1, because cwnd already adds 1 every RTT by itself.
        growth = max(0.0, self.ALPHA * self.window ** self.POWER - 1)
        return self._change("delay_low", dwnd=self.dwnd + min(growth, max(0.0, limit - self.window)))

    def queued_messages(self) -> float:
        expected, actual = self.window / self.base_rtt, self.window / self.rtt
        return (expected - actual) * self.base_rtt

    def on_loss(self) -> list[WindowChange]:
        self.ssthresh = max(self.BETA * self.cwnd, MINIMUM_SSTHRESH)
        return self._change("loss", cwnd=self.BETA * self.cwnd, dwnd=self.BETA * self.dwnd)

    def on_timeout(self) -> list[WindowChange]:
        if self.window > WINDOW_AFTER_TIMEOUT:  # otherwise the retransmission was lost too, see Cubic
            self.ssthresh = max(self.BETA * self.window, MINIMUM_SSTHRESH)
        return self._change("timeout", cwnd=WINDOW_AFTER_TIMEOUT, dwnd=0.0)

    def _details(self) -> dict[str, float]:
        details = super()._details() | {"cwnd": self.cwnd, "dwnd": self.dwnd}
        if self.rtt is not None:
            details |= {"rtt_ms": self.rtt, "base_rtt_ms": self.base_rtt, "diff": self.queued_messages()}
        return details


ALGORITHMS: dict[str, type[CongestionControl]] = {"cubic": Cubic, "compound": Compound}
