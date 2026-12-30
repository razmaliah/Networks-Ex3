"""CUBIC and Compound: the formulas of the assignment, with a clock that the test controls."""

import pytest

from congestion import ALGORITHMS, Compound, Cubic

LIMIT = 64


class Clock:
    now = 100.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


def acks(algorithm, count, limit=LIMIT):
    return [change for _ in range(count) for change in algorithm.on_ack(limit)]


def after_loss(clock, window):
    """A CUBIC that had one loss, at a window of `window`."""
    cubic = Cubic(clock)
    cubic.cwnd = window
    cubic.on_loss()
    return cubic


# ---------------------------------------------------------------- both

@pytest.mark.parametrize("algorithm", ALGORITHMS.values())
def test_slow_start_doubles_every_round(algorithm, clock):
    algorithm = algorithm(clock)
    sizes = [algorithm.window]
    for _ in range(5):
        acks(algorithm, int(algorithm.window))   # one round: an ACK for each message of the window
        sizes.append(algorithm.window)
    assert sizes == [2, 4, 8, 16, 32, 64]


@pytest.mark.parametrize("algorithm", ALGORITHMS.values())
def test_window_stays_inside_the_limit(algorithm, clock):
    algorithm = algorithm(clock)
    for limit in (4, 64):
        for _ in range(500):
            clock.now += 0.05
            algorithm.measured_rtt(50)
            algorithm.on_ack(limit)
            assert algorithm.window <= limit + 1e-9
        assert algorithm.window == pytest.approx(limit)
        algorithm.on_loss()
        assert algorithm.window < limit


@pytest.mark.parametrize("algorithm", ALGORITHMS.values())
def test_timeout_returns_to_one_and_then_slow_start(algorithm, clock):
    algorithm = algorithm(clock)
    acks(algorithm, 38)
    assert algorithm.window == 40
    (change,) = algorithm.on_timeout()
    assert (change.old, change.new, change.cause) == (40, 1, "timeout")
    threshold = algorithm.ssthresh
    assert threshold == 40 * algorithm.BETA
    assert algorithm.on_timeout() == []          # the retransmission was lost as well: nothing left to reduce
    assert algorithm.ssthresh == threshold       # and the size before the congestion is not forgotten
    assert [change.cause for change in acks(algorithm, 3)] == ["slow_start"] * 3
    assert algorithm.window == 4


@pytest.mark.parametrize("algorithm", ALGORITHMS.values())
def test_changes_form_a_chain(algorithm, clock):
    """Each change starts where the previous one ended, so the log is enough to draw the window."""
    algorithm = algorithm(clock)
    changes, window = [], algorithm.window
    for step in range(400):
        clock.now += 0.01
        algorithm.measured_rtt(40 + step % 25)
        event = {150: algorithm.on_loss, 250: algorithm.on_timeout}.get(step, lambda: algorithm.on_ack(LIMIT))
        changes += event()
    for change in changes:
        assert change.old == window
        window = change.new
    assert window == algorithm.window


# ---------------------------------------------------------------- CUBIC

def test_cubic_loss(clock):
    cubic = Cubic(clock)
    acks(cubic, 38)
    (change,) = cubic.on_loss()
    assert (change.old, change.new, change.cause) == (40, 28, "loss")
    assert cubic.wmax == 40


@pytest.mark.parametrize("seconds, expected", [
    # Wmax = 40, so K = cbrt(40 * 0.3 / 0.4) = cbrt(30) = 3.107 s
    (0, 28), (1, 36.257), (2, 39.458), (3.107, 40), (4, 40.285), (5, 42.713),
])
def test_cubic_formula(clock, seconds, expected):
    cubic = after_loss(clock, 40)
    clock.now += seconds
    cubic.on_ack(LIMIT)
    assert cubic.cwnd == pytest.approx(expected, abs=0.001)


def test_cubic_without_a_loss_grows_from_where_slow_start_ended(clock):
    cubic = Cubic(clock)
    cubic.ssthresh = 10
    acks(cubic, 9)
    assert (cubic.cwnd, cubic.wmax) == (10, 10)
    clock.now += 2
    cubic.on_ack(LIMIT)
    assert cubic.cwnd == pytest.approx(10 + 0.4 * 2 ** 3)


# ---------------------------------------------------------------- Compound

def compound_at(clock, cwnd, dwnd, rtts):
    compound = Compound(clock)
    compound.cwnd, compound.dwnd, compound.ssthresh = cwnd, dwnd, cwnd
    for rtt in rtts:
        compound.measured_rtt(rtt)
    return compound


def test_compound_estimates_the_queue(clock):
    # Expected = 20/40, Actual = 20/50, so diff = (0.5 - 0.4) * 40 = 4 messages
    compound = compound_at(clock, 15, 5, [40, 60, 50])
    assert (compound.base_rtt, compound.rtt) == (40, 50)
    assert compound.queued_messages() == pytest.approx(4)


def test_compound_grows_while_the_delay_is_low(clock):
    compound = compound_at(clock, 16, 0, [50, 50])
    cwnd_change, dwnd_change = compound.on_ack(LIMIT)
    assert (cwnd_change.cause, dwnd_change.cause) == ("additive_increase", "delay_low")
    assert compound.cwnd == pytest.approx(16 + 1 / 16)
    assert compound.dwnd == pytest.approx(0.5 * (16 + 1 / 16) ** 0.75 - 1)


def test_compound_shrinks_when_the_delay_rises_even_without_a_loss(clock):
    compound = compound_at(clock, 20, 12, [40, 50])           # diff = 32 * (1 - 40/50) = 6.4, above the threshold
    changes = compound.on_ack(LIMIT)
    assert changes[-1].cause == "delay_high"
    assert compound.dwnd == pytest.approx(12 - 6.4, abs=0.02)
    assert compound.cwnd > 20                                 # the part that reacts to losses is not affected
    compound = compound_at(clock, 60, 1, [40, 80])
    compound.on_ack(LIMIT)
    assert compound.dwnd == 0                                 # never negative


def test_compound_checks_the_delay_once_in_a_round(clock):
    compound = compound_at(clock, 16, 0, [50])
    compound.on_ack(LIMIT)
    clock.now += 0.049
    assert [change.cause for change in compound.on_ack(LIMIT)] == ["additive_increase"]
    clock.now += 0.002
    assert [change.cause for change in compound.on_ack(LIMIT)] == ["additive_increase", "delay_low"]


def test_compound_loss_and_timeout(clock):
    compound = compound_at(clock, 20, 12, [40, 45])
    (change,) = compound.on_loss()
    assert (change.old, change.new, compound.cwnd, compound.dwnd) == (32, 16, 10, 6)
    assert {"cwnd", "dwnd", "rtt_ms", "base_rtt_ms"} <= change.details.keys()
    compound.on_timeout()
    assert (compound.cwnd, compound.dwnd) == (1, 0)
