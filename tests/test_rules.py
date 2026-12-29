"""The rules of the sender and the receiver, one by one, without a network and with a clock that the test controls."""

import pytest

from event_log import EventLog
from messages import ACK, DATA, FIN, Message, decode
from receiver import MESSAGES_PER_SIZE, Receiver
from sender import MAX_ATTEMPTS, Sender, TransferError

# ---------------------------------------------------------------- receiver


def data(seq, content=b"x", size_ver=0):
    return Message(DATA, 1, {"seq": seq, "len": len(content), "attempt": 1, "size_ver": size_ver}, content)


@pytest.fixture
def receiver(tmp_path):
    receiver = Receiver(tmp_path / "out.bin", maximum_msg_size=20, dynamic=False)
    yield receiver
    receiver.abandon()


def test_receiver_acknowledges_only_what_is_in_order(receiver):
    """The example of the assignment: M0, then M2 while M1 is missing, then M1."""
    assert (receiver.on_data(data(0)), receiver.last_in_order) == ("new", 0)
    assert (receiver.on_data(data(2)), receiver.last_in_order) == ("gap", 0)
    assert (receiver.on_data(data(1)), receiver.last_in_order) == ("new", 2)


def test_receiver_ignores_what_it_already_has(receiver):
    receiver.on_data(data(0, b"first"))
    receiver.on_data(data(2, b"third"))
    assert receiver.on_data(data(0, b"other")) == "duplicate"  # already written
    assert receiver.on_data(data(2, b"other")) == "duplicate"  # stored and waiting
    receiver.on_data(data(1, b"second"))
    assert receiver.bytes_received == len(b"firstsecondthird")


def test_receiver_limits(receiver):
    assert receiver.on_data(data(0, b"x" * 21)) is None    # above the maximum size
    assert receiver.on_data(data(63)) == "gap"             # the last message inside a window of 64
    assert receiver.on_data(data(64)) == "stale"           # the first one outside it
    assert receiver.on_data(data(0, size_ver=1)) == "stale"


def test_dynamic_size_waits_until_there_is_no_gap(tmp_path):
    receiver = Receiver(tmp_path / "out.bin", maximum_msg_size=100, dynamic=True)
    for seq in range(MESSAGES_PER_SIZE - 1):
        receiver.on_data(data(seq))
        assert receiver.update_size() is None
    receiver.on_data(data(MESSAGES_PER_SIZE))
    receiver.on_data(data(MESSAGES_PER_SIZE + 2))
    receiver.on_data(data(MESSAGES_PER_SIZE - 1))
    assert receiver.update_size() is None          # enough messages, but one is stored after a gap
    receiver.on_data(data(MESSAGES_PER_SIZE + 1))
    assert receiver.update_size() == (100, 50)
    assert receiver.on_data(data(MESSAGES_PER_SIZE + 3, size_ver=0)) == "stale"
    receiver.abandon()


def test_a_different_file_is_not_saved(tmp_path):
    receiver = Receiver(tmp_path / "out.bin", maximum_msg_size=20, dynamic=False)
    receiver.on_data(data(0, b"abc"))
    result = receiver.finish(Message(FIN, 1, {"last_seq": 0, "bytes": 3, "sha256": "0" * 64}))
    assert result["ok"] is False
    assert list(tmp_path.iterdir()) == []


# ---------------------------------------------------------------- sender

class FakeNetwork:
    """Records what the sender hands over instead of sending it."""

    def __init__(self):
        self.sent = []

    def transmit(self, item):
        self.sent.append((item.seq, item.attempt, decode(item.datagram).data))
        return True

    def cancel_waiting(self):
        pass

    def take(self):
        sent, self.sent = [(seq, attempt) for seq, attempt, _data in self.sent], []
        return sent


class SenderLab:
    TIMEOUT = 5.0

    def __init__(self, tmp_path, payload=bytes(80), size=20, window=4):
        self.now = 100.0
        self.network = FakeNetwork()
        self.log = EventLog(tmp_path / "log.jsonl")
        self.sender = Sender(1, payload, size, window, 64, self.TIMEOUT, self.network, self.log, clock=lambda: self.now)
        self.sender.fill_window()

    def ack(self, ack, status="new", cause=0, size=20, size_ver=0):
        self.sender.on_ack(Message(ACK, 1, {"phase": "data", "ack": ack, "for": cause, "status": status,
                                           "max_msg_size": size, "size_ver": size_ver, "rwnd": 64}))


@pytest.fixture
def make_lab(tmp_path):
    labs = []

    def make(**settings):
        labs.append(SenderLab(tmp_path, **settings))
        return labs[-1]
    yield make
    for lab in labs:
        lab.log.close()


def test_segmentation_example_of_the_assignment(make_lab):
    """80 bytes with a maximum of 20 become M0, M1, M2, M3."""
    payload = bytes(range(80))
    lab = make_lab(payload=payload)
    assert lab.network.sent == [(i, 1, payload[20 * i:20 * i + 20]) for i in range(4)]
    lab.ack(3)
    assert lab.sender.is_done and lab.sender.deadline is None


def test_window_moves_only_by_acks(make_lab):
    lab = make_lab(payload=bytes(200), window=3)
    assert lab.network.take() == [(0, 1), (1, 1), (2, 1)]
    lab.ack(0)
    assert lab.network.take() == [(3, 1)]
    lab.ack(2)                                       # one ACK may cover several messages
    assert lab.network.take() == [(4, 1), (5, 1)]
    lab.ack(1)                                       # an old ACK
    lab.ack(2, "duplicate")                          # a duplicate that does not show a gap
    lab.ack(2, "stale")
    lab.ack(50)                                      # a message that was never sent
    assert lab.network.take() == []


def test_timer_follows_the_oldest_message(make_lab):
    lab = make_lab(payload=bytes(200))
    assert lab.sender.deadline == 105.0
    lab.now = 103.0
    lab.ack(0)
    assert lab.sender.deadline == 108.0              # restarted, now for message 1
    lab.now = 104.0
    lab.ack(0, "gap")
    assert lab.sender.deadline == 108.0              # an ACK that does not advance does not touch the timer
    lab.network.take()
    lab.now = 108.0
    lab.sender.on_timeout()
    assert lab.network.take() == [(1, 2)]            # only the oldest one, as attempt 2
    assert lab.sender.deadline == 113.0


def test_third_duplicate_ack_retransmits_once(make_lab):
    lab = make_lab(payload=bytes(400), window=8)
    lab.network.take()
    lab.ack(-1, "gap", cause=1)
    lab.ack(-1, "gap", cause=2)
    assert lab.network.take() == []
    lab.ack(-1, "gap", cause=3)
    assert lab.network.take() == [(0, 2)]
    for cause in range(4, 8):
        lab.ack(-1, "gap", cause=cause)
    assert lab.network.take() == []                  # still the same loss
    assert lab.sender.stats.fast_retransmits == 1


def test_two_losses_in_one_window(make_lab):
    """0 and 4 were lost. When 0 is repaired the ACK stops at 3, so 4 is sent again without waiting."""
    lab = make_lab(payload=bytes(400), window=8)
    for cause in (1, 2, 3):
        lab.ack(-1, "gap", cause=cause)
    lab.network.take()
    lab.ack(3, cause=0)
    assert lab.network.take() == [(4, 2), (8, 1), (9, 1), (10, 1), (11, 1)]
    assert (lab.sender.stats.fast_retransmits, lab.sender.stats.timeouts) == (1, 0)


def test_smaller_size_applies_also_to_messages_that_were_already_sent(make_lab):
    payload = bytes(range(100))
    lab = make_lab(payload=payload, window=4)
    lab.network.sent.clear()
    lab.ack(0, size=8, size_ver=1)
    assert [(seq, attempt) for seq, attempt, _data in lab.network.sent] == [(1, 1), (2, 1), (3, 1), (4, 1)]
    assert b"".join(content for *_ids, content in lab.network.sent) == payload[20:20 + 4 * 8]
    lab.ack(0, "stale", size=8, size_ver=1)          # answers to the old messages are not a sign of loss
    lab.ack(0, "stale", size=8, size_ver=1)
    lab.ack(0, "stale", size=8, size_ver=1)
    assert lab.sender.stats.retransmissions == 0


def test_gives_up_after_ten_attempts(make_lab):
    lab = make_lab()
    for _ in range(MAX_ATTEMPTS - 1):
        lab.sender.on_timeout()
    with pytest.raises(TransferError, match="message 0"):
        lab.sender.on_timeout()
    assert max(attempt for _seq, attempt in lab.network.take()) == MAX_ATTEMPTS
