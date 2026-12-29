"""Whole transfers over real sockets, including messages that are lost on the way."""

import random
import socket
import threading

import pytest

from messages import RST, SYN, SYN_ACK, decode, encode
from sender import TransferError


def random_bytes(size, seed=1):
    return random.Random(seed).randbytes(size)


@pytest.mark.parametrize("size, max_size, window", [
    (0, 20, 4),          # an empty file
    (1, 20, 4),
    (80, 20, 4),         # the example of the assignment
    (81, 20, 4),         # a short last message
    (1000, 1, 1),        # one byte in each message, one message at a time
    (300_000, 400, 64),
    (500_000, 60_000, 8),
])
def test_received_file_is_identical(lab, size, max_size, window):
    payload = random_bytes(size)
    lab.start_server(maximum_msg_size=max_size)
    stats = lab.send(payload, window_size=window)
    assert lab.output.read_bytes() == payload
    assert stats.transmissions == -(-size // max_size)  # rounded up
    assert stats.retransmissions == 0


@pytest.mark.parametrize("dynamic", [False, True])
@pytest.mark.parametrize("cc", ["cubic", "compound"])
def test_loss_and_delay(lab, dynamic, cc):
    payload = random_bytes(20_000)
    lab.start_server(maximum_msg_size=100, dynamic_message_size=dynamic)
    stats = lab.send(payload, window_size=16, loss_prob=0.1, delay_ms=15, seed=3, cc=cc, timeout=0.1)
    assert lab.output.read_bytes() == payload
    assert stats.dropped > 0 and stats.retransmissions > 0

    # A dropped message was never sent: each attempt is in the log as SENT, DROPPED or CANCELLED, and only once.
    def ids(event):
        return [(e["size_ver"], e["seq"], e["attempt"]) for e in lab.events("client", event)]
    endings = ids("SENT") + ids("DROPPED") + ids("CANCELLED")
    assert len(endings) == len(set(endings))
    received = {(e["size_ver"], e["seq"], e["attempt"]) for e in lab.events("server", "RECEIVED")}
    assert received <= set(ids("SENT"))
    assert not received & set(ids("DROPPED"))


def test_client_never_exceeds_a_size_that_it_knows(lab):
    payload = random_bytes(30_000)
    lab.start_server(maximum_msg_size=200, dynamic_message_size=True)
    stats = lab.send(payload, window_size=8, loss_prob=0.05, delay_ms=12, seed=5)
    assert lab.output.read_bytes() == payload
    assert stats.size_changes >= 3
    limit = 200
    for event in lab.events("client"):
        if event["event"] == "SIZE":
            limit = event["new"]
        elif event["event"] == "SENT":
            assert event["len"] <= limit
    assert not [e for e in lab.events("server", "IGNORED") if "above the maximum" in e["reason"]]


def test_same_seed_loses_the_same_messages(lab):
    lab.start_server(maximum_msg_size=100)
    results = []
    for window in (4, 32):  # a different order and a different timing
        lab.send(random_bytes(10_000), window_size=window, loss_prob=0.1, seed=9, timeout=0.1)
        results.append({e["seq"] for e in lab.events("client", "DROPPED") if e["attempt"] == 1})
    assert results[0] == results[1] != set()


def test_small_window_recovers_by_the_timer(lab):
    """With a window of 2 there can never be three duplicate ACKs."""
    lab.start_server(maximum_msg_size=20)
    stats = lab.send(random_bytes(200), window_size=2, drop=(3,))
    assert (stats.timeouts, stats.fast_retransmits, stats.retransmissions) == (1, 0, 1)
    assert [e["seq"] for e in lab.events("client", "TIMEOUT")] == [3]


@pytest.mark.parametrize("direction, message_type", [
    ("client", "SYN"), ("server", "SYN/ACK"), ("client", "SIZE_REQ"), ("server", "SIZE"),
    ("client", "FIN"), ("server", "FIN/ACK"),
])
def test_lost_control_message(lab, direction, message_type):
    payload = random_bytes(500)
    lab.start_server(maximum_msg_size=100)
    relay = lab.start_relay(lambda side, message, count: (side, message.type, count) == (direction, message_type, 1))
    lab.send(payload, address=relay.address)
    assert lab.output.read_bytes() == payload
    assert lab.events("client", "TIMEOUT")


def test_lost_handshake_ack(lab):
    """The third step is lost, and SIZE_REQ completes the handshake in its place."""
    lab.start_server()
    relay = lab.start_relay(lambda side, message, count: side == "client" and message.type == "ACK")
    lab.send(b"hello", address=relay.address)
    assert lab.output.read_bytes() == b"hello"


def test_server_repeats_syn_ack_until_the_client_answers(lab):
    lab.start_server(timeout=0.1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(2)
        client.sendto(encode(SYN, 5), lab.server_address)
        answers = [decode(client.recv(65535)).type for _ in range(3)]
    assert answers == [SYN_ACK] * 3


def test_lost_and_repeated_acks(lab):
    payload = random_bytes(5000)
    lab.start_server(maximum_msg_size=100)
    relay = lab.start_relay(lambda side, message, count: message.type == "ACK" and side == "server" and count % 3 == 0)
    lab.send(payload, address=relay.address, window_size=5)
    assert lab.output.read_bytes() == payload


def test_invalid_and_foreign_datagrams_do_not_disturb_a_transfer(lab):
    lab.start_server(maximum_msg_size=50)
    stop = threading.Event()

    def disturb():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
            while not stop.is_set():
                for datagram in (b"", b"garbage", b"\xff" * 2000, encode("DATA", 1, b"x", seq=0, len=1, attempt=1, size_ver=0),
                                 encode("FIN", 1, last_seq=-1, bytes=0, sha256="")):
                    other.sendto(datagram, lab.server_address)
                stop.wait(0.002)
    thread = threading.Thread(target=disturb)
    thread.start()
    payload = random_bytes(20_000)
    try:
        lab.send(payload, delay_ms=12)
    finally:
        stop.set()
        thread.join()
    assert lab.output.read_bytes() == payload


def test_second_client_is_refused_while_busy(lab):
    lab.start_server()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as first:
        first.sendto(encode(SYN, 5), lab.server_address)
        first.settimeout(2)
        first.recv(65535)
        with pytest.raises(TransferError, match="busy"):
            lab.send(b"hello")
        first.sendto(encode(RST, 5, reason="the client stopped"), lab.server_address)
        first.sendto(encode(RST, 5, reason="the client stopped"), lab.server_address)
    lab.send(b"hello")  # after the first client left, the server is free again
    assert lab.output.read_bytes() == b"hello"


def test_server_forgets_a_client_that_disappeared(lab):
    lab.start_server(timeout=0.05)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as vanished:
        vanished.sendto(encode(SYN, 5), lab.server_address)
        vanished.settimeout(2)
        vanished.recv(65535)
        vanished.sendto(encode("SIZE_REQ", 5), lab.server_address)
        threading.Event().wait(1.0)
    lab.send(b"hello")
    assert lab.output.read_bytes() == b"hello"
    assert [e["reason"] for e in lab.events("server", "STATE") if e["state"] == "failed"] == ["the client stopped answering"]


def test_no_server(lab):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserved:
        reserved.bind(("127.0.0.1", 0))
        closed_port = reserved.getsockname()
    with pytest.raises(TransferError, match="Is it running"):
        lab.send(b"hello", address=closed_port, timeout=0.02)
