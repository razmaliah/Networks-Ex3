"""The message format: what is written is read back, and anything else is refused."""

import pytest

from messages import ACK, DATA, SYN, InvalidMessage, decode, encode


def test_data_message_keeps_every_byte():
    data = bytes(range(256)) + b"\n\n{\"type\":\"SYN\"}\n"  # includes newlines and something that looks like a header
    message = decode(encode(DATA, 7, data, seq=3, len=len(data), attempt=1, size_ver=0))
    assert (message.type, message.conn, message["seq"], message.data) == (DATA, 7, 3, data)


def test_example_from_the_specification():
    header = b'{"type":"DATA","conn":48213,"seq":2,"len":20,"attempt":1,"size_ver":0}\n'
    assert encode(DATA, 48213, b"x" * 20, seq=2, len=20, attempt=1, size_ver=0) == header + b"x" * 20


@pytest.mark.parametrize("datagram", [
    b"",
    b"hello",
    b"not json\n",
    b"[1,2]\n",
    b"\xff\xfe\n",
    b"[" * 50_000 + b"\n",                                           # very deep nesting
    b'{"type":"SYN"}\n',                                              # no conn
    b'{"type":"SYN","conn":true}\n',                                  # in Python True == 1
    b'{"type":"SYN","conn":-1}\n',
    b'{"type":"HELLO","conn":1}\n',
    b'{"type":["SYN"],"conn":1}\n',
    b'{"type":"SYN","conn":1}\nextra data',
    b'{"type":"DATA","conn":1,"seq":0,"len":5,"attempt":1,"size_ver":0}\nabc',    # shorter than len
    b'{"type":"DATA","conn":1,"seq":"0","len":3,"attempt":1,"size_ver":0}\nabc',  # seq is text
    b'{"type":"DATA","conn":1,"len":3,"attempt":1,"size_ver":0}\nabc',            # no seq
    b'{"type":"ACK","conn":1,"phase":"data","ack":0}\n',              # a data ACK without the other fields
    b'{"type":"ACK","conn":1,"phase":"other"}\n',
])
def test_invalid_datagrams_are_refused(datagram):
    with pytest.raises(InvalidMessage):
        decode(datagram)


def test_the_two_kinds_of_ack():
    assert decode(encode(ACK, 1, phase="handshake"))["phase"] == "handshake"
    fields = dict(phase="data", ack=-1, status="gap", max_msg_size=20, size_ver=0, rwnd=64)
    assert decode(encode(ACK, 1, **fields, **{"for": 2}))["ack"] == -1
    assert decode(encode(SYN, 5)).fields == {}
