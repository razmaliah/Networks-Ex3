"""Building and reading protocol messages (protocol.md, sections 1 and 2).

A message is one JSON header line, and in DATA messages also the raw bytes of the file after it.
Used by the client, the server and the dashboard, so all three agree on the format.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable

SYN, SYN_ACK, ACK = "SYN", "SYN/ACK", "ACK"
SIZE_REQ, SIZE = "SIZE_REQ", "SIZE"
DATA = "DATA"
FIN, FIN_ACK, RST = "FIN", "FIN/ACK", "RST"

# Values of the "phase" field: the same type, ACK, closes the handshake and acknowledges data.
PHASE_HANDSHAKE, PHASE_DATA = "handshake", "data"

# Values of the "status" field of a data ACK: what happened to the message that caused it.
STATUS_NEW, STATUS_GAP, STATUS_DUPLICATE, STATUS_STALE = "new", "gap", "duplicate", "stale"

RECEIVER_WINDOW = 64        # rwnd, in messages
MAX_DATA_BYTES = 60_000     # leaves room for the header inside the largest possible UDP datagram (65,507)
RECEIVE_BUFFER = 65_535


class InvalidMessage(ValueError):
    """The datagram is not a valid message of our protocol."""


@dataclass
class Message:
    type: str
    conn: int
    fields: dict[str, Any]
    data: bytes = b""

    def __getitem__(self, name: str) -> Any:
        return self.fields[name]


def _is_int(minimum: int) -> Callable[[Any], bool]:
    # In Python True is also an int, so bool is excluded explicitly.
    return lambda value: isinstance(value, int) and not isinstance(value, bool) and value >= minimum


def _is_bool(value: Any) -> bool:
    return isinstance(value, bool)


def _is_text(value: Any) -> bool:
    return isinstance(value, str)


_SIZE_FIELDS = {"max_msg_size": _is_int(1), "size_ver": _is_int(0), "rwnd": _is_int(1)}
_FILE_FIELDS = {"bytes": _is_int(0), "sha256": _is_text}

# The fields every type must have, with a check for each value. ACK has different fields in each phase.
_REQUIRED_FIELDS: dict[str, dict[str, Callable[[Any], bool]]] = {
    SYN: {},
    SYN_ACK: {},
    SIZE_REQ: {},
    SIZE: {**_SIZE_FIELDS, "dynamic": _is_bool},
    DATA: {"seq": _is_int(0), "len": _is_int(1), "attempt": _is_int(1), "size_ver": _is_int(0)},
    ACK: {"phase": lambda value: value in (PHASE_HANDSHAKE, PHASE_DATA)},
    FIN: {"last_seq": _is_int(-1), **_FILE_FIELDS},
    FIN_ACK: {"ok": _is_bool, **_FILE_FIELDS},
    RST: {"reason": _is_text},
}
_DATA_ACK_FIELDS = {
    "ack": _is_int(-1), "for": _is_int(0), **_SIZE_FIELDS,
    "status": lambda value: value in (STATUS_NEW, STATUS_GAP, STATUS_DUPLICATE, STATUS_STALE),
}


def encode(message_type: str, conn: int, data: bytes = b"", **fields: Any) -> bytes:
    """Builds the datagram of one message."""
    header = {"type": message_type, "conn": conn, **fields}
    return json.dumps(header, separators=(",", ":")).encode("utf-8") + b"\n" + data


def decode(datagram: bytes) -> Message:
    """Reads one datagram. Raises InvalidMessage if it does not follow protocol.md."""
    # Only the first newline ends the header; the data may contain newlines of its own.
    header_line, newline, data = datagram.partition(b"\n")
    if not newline:
        raise InvalidMessage("no end of header")
    try:
        header = json.loads(header_line.decode("utf-8"))
    except (ValueError, RecursionError) as error:
        raise InvalidMessage("the header is not valid JSON") from error
    if not isinstance(header, dict):
        raise InvalidMessage("the header is not a JSON object")

    message_type, conn = header.pop("type", None), header.pop("conn", None)
    if not _is_text(message_type) or message_type not in _REQUIRED_FIELDS:
        raise InvalidMessage(f"unknown type {message_type!r}")
    if not _is_int(0)(conn):
        raise InvalidMessage("missing or invalid 'conn'")

    _check_fields(header, _REQUIRED_FIELDS[message_type])
    if message_type == ACK and header["phase"] == PHASE_DATA:
        _check_fields(header, _DATA_ACK_FIELDS)

    expected_length = header["len"] if message_type == DATA else 0
    if len(data) != expected_length:
        raise InvalidMessage(f"expected {expected_length} data bytes, got {len(data)}")
    return Message(message_type, conn, header, data)


def _check_fields(header: dict[str, Any], required: dict[str, Callable[[Any], bool]]) -> None:
    for name, is_valid in required.items():
        if name not in header or not is_valid(header[name]):
            raise InvalidMessage(f"missing or invalid '{name}'")
