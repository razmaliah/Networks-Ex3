"""Rebuilds a transfer of our UDP protocol from a capture and from the client's log (dashboard v3, assignment 3).

The two sources complete each other:
    PCAP   what really passed through the network, with frame numbers
    log    what cannot be seen there: a message that was dropped before it was sent, a timer that expired, the window

They are connected in two ways. A DATA frame and its record in the log have the same (size_ver, seq, attempt). An event
that has no frame gets the frame that followed from it, e.g. the retransmission after a timeout. The formats of the messages
and of the log are in protocol.md. Only the format of the messages is shared with the client (messages.py). The rules are
written here again, so the client is not checked by its own code.
"""

from __future__ import annotations

import json
import statistics
from dataclasses import dataclass, field
from typing import Any, Iterator, Optional

from app_protocols import parse_transfer_message
from models import Packet

RETRANSMISSION = "Retransmission"
DUPLICATE_MESSAGE = "Duplicate message"
DUPLICATE_ACK = "Duplicate ACK"
OLD_ACK = "Old ACK"
GAP = "Gap"
DROPPED = "Dropped"

MessageId = tuple[int, int, int]  # size_ver, seq, attempt


class LogFormatError(Exception):
    """The file is not a client log. The text is shown to the user."""


@dataclass
class WireMessage:
    """One message of the protocol that was captured."""

    frame: int
    time: float
    from_client: bool
    header: dict[str, Any]
    data: bytes  # bytes of the file, without the header
    marks: list[str] = field(default_factory=list)
    note: str = ""

    @property
    def type(self) -> str:
        return self.header["type"]

    @property
    def data_size(self) -> int:
        return len(self.data)

    @property
    def is_data(self) -> bool:
        return self.type == "DATA"

    @property
    def is_data_ack(self) -> bool:
        return self.type == "ACK" and self.header.get("phase") == "data"

    @property
    def id(self) -> MessageId:
        return message_id(self.header)


@dataclass
class Transfer:
    """All the captured messages of one connection, in order of capture."""

    conn: int
    client: str
    server: str
    messages: list[WireMessage]

    @property
    def data(self) -> list[WireMessage]:
        return [m for m in self.messages if m.is_data]

    @property
    def data_acks(self) -> list[WireMessage]:
        return [m for m in self.messages if m.is_data_ack]

    def first(self, message_type: str) -> Optional[WireMessage]:
        return next((m for m in self.messages if m.type == message_type), None)


def message_id(record: dict[str, Any]) -> MessageId:
    return record["size_ver"], record["seq"], record["attempt"]


# ------------------------------------------------------------------ from the capture

def find_transfers(packets: list[Packet]) -> list[Transfer]:
    """Every connection of our protocol in the capture. The client is whoever sent a message that only a client sends."""
    transfers: dict[int, Transfer] = {}
    for packet in packets:
        if packet.transport != "UDP":
            continue
        message = parse_transfer_message(packet.payload)
        if message is None:
            continue
        header = {"type": message.type, "conn": message.conn, **message.fields}
        source, destination = f"{packet.src_ip}:{packet.src_port}", f"{packet.dst_ip}:{packet.dst_port}"
        transfer = transfers.get(header["conn"])
        if transfer is None:
            is_client = header["type"] in ("SYN", "SIZE_REQ", "DATA", "FIN") or header.get("phase") == "handshake"
            client, server = (source, destination) if is_client else (destination, source)
            transfer = transfers[header["conn"]] = Transfer(header["conn"], client, server, [])
        transfer.messages.append(
            WireMessage(packet.number, packet.timestamp, source == transfer.client, header, message.data))
    for transfer in transfers.values():
        _mark(transfer)
    return list(transfers.values())


class ReceiverModel:
    """What the server must have after each frame, by the rules of the protocol: used to find gaps and to check its ACKs."""

    def __init__(self) -> None:
        self.size_ver = 0
        self.last_in_order = -1
        self._after_gap: set[int] = set()

    def announce(self, header: dict[str, Any]) -> None:
        """An ACK announced a new size. From here on, messages of the old version are ignored."""
        if header["size_ver"] > self.size_ver:
            self.size_ver = header["size_ver"]
            self._after_gap.clear()

    def receive(self, seq: int, size_ver: int) -> list[int]:
        """Returns the messages that are missing before this one (empty when there is no gap)."""
        if size_ver != self.size_ver or seq <= self.last_in_order:
            return []
        self._after_gap.add(seq)
        while self.last_in_order + 1 in self._after_gap:
            self.last_in_order += 1
            self._after_gap.remove(self.last_in_order)
        return [n for n in range(self.last_in_order + 1, seq) if n not in self._after_gap]


def _mark(transfer: Transfer) -> None:
    """Marks what is unusual in the exchange. Uses only the capture."""
    receiver = ReceiverModel()
    first_frames: dict[tuple[int, int], int] = {}
    last_ack: Optional[int] = None
    for message in transfer.messages:
        header = message.header
        if message.is_data:
            size_ver, seq, attempt = message.id
            if attempt > 1:
                message.marks.append(RETRANSMISSION)
            earlier = first_frames.setdefault((size_ver, seq), message.frame)
            if earlier != message.frame:
                message.marks.append(DUPLICATE_MESSAGE)
                message.note = f"already sent in frame {earlier}"
            missing = receiver.receive(seq, size_ver)
            if missing:
                message.marks.append(GAP)
                message.note = f"missing: {_ranges(missing)}"
        elif message.is_data_ack:
            receiver.announce(header)
            if last_ack is not None and header["ack"] == last_ack:
                message.marks.append(DUPLICATE_ACK)
            elif last_ack is not None and header["ack"] < last_ack:
                message.marks.append(OLD_ACK)
            last_ack = header["ack"] if last_ack is None else max(last_ack, header["ack"])


def _ranges(numbers: list[int]) -> str:
    """[3, 4, 5, 9] -> "3-5, 9" """
    parts: list[list[int]] = []
    for number in numbers:
        if parts and number == parts[-1][1] + 1:
            parts[-1][1] = number
        else:
            parts.append([number, number])
    return ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in parts)


# ------------------------------------------------------------------ from the log

@dataclass
class ClientLog:
    """The records of one run of the client, in the order they were written."""

    file_name: str
    conn: int
    records: list[dict[str, Any]]
    skipped_lines: int  # not valid records, e.g. a last line that was cut

    def of(self, *events: str) -> list[dict[str, Any]]:
        return [r for r in self.records if r["event"] in events]

    @property
    def settings(self) -> dict[str, Any]:
        """The settings of the run. Empty if it stopped before the transfer began."""
        return next((r for r in self.of("STATE") if r.get("state") == "transfer"), {})


_REQUIRED_FIELDS = {
    **dict.fromkeys(("QUEUED", "SENT", "DROPPED", "CANCELLED"), ("seq", "attempt", "size_ver", "len")),
    "ACK": ("ack", "for", "status"), "FAST_RETRANSMIT": ("seq", "ack"), "WINDOW": ("old", "new", "cause"),
    "SIZE": ("old", "new", "size_ver"),
}


def read_client_log(data: bytes, file_name: str) -> ClientLog:
    records, skipped = [], 0
    for line in data.decode("utf-8", "replace").splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
            fields = ("time", "t", "conn", *_REQUIRED_FIELDS.get(record["event"], ()))
            if any(record[name] is None for name in fields):
                raise ValueError
            records.append(record)
        except (ValueError, KeyError, TypeError):
            skipped += 1
    if not records:
        raise LogFormatError("אין בקובץ רשומות של ה-Log שלנו (JSON אחד בכל שורה).")
    if any(r["event"] == "RECEIVED" for r in records):
        raise LogFormatError("זה ה-Log של השרת. צריך את ה-Log של הלקוח (client).")
    connections = {r["conn"] for r in records}
    if len(connections) > 1:
        raise LogFormatError(f"יש בקובץ {len(connections)} חיבורים שונים. צריך Log של הרצה אחת.")
    return ClientLog(file_name, records[0]["conn"], records, skipped)


# ------------------------------------------------------------------ both together

class Timeline:
    """A transfer with its log: which frame belongs to which record, on one clock."""

    def __init__(self, transfer: Transfer, log: Optional[ClientLog]):
        self.transfer = transfer
        self.log = log
        self.frames: dict[MessageId, list[WireMessage]] = {}
        for message in transfer.data:
            self.frames.setdefault(message.id, []).append(message)
        self.start = transfer.messages[0].time
        # The two clocks are of the same computer, but are not read at the same moment.
        gaps = [self.frames[message_id(r)][0].time - r["time"] for r in (log.of("SENT") if log else [])
                if message_id(r) in self.frames]
        self.clock_difference = statistics.median(gaps) if gaps else 0.0

    def frame_of(self, identifier: MessageId) -> Optional[WireMessage]:
        return self.frames.get(identifier, [None])[0]

    def frame_after(self, record: dict[str, Any]) -> Optional[WireMessage]:
        """The frame that followed from an event without a frame of its own: the next attempt that was really sent."""
        size_ver = record.get("size_ver")
        first_attempt = record.get("attempt", 0) + 1
        time = self.time_of(record)
        for message in self.transfer.data:
            version, seq, attempt = message.id
            if seq == record["seq"] and attempt >= max(first_attempt, 2) and message.time >= time \
                    and size_ver in (None, version):
                return message
        return None

    def time_of(self, record: dict[str, Any]) -> float:
        """The time of a record, on the clock of the capture."""
        return record["time"] + self.clock_difference

    def relative(self, time: float) -> float:
        return time - self.start

    def rows(self) -> list[dict[str, Any]]:
        """The whole exchange in order of time, for the table: the frames, and the events that only the log knows."""
        rows = [(m.time, _wire_row(m)) for m in self.transfer.messages]
        rows += [(self.time_of(r), row) for r, row in self._log_rows()]
        rows.sort(key=lambda item: item[0])  # stable, so frames of the same moment keep their order
        return [{"Time (s)": round(self.relative(time), 6), **row} for time, row in rows]

    def _log_rows(self) -> Iterator[tuple[dict[str, Any], dict[str, Any]]]:
        if self.log is None:
            return
        for r in self.log.of("DROPPED", "TIMEOUT", "FAST_RETRANSMIT", "CANCELLED", "SIZE"):
            row = dict.fromkeys(_wire_row_columns)
            row |= {"Source": "Log", "From": "Client", "Type": r["event"], "Seq": r.get("seq"),
                    "Attempt": r.get("attempt"), "Size": r.get("len"), "Marks": ""}
            if r["event"] == "DROPPED":
                row["Marks"] = DROPPED
            if r["event"] in ("DROPPED", "TIMEOUT", "FAST_RETRANSMIT") and "seq" in r:
                following = self.frame_after(r)
                row["Note"] = f"resent in frame {following.frame}" if following else "not resent"
            elif r["event"] == "SIZE":
                row["Note"] = f"maximum size {r['old']} -> {r['new']}"
            elif r["event"] == "CANCELLED":
                row["Note"] = "the size changed before it was sent"
            else:
                row["Note"] = f"no {r.get('waiting_for', 'answer')} in time"
            yield r, row


_wire_row_columns = ("Frame", "Source", "From", "Type", "Seq", "Attempt", "ACK", "For", "Status", "Size", "Marks", "Note")


def _wire_row(m: WireMessage) -> dict[str, Any]:
    header = m.header
    values = (m.frame, "PCAP", "Client" if m.from_client else "Server", m.type, header.get("seq"), header.get("attempt"),
              header.get("ack"), header.get("for"), header.get("status"), m.data_size if m.is_data else None,
              ", ".join(m.marks), m.note)
    return dict(zip(_wire_row_columns, values))


# ------------------------------------------------------------------ results of a run, from its log

def run_results(log: ClientLog) -> dict[str, Any]:
    """The numbers that the assignment asks to compare."""
    queued, acks = log.of("QUEUED"), log.of("ACK")
    seconds = acks[-1]["t"] - queued[0]["t"] if queued and acks else 0.0
    size = log.settings.get("bytes", 0)
    return {
        "cc": log.settings.get("cc"),
        "seconds": seconds,
        "kb_per_second": size / 1024 / seconds if seconds else 0.0,
        "transmissions": len(queued),
        "dropped": len(log.of("DROPPED")),
        "retransmissions": sum(r["attempt"] > 1 for r in queued),
        "timeouts": sum("seq" in r for r in log.of("TIMEOUT")),
        "fast_retransmits": len(log.of("FAST_RETRANSMIT")),
        "average_window": average_window(log),
    }


def average_window(log: ClientLog) -> float:
    """Weighted by time: a window that lasted longer counts more."""
    changes = log.of("WINDOW")
    seconds = changes[-1]["t"] - changes[0]["t"] if changes else 0
    if not seconds:
        return changes[-1]["new"] if changes else 0.0
    return sum(a["new"] * (b["t"] - a["t"]) for a, b in zip(changes, changes[1:])) / seconds
