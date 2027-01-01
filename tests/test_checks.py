"""Dashboard v3: the reconstruction of a transfer, and the automatic checks.

One small valid run is written by hand, with a loss that is found by duplicate ACKs and a loss that is found by the timer.
Every test then breaks one thing in it, and expects exactly the right check to notice.
"""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "dashboard"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from analysis import analyze  # noqa: E402
from capture_builder import ethernet_ipv4, udp, write_pcapng  # noqa: E402
from checks import FAIL, PASS, WARNING, run_checks  # noqa: E402
from messages import encode  # noqa: E402
from transfer import (DROPPED, DUPLICATE_ACK, DUPLICATE_MESSAGE, GAP, OLD_ACK, RETRANSMISSION, LogFormatError,  # noqa: E402
                      Timeline, find_transfers, read_client_log, run_results)

SEQUENCE, WINDOW, TIMEOUTS, COURSE, ACKS, SIZE, CONGESTION, LOG_MATCH = range(8)
T0, CONN = 1_700_000_000.0, 7


class Run:
    """The steps of a run: frames ("client" / "server") and records of the client's log ("log")."""

    def __init__(self):
        self.steps = []
        size = {"max_msg_size": 10, "size_ver": 0, "rwnd": 64}
        self._frame("client", "SYN")
        self._frame("server", "SYN/ACK")
        self._frame("client", "ACK", phase="handshake")
        self._frame("client", "SIZE_REQ")
        self._frame("server", "SIZE", **size, dynamic=False)
        self._log("STATE", state="transfer", bytes=80, window_size=8, rwnd=64, cc="cubic")
        self._log("WINDOW", old=0, new=2, cause="start")
        self._data(0), self._data(1)
        self._ack(0, 0, grows=(2, 3))
        self._data(2, dropped=True), self._data(3)
        self._ack(1, 1, grows=(3, 4))
        self._data(4), self._data(5)
        for cause in (3, 4, 5):
            self._ack(1, cause, "gap")
        self._log("FAST_RETRANSMIT", seq=2, ack=1)
        self._log("WINDOW", old=4, new=2.8, cause="loss", seq=2, ack=1)
        self._data(2, attempt=2)
        self._ack(5, 2, grows=(2.8, 2.9))
        self._data(6, dropped=True), self._data(7)
        self._ack(5, 7, "gap")
        self._log("TIMEOUT", seq=6)
        self._log("WINDOW", old=2.9, new=1, cause="timeout", seq=6)
        self._data(6, attempt=2)
        self._ack(7, 6, grows=(1, 2))
        self._frame("client", "FIN", last_seq=7, bytes=80, sha256="aa")
        self._frame("server", "FIN/ACK", ok=True, bytes=80, sha256="aa")

    def _frame(self, side, message_type, data=b"", **fields):
        self.steps.append((side, message_type, fields, data))

    def _log(self, event, **fields):
        self.steps.append(("log", event, fields, b""))

    def _data(self, seq, attempt=1, dropped=False):
        fields = {"seq": seq, "attempt": attempt, "size_ver": 0, "len": 10}
        self._log("QUEUED", **fields)
        self._log("DROPPED" if dropped else "SENT", **fields)
        if not dropped:
            self._frame("client", "DATA", b"%010d" % seq, **fields)

    def _ack(self, ack, cause, status="new", grows=None):
        fields = {"ack": ack, "for": cause, "status": status}
        self._frame("server", "ACK", phase="data", **fields, max_msg_size=10, size_ver=0, rwnd=64)
        self._log("ACK", **fields)
        if grows:
            self._log("WINDOW", old=grows[0], new=grows[1], cause="cubic", ack=ack)

    # ---- editing

    def find(self, side, name, **fields):
        return next(i for i, step in enumerate(self.steps)
                    if step[:2] == (side, name) and fields.items() <= step[2].items())

    def change(self, side, name, new, **fields):
        self.steps[self.find(side, name, **fields)][2].update(new)

    def remove(self, side, name, **fields):
        del self.steps[self.find(side, name, **fields)]

    # ---- the two files

    def capture(self):
        frames = []
        for number, (side, name, fields, data) in enumerate(self.steps):
            if side != "log":
                ends = ("10.0.0.1", "10.0.0.2", 4000, 5557) if side == "client" else ("10.0.0.2", "10.0.0.1", 5557, 4000)
                datagram = udp(ends[2], ends[3], encode(name, CONN, data, **fields))
                frames.append((T0 + number / 1000, ethernet_ipv4(ends[0], ends[1], 17, datagram, side == "client")))
        return write_pcapng(frames)

    def log(self):
        return "\n".join(json.dumps({"time": T0 + number / 1000, "t": number / 1000, "conn": CONN, "event": name, **fields})
                         for number, (side, name, fields, _data) in enumerate(self.steps) if side == "log").encode()

    def timeline(self, with_log=True):
        (transfer,) = find_transfers(analyze(self.capture(), "run.pcapng").packets)
        return Timeline(transfer, read_client_log(self.log(), "client.jsonl") if with_log else None)

    def statuses(self, with_log=True):
        return [result.status for result in run_checks(self.timeline(with_log))]

    def failure(self, check):
        """Expects that only this check failed. Returns what it shows."""
        results = run_checks(self.timeline())
        assert [i for i, result in enumerate(results) if result.status == FAIL] == [check]
        assert results[check].evidence
        return results[check].evidence[0]


@pytest.fixture
def run():
    return Run()


# ---------------------------------------------------------------- reconstruction

def test_marks_and_links(run):
    rows = run.timeline().rows()
    marked = [(r["Type"], r["Seq"] if r["ACK"] is None else r["ACK"], r["Marks"], r["Note"]) for r in rows if r["Marks"]]
    retransmission_frames = [r["Frame"] for r in rows if r["Marks"] == RETRANSMISSION]
    assert marked == [
        ("DROPPED", 2, DROPPED, f"resent in frame {retransmission_frames[0]}"),
        ("DATA", 3, GAP, "missing: 2"), ("DATA", 4, GAP, "missing: 2"), ("DATA", 5, GAP, "missing: 2"),
        ("ACK", 1, DUPLICATE_ACK, ""), ("ACK", 1, DUPLICATE_ACK, ""), ("ACK", 1, DUPLICATE_ACK, ""),
        ("DATA", 2, RETRANSMISSION, ""),
        ("DROPPED", 6, DROPPED, f"resent in frame {retransmission_frames[1]}"),
        ("DATA", 7, GAP, "missing: 6"), ("ACK", 5, DUPLICATE_ACK, ""),
        ("DATA", 6, RETRANSMISSION, ""),
    ]
    timeout = next(r for r in rows if r["Type"] == "TIMEOUT")
    assert (timeout["Frame"], timeout["Note"]) == (None, f"resent in frame {retransmission_frames[1]}")
    assert [r["Time (s)"] for r in rows] == sorted(r["Time (s)"] for r in rows)


def test_duplicate_message_and_old_ack(run):
    position = run.find("client", "DATA", seq=7)
    run.steps.insert(position, run.steps[run.find("client", "DATA", seq=0)])
    run.steps.insert(position, run.steps[run.find("server", "ACK", ack=0)])
    marks = [m for message in run.timeline().transfer.messages for m in message.marks]
    assert marks.count(DUPLICATE_MESSAGE) == 1 and marks.count(OLD_ACK) == 1


def test_results(run):
    results = run_results(read_client_log(run.log(), "x"))
    assert (results["transmissions"], results["dropped"], results["retransmissions"]) == (10, 2, 2)
    assert (results["timeouts"], results["fast_retransmits"], results["cc"]) == (1, 1, "cubic")


def test_other_traffic_is_ignored(run):
    other = [(T0, ethernet_ipv4("10.0.0.1", "10.0.0.2", 17, udp(1, 2, payload)))
             for payload in (b"", b"{", b"{}\n", b'{"type":"DATA","conn":1}\n', b'{"mode":"calc"}\n', b"\xff\xfe")]
    assert find_transfers(analyze(write_pcapng(other), "x").packets) == []


@pytest.mark.parametrize("content, expected", [
    (b"", "אין בקובץ"), (b"not json\n[1]\n{}\n3", "אין בקובץ"),
    (b'{"time":1,"t":1,"conn":1,"event":"RECEIVED"}', "של השרת"),
    (b'{"time":1,"t":1,"conn":1,"event":"STATE"}\n{"time":1,"t":1,"conn":2,"event":"STATE"}', "2 חיבורים"),
])
def test_wrong_log_files(content, expected):
    with pytest.raises(LogFormatError, match=expected):
        read_client_log(content, "x")


def test_a_cut_last_line_is_skipped(run):
    log = read_client_log(run.log()[:-20], "x")
    assert log.skipped_lines == 1 and len(log.records) > 30


# ---------------------------------------------------------------- checks

def test_valid_run_passes_everything(run):
    assert run.statuses() == [PASS] * 8


def test_without_a_log_nothing_is_claimed_that_cannot_be_known(run):
    assert run.statuses(with_log=False) == [PASS, WARNING, WARNING, PASS, PASS, PASS, WARNING, WARNING]


def test_message_that_was_never_sent(run):
    for side, name in (("client", "DATA"), ("log", "SENT")):
        run.remove(side, name, seq=2, attempt=2)
    for step in run.steps:                      # the server therefore never moves past 1
        if step[0] == "server" and step[2].get("ack", 0) > 1:
            step[2]["ack"] = 1
    evidence = run.failure(SEQUENCE)
    assert "message 2 was skipped" in evidence["Problem"] and evidence["Frame"]


def test_number_that_is_used_twice(run):
    for side, name in (("client", "DATA"), ("log", "SENT"), ("log", "QUEUED")):
        run.change(side, name, {"seq": 3}, seq=4)
    results = run_checks(run.timeline())
    assert results[SEQUENCE].status == FAIL and "already used" in results[SEQUENCE].evidence[0]["Problem"]


def test_more_messages_than_the_congestion_window(run):
    run.change("log", "WINDOW", {"new": 3}, old=3)
    run.change("log", "WINDOW", {"old": 3, "new": 2.1}, cause="loss")
    run.change("log", "WINDOW", {"old": 2.1}, ack=5)
    evidence = run.failure(WINDOW)
    assert evidence["Seq / ACK"] == 5 and "4 messages without an ACK, the window allowed 3" in evidence["Problem"]
    assert evidence["Frame"] == next(m.frame for m in run.timeline().transfer.data if m.header["seq"] == 5)


def test_more_messages_than_the_server_allows_is_visible_without_a_log(run):
    for step in run.steps:
        if "rwnd" in step[2]:
            step[2]["rwnd"] = 3
    assert run.statuses(with_log=False)[WINDOW] == FAIL


@pytest.mark.parametrize("also_in_log", [True, False])
def test_timeout_without_a_retransmission(run, also_in_log):
    if also_in_log:                             # the client did nothing
        run.remove("log", "QUEUED", seq=6, attempt=2)
        run.remove("log", "SENT", seq=6, attempt=2)
    run.remove("client", "DATA", seq=6, attempt=2)
    results = run_checks(run.timeline())
    assert results[TIMEOUTS].status == FAIL
    assert results[TIMEOUTS].evidence[0]["Event"] == "Log: TIMEOUT"


def test_timeout_that_retransmits_another_message(run):
    run.change("log", "QUEUED", {"seq": 7}, seq=6, attempt=2)
    assert run.statuses()[TIMEOUTS] == FAIL


def test_retransmission_that_was_dropped_too_is_not_a_failure(run):
    position = run.find("log", "TIMEOUT", seq=6)
    lost = {"seq": 6, "attempt": 2, "size_ver": 0, "len": 10}
    for side, name in (("log", "QUEUED"), ("log", "SENT"), ("client", "DATA")):
        run.change(side, name, {"attempt": 3}, seq=6, attempt=2)
    run.steps[position:position] = [("log", "TIMEOUT", {"seq": 6}, b""),
                                    ("log", "WINDOW", {"old": 2.9, "new": 1, "cause": "timeout"}, b""),
                                    ("log", "QUEUED", lost, b""), ("log", "DROPPED", lost, b"")]
    run.remove("log", "WINDOW", old=2.9, seq=6)     # the second timeout finds a window that is already 1
    assert run.statuses() == [PASS] * 8


def test_course_of_the_transfer(run):
    run.change("server", "FIN/ACK", {"ok": False})
    assert "different" in run.failure(COURSE)["Problem"]
    run.remove("server", "FIN/ACK")
    assert run.statuses()[COURSE] == WARNING


def test_data_before_the_handshake(run):
    run.steps.append(run.steps.pop(run.find("client", "ACK", phase="handshake")))
    assert run.statuses()[COURSE] == FAIL


def test_capture_that_started_late(run):
    run.remove("client", "SYN")
    statuses = run.statuses()
    assert FAIL not in statuses and statuses[SEQUENCE] == statuses[COURSE] == statuses[ACKS] == WARNING


def test_ack_for_a_message_that_did_not_arrive(run):
    run.change("server", "ACK", {"ack": 4}, status="gap", **{"for": 4})
    results = run_checks(run.timeline())
    assert results[ACKS].status == FAIL
    assert results[ACKS].evidence[0]["Problem"] == "acknowledges 4, but only 1 arrived without a gap"


def test_message_above_the_maximum(run):
    run.change("server", "SIZE", {"max_msg_size": 9})
    assert "10 bytes, the maximum was 9" in run.failure(SIZE)["Problem"]


@pytest.mark.parametrize("cause", ["loss", "timeout"])
def test_window_that_does_not_react(run, cause):
    run.remove("log", "WINDOW", cause=cause)
    assert run.statuses()[CONGESTION] == FAIL


def test_window_that_shrinks_by_the_wrong_factor(run):
    run.change("log", "WINDOW", {"new": 2.0}, cause="loss")
    run.change("log", "WINDOW", {"old": 2.0}, old=2.8)
    assert "4 became 2 and not 2.8" in run.failure(CONGESTION)["Problem"]


def test_dropped_message_that_appears_in_the_capture(run):
    run.change("log", "SENT", {"attempt": 9}, seq=7)
    run.change("log", "QUEUED", {"attempt": 1}, seq=7)
    run.steps.append(("log", "DROPPED", {"seq": 7, "attempt": 1, "size_ver": 0, "len": 10}, b""))
    results = run_checks(run.timeline())
    assert results[LOG_MATCH].status == FAIL and "it was sent" in results[LOG_MATCH].evidence[0]["Problem"]


def test_frame_missing_from_the_capture_is_a_warning(run):
    run.remove("client", "DATA", seq=7)
    assert run.statuses()[LOG_MATCH] == WARNING


def test_frame_that_was_captured_twice(run):
    position = run.find("client", "DATA", seq=7)
    run.steps.insert(position, run.steps[position])
    assert "a copy of frame" in run.failure(LOG_MATCH)["Problem"]
