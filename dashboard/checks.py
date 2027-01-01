"""Automatic checks of a transfer: does the run follow protocol.md? (dashboard v3, assignment 3)

Each check returns PASS, WARNING or FAIL, a short explanation in Hebrew, and the frames or log records that led to it.
    FAIL      the run broke a rule
    WARNING   the rule could not be checked completely, e.g. the log is missing or the capture started late
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from transfer import ReceiverModel, Timeline, WireMessage, message_id

PASS, WARNING, FAIL = "PASS", "WARNING", "FAIL"
MAX_EVIDENCE = 20

# The window after a loss, as a part of the window before it (protocol.md, section 6)
LOSS_FACTORS = {"cubic": 0.7, "compound": 0.5}
ROUNDING = 0.002  # windows are written to the log with 3 digits


@dataclass
class CheckResult:
    title: str
    status: str
    explanation: str
    required: bool  # one of the three checks that the assignment lists
    evidence: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class _Findings:
    """Collects the problems that one check found."""

    timeline: Timeline
    rows: list[dict[str, Any]] = field(default_factory=list)

    def frame(self, message: WireMessage, problem: str) -> None:
        self._add(message.time, message.frame, message.type, message.header.get("seq", message.header.get("ack")), problem)

    def record(self, record: dict[str, Any], problem: str) -> None:
        self._add(self.timeline.time_of(record), None, f"Log: {record['event']}", record.get("seq", record.get("ack")), problem)

    def _add(self, time: float, frame: Optional[int], event: str, number: Any, problem: str) -> None:
        self.rows.append({"Frame": frame, "Time (s)": round(self.timeline.relative(time), 6), "Event": event,
                          "Seq / ACK": number, "Problem": problem})


NO_LOG = "לא הועלה Log של הלקוח"


def _count(number: int, one: str, many: str) -> str:
    """Hebrew says "one loss" with the noun first: איבוד אחד, but 3 איבודים."""
    return one if number == 1 else f"{number} {many}"


def run_checks(timeline: Timeline) -> list[CheckResult]:
    checks: list[tuple[str, bool, Callable[[Timeline, _Findings], tuple[str, str]]]] = [
        ("המספרים הסידוריים מתקדמים כמו שצריך", True, _sequence_numbers),
        ("הלקוח לא שלח יותר ממה שהחלון מאפשר", True, _window),
        ("כל Timeout הוביל לשידור חוזר", True, _timeouts),
        ("ההעברה נפתחה, הסתיימה ואושרה", False, _course),
        ("ה-ACK של השרת תואם למה שהגיע אליו", False, _acknowledgements),
        ("אין הודעה גדולה מהמותר", False, _message_size),
        ("חלון העומס הגיב לאיבודים", False, _congestion_window),
        ("ה-Log וההקלטה מספרים אותו סיפור", False, _log_matches_capture),
    ]
    results = []
    for title, required, check in checks:
        findings = _Findings(timeline)
        status, explanation = check(timeline, findings)
        if len(findings.rows) > MAX_EVIDENCE:
            explanation += f" מוצגים {MAX_EVIDENCE} הראשונים מתוך {len(findings.rows)}."
        results.append(CheckResult(title, status, explanation, required, findings.rows[:MAX_EVIDENCE]))
    return results


# ------------------------------------------------------------------ required by the assignment

def _sequence_numbers(timeline: Timeline, findings: _Findings) -> tuple[str, str]:
    """First attempts leave in order: 0, 1, 2... A number may be skipped only if that message was dropped before it was
    sent, and then it must appear later as a retransmission."""
    transfer = timeline.transfer
    if not transfer.data:
        return WARNING, "אין בהקלטה הודעות DATA, ולכן אין מה לבדוק."
    if transfer.first("SYN") is None:
        return WARNING, "ההקלטה התחילה באמצע ההעברה (אין SYN), ולכן אי אפשר לדעת מאיפה המספור התחיל."

    # A new size starts again from the first message that was not acknowledged.
    version_starts = {0: 0}
    for ack in transfer.data_acks:
        version_starts.setdefault(ack.header["size_ver"], ack.header["ack"] + 1)
    sent = {(m.header["size_ver"], m.header["seq"]) for m in transfer.data}
    dropped = {(r["size_ver"], r["seq"]) for r in timeline.log.of("DROPPED")} if timeline.log else set()

    expected = dict(version_starts)
    skipped = 0
    for message in transfer.data:
        version, seq, attempt = message.id
        if version not in expected:
            findings.frame(message, f"size version {version} was never announced by the server")
            continue
        first = timeline.frame_of(message.id)
        is_copy = message is not first and message.data == first.data  # duplicated on the way, not by the client
        if attempt > 1 or is_copy:
            continue
        if seq < expected[version]:
            findings.frame(message, f"expected {expected[version]}: a number that was already used, as a first attempt")
            continue
        for missing in range(expected[version], seq):
            skipped += 1
            is_repaired = (version, missing) in sent or missing >= version_starts.get(version + 1, float("inf"))
            if not is_repaired and transfer.first("FIN") is not None:
                findings.frame(message, f"message {missing} was skipped and never sent")
            elif timeline.log and (version, missing) not in dropped:
                findings.frame(message, f"message {missing} was skipped, but the log does not say it was dropped")
        expected[version] = seq + 1

    if findings.rows:
        return FAIL, "נמצאה חריגה בסדר המספרים."
    explanation = f"{len(transfer.data)} הודעות DATA. כל הודעה חדשה קיבלה את המספר הבא בתור."
    if skipped:
        reason = "לפי ה-Log, כי ההודעה נזרקה לפני השליחה" if timeline.log else "ההודעה לא הופיעה בניסיון הראשון"
        explanation += f" מספרים שדולגו: {skipped} ({reason}). המידע שלהם נשלח אחר כך."
    return PASS, explanation


def _window(timeline: Timeline, findings: _Findings) -> tuple[str, str]:
    """When a new message is sent, the number of unacknowledged messages, including it, is within the window."""
    transfer, log = timeline.transfer, timeline.log
    rwnd, last_ack, most = None, -1, 0
    # From the capture alone: no message is further from the last ACK than the largest window possible.
    limit = log.settings.get("window_size") if log else None
    for message in transfer.messages:
        if message.type == "SIZE" or message.is_data_ack:
            rwnd = message.header["rwnd"]
            last_ack = max(last_ack, message.header.get("ack", -1))
        elif message.is_data and message.header["attempt"] == 1 and rwnd is not None:
            in_flight = message.header["seq"] - last_ack
            most = max(most, in_flight)
            allowed = min(rwnd, limit or rwnd)
            if in_flight > allowed:
                findings.frame(message, f"{in_flight} messages without an ACK, the limit is {allowed}")
    if log is None:
        if findings.rows:
            return FAIL, "הלקוח חרג מהחלון של השרת (rwnd)."
        return WARNING, (f"{NO_LOG}, ולכן נבדק רק החלון של השרת ({rwnd}): לכל היותר {most} הודעות בלי ACK. "
                         f"חלון העומס וחלון המשתמש כתובים רק ב-Log.")

    # From the log: the exact window at the moment each message was handed to the simulated network.
    rwnd, last_ack, congestion_window, closest = log.settings.get("rwnd", 64), -1, None, 0
    for record in log.records:
        if record["event"] == "ACK":
            last_ack = max(last_ack, record["ack"])
        elif record["event"] == "WINDOW":
            congestion_window = record["new"]
        elif record["event"] == "QUEUED" and record["attempt"] == 1:
            in_flight = record["seq"] - last_ack
            allowed = min(rwnd, limit or rwnd)
            if congestion_window is not None:
                allowed = max(1, min(allowed, int(congestion_window + ROUNDING)))
            closest = max(closest, in_flight)
            if in_flight > allowed:
                message = timeline.frame_of(message_id(record))
                problem = f"{in_flight} messages without an ACK, the window allowed {allowed}"
                findings.frame(message, problem) if message else findings.record(record, problem)
    if findings.rows:
        return FAIL, "הלקוח שלח הודעה חדשה כשהחלון כבר היה מלא."
    if congestion_window is None:
        return WARNING, "ב-Log אין רשומות WINDOW, ולכן נבדקו רק חלון המשתמש וחלון השרת."
    return PASS, (f"בכל שליחה של הודעה חדשה, מספר ההודעות בלי ACK היה בתוך החלון באותו רגע. "
                  f"השיא היה {closest} הודעות (חלון המשתמש {limit}, חלון השרת {rwnd}).")


def _timeouts(timeline: Timeline, findings: _Findings) -> tuple[str, str]:
    """After a timeout, the first message to leave is the one whose timer expired, as another attempt."""
    log = timeline.log
    if log is None:
        repeated = sum(m.header["attempt"] > 1 for m in timeline.transfer.data)
        return WARNING, (f"{NO_LOG}. Timeout קורה בתוך הלקוח ולא נראה ברשת. "
                         f"בהקלטה יש {repeated} שידורים חוזרים, אבל אי אפשר לדעת מה גרם להם.")
    count = lost_again = 0
    for position, record in enumerate(log.records):
        if record["event"] != "TIMEOUT" or "seq" not in record:
            continue
        count += 1
        following = next((r for r in log.records[position + 1:] if r["event"] in ("QUEUED", "TIMEOUT")), None)
        if following is None or following["event"] == "TIMEOUT" or following["seq"] != record["seq"] or following["attempt"] < 2:
            findings.record(record, f"message {record['seq']} was not retransmitted")
        elif any(message_id(r) == message_id(following) for r in log.of("DROPPED")):
            lost_again += 1  # the simulated network dropped the retransmission too: not the client's fault
        elif timeline.frame_of(message_id(following)) is None:
            findings.record(record, f"the retransmission of {record['seq']} is in the log but not in the capture")
    if findings.rows:
        return FAIL, "היה Timeout שלא הוביל לשידור חוזר."
    if not count:
        return PASS, "לא היה Timeout בהרצה הזו, ולכן לא נדרש שידור חוזר בגללו."
    explanation = f"הטיימר נגמר {_count(count, 'פעם אחת', 'פעמים')}, ובכל פעם ההודעה הישנה ביותר נשלחה מיד שוב."
    if lost_again:
        explanation += f" שידורים חוזרים שגם הם נזרקו ברשת המדומה, ולכן אין להם פריים: {lost_again}."
    return PASS, explanation


# ------------------------------------------------------------------ our additions

def _course(timeline: Timeline, findings: _Findings) -> tuple[str, str]:
    """SYN, SYN/ACK, ACK, then data, and at the end FIN/ACK that confirms an identical file."""
    transfer = timeline.transfer
    steps = {"SYN": transfer.first("SYN"), "SYN/ACK": transfer.first("SYN/ACK"),
             "ACK": next((m for m in transfer.messages if m.header.get("phase") == "handshake"), None)}
    refused = transfer.first("RST")
    if refused is not None:
        findings.frame(refused, f"RST: {refused.header['reason']}")
        return FAIL, "ההעברה הופסקה באמצע."
    missing = [name for name, message in steps.items() if message is None]
    if missing:
        return WARNING, f"חסר בהקלטה: {', '.join(missing)}. כנראה ההקלטה התחילה מאוחר מדי."
    frames = [message.frame for message in steps.values()]
    first_data = transfer.data[0] if transfer.data else None
    if frames != sorted(frames) or (first_data and first_data.frame < frames[-1]):
        findings.frame(first_data or steps["ACK"], "sent before the handshake was complete")
        return FAIL, "לחיצת היד לא הושלמה לפני שליחת המידע."
    answer = transfer.first("FIN/ACK")
    if answer is None:
        return WARNING, "אין FIN/ACK בהקלטה. ההעברה לא הסתיימה, או שההקלטה נעצרה מוקדם מדי."
    if not answer.header["ok"]:
        findings.frame(answer, "ok=false: the received file is different")
        return FAIL, "השרת קיבל קובץ שונה מהמקור."
    return PASS, (f"לחיצת היד בפריימים {frames[0]}, {frames[1]}, {frames[2]}. בפריים {answer.frame} השרת אישר שקיבל "
                  f"קובץ זהה ({answer.header['bytes']:,} בתים, לפי SHA-256).")


def _acknowledgements(timeline: Timeline, findings: _Findings) -> tuple[str, str]:
    """Replays what arrived, and compares each cumulative ACK with what the server really had."""
    transfer = timeline.transfer
    if transfer.first("SYN") is None:
        return WARNING, "ההקלטה התחילה באמצע ההעברה, ולכן לא ידוע מה כבר הגיע לשרת."
    receiver, previous, highest_sent = ReceiverModel(), -1, -1
    for message in transfer.messages:
        if message.is_data:
            receiver.receive(message.header["seq"], message.header["size_ver"])
            highest_sent = max(highest_sent, message.header["seq"])
        elif message.is_data_ack:
            ack = message.header["ack"]
            if ack > receiver.last_in_order:
                findings.frame(message, f"acknowledges {ack}, but only {receiver.last_in_order} arrived without a gap")
            elif ack < previous:
                findings.frame(message, f"moved back from {previous} to {ack}")
            previous = max(previous, ack)
            receiver.announce(message.header)
    if findings.rows:
        return FAIL, "השרת אישר הודעה שלא הגיעה, או שה-ACK ירד."
    unanswered = len(transfer.data) - len(transfer.data_acks)
    if unanswered > 0:
        return WARNING, f"{unanswered} הודעות DATA בלי ACK בהקלטה. כל ACK שכן נמצא היה נכון."
    return PASS, f"{len(transfer.data_acks)} הודעות ACK, וכל אחת אישרה רק רצף שלם של הודעות שכבר הגיעו."


def _message_size(timeline: Timeline, findings: _Findings) -> tuple[str, str]:
    limits: dict[int, int] = {}
    for message in timeline.transfer.messages:
        if message.type == "SIZE" or message.is_data_ack:
            limits.setdefault(message.header["size_ver"], message.header["max_msg_size"])
        elif message.is_data:
            limit = limits.get(message.header["size_ver"])
            if limit is not None and message.data_size > limit:
                findings.frame(message, f"{message.data_size} bytes, the maximum was {limit}")
    if findings.rows:
        return FAIL, "הלקוח שלח הודעה גדולה מהמקסימום שהשרת קבע."
    if not limits:
        return WARNING, "אין בהקלטה הודעה שבה השרת קבע את הגודל המקסימלי."
    sizes = list(limits.values())
    if len(sizes) > 1:
        return PASS, f"השרת שינה את הגודל {len(sizes) - 1} פעמים (בין {min(sizes)} ל-{max(sizes)} בתים), והלקוח ציית בכולן."
    return PASS, f"כל הודעות ה-DATA היו עד {sizes[0]} בתים."


def _congestion_window(timeline: Timeline, findings: _Findings) -> tuple[str, str]:
    """A loss reduces the window by the factor of the algorithm, a timeout to 1, and the records form one chain."""
    log = timeline.log
    if log is None:
        return WARNING, f"{NO_LOG}. חלון העומס נמצא רק שם."
    changes, algorithm = log.of("WINDOW"), log.settings.get("cc")
    if not changes or algorithm not in LOSS_FACTORS:
        return WARNING, "אין ב-Log רשומות של חלון העומס."
    factor, window = LOSS_FACTORS[algorithm], changes[0]["old"]
    losses = timeouts = 0
    pending: Optional[dict[str, Any]] = None  # a loss or a timeout that the window did not react to yet
    for record in log.records:
        if record["event"] == "FAST_RETRANSMIT" or (record["event"] == "TIMEOUT" and "seq" in record):
            pending = record
            losses += record["event"] == "FAST_RETRANSMIT"
            timeouts += record["event"] == "TIMEOUT"
        elif record["event"] == "QUEUED" and pending is not None:
            if window > 1:  # it cannot be reduced below 1
                findings.record(pending, f"the window stayed {window:g}")
            pending = None
        elif record["event"] == "WINDOW":
            old, new, cause = record["old"], record["new"], record["cause"]
            if abs(old - window) > ROUNDING:
                findings.record(record, f"starts at {old:g}, but the previous record ended at {window:g}")
            expected = {"loss": factor * old, "timeout": 1.0}.get(cause)
            if expected is not None:
                pending = None
                if abs(new - expected) > ROUNDING:
                    findings.record(record, f"{cause}: {old:g} became {new:g} and not {expected:g}")
            window = new
    if findings.rows:
        return FAIL, "חלון העומס לא השתנה לפי הכללים של האלגוריתם."
    explanation = f"{algorithm.upper()}, {len(changes)} שינויים בחלון."
    if losses:
        explanation += f" אחרי {_count(losses, 'איבוד אחד', 'איבודים')} החלון ירד ל-{factor:.0%}."
    if timeouts:
        explanation += f" אחרי {_count(timeouts, 'Timeout אחד', 'מקרי Timeout')} הוא חזר ל-1."
    if not losses and not timeouts:
        explanation += " לא היו איבודים, ולכן הוא לא קטן."
    return PASS, explanation


def _log_matches_capture(timeline: Timeline, findings: _Findings) -> tuple[str, str]:
    """Every message that the log calls SENT is in the capture exactly once, and a DROPPED one is not there at all."""
    log = timeline.log
    if log is None:
        return WARNING, f"{NO_LOG}, ולכן אין עם מה להשוות."
    sent = {message_id(r): r for r in log.of("SENT")}
    dropped = {message_id(r) for r in log.of("DROPPED")}
    for identifier, messages in timeline.frames.items():
        if identifier in dropped:
            findings.frame(messages[0], "the log says it was dropped, but it was sent")
        elif identifier not in sent:
            findings.frame(messages[0], "the log does not have it")
        for extra in messages[1:]:
            findings.frame(extra, f"a copy of frame {messages[0].frame}: the client sent it once")
    if findings.rows:
        return FAIL, "יש סתירה בין ה-Log להקלטה."
    not_captured = [record for identifier, record in sent.items() if identifier not in timeline.frames]
    if not_captured:
        for record in not_captured:
            findings.record(record, "sent by the client, not in the capture")
        return WARNING, f"{len(not_captured)} הודעות שנשלחו לא נמצאות בהקלטה. כנראה היא לא כיסתה את כל ההרצה."
    return PASS, (f"{len(sent)} הודעות DATA שנשלחו לפי ה-Log מופיעות בהקלטה, כל אחת פעם אחת. "
                  f"{_count(len(dropped), 'הודעה אחת שנזרקה לא מופיעה', 'הודעות שנזרקו לא מופיעות')} בה.")
