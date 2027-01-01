"""The "reliable transfer" tab (dashboard v3): the reconstructed exchange, the automatic checks and the window over time.

Only presentation. The reconstruction is in transfer.py and the checks are in checks.py.
"""

from __future__ import annotations

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from checks import FAIL, PASS, WARNING, CheckResult, run_checks
from models import CaptureAnalysis
from transfer import (DROPPED, DUPLICATE_ACK, DUPLICATE_MESSAGE, GAP, OLD_ACK, RETRANSMISSION, ClientLog, LogFormatError,
                      Timeline, find_transfers, read_client_log, run_results)

STATUS_ICONS = {PASS: "✅", WARNING: "⚠️", FAIL: "❌"}
MARK_COLORS = {  # background of a table row; the mark itself is also written in the row
    DROPPED: "rgba(220, 60, 61, 0.25)", RETRANSMISSION: "rgba(244, 114, 48, 0.28)",
    DUPLICATE_MESSAGE: "rgba(106, 76, 226, 0.22)", GAP: "rgba(251, 179, 21, 0.22)",
    DUPLICATE_ACK: "rgba(251, 179, 21, 0.12)", OLD_ACK: "rgba(128, 128, 128, 0.20)",
}
LOG_ROW_COLOR = "rgba(220, 60, 61, 0.12)"

BLUE, ORANGE, AQUA, VIOLET, RED = "#257de0", "#f47230", "#00b894", "#7d67ea", "#dc3c3d"
ALGORITHM_COLORS = {"cubic": BLUE, "compound": ORANGE}  # the same color in every chart
NAMES = {"cubic": "CUBIC", "compound": "Compound"}
MARGIN = {"l": 10, "r": 10, "t": 10, "b": 10}


def render_transfer(analysis: CaptureAnalysis) -> None:
    transfers = find_transfers(analysis.packets)
    if not transfers:
        st.info("אין בהקלטה הודעות של הפרוטוקול ממטלה 3. הלשונית הזו מיועדת להקלטה של `client.py` ו-`server.py` (UDP).")
        return
    st.markdown("הלשונית משחזרת את ההעברה מתוך ההקלטה, ובודקת אם היא התנהלה לפי הפרוטוקול. "
                "**מומלץ להעלות גם את ה-Log של הלקוח** (קובץ `client-...jsonl` מתיקיית `logs`): הודעה שנזרקה, "
                "Timeout וגודל החלון לא נראים ברשת, ולכן הם נמצאים רק שם.")
    log = _upload_log("Log של הלקוח (jsonl)", f"client_log_{analysis.file_name}")

    by_conn = {t.conn: t for t in transfers}
    if log is not None and log.conn not in by_conn:
        st.error(f"ה-Log שייך להרצה אחרת: החיבור שלו הוא {log.conn}, ובהקלטה יש {', '.join(map(str, by_conn))}. "
                 f"התוצאות למטה הן בלי Log.")
        log = None
    if len(transfers) > 1:
        conn = st.selectbox("חיבור", list(by_conn), index=list(by_conn).index(log.conn) if log else 0,
                            format_func=lambda c: f"{c} ({len(by_conn[c].messages)} messages)", key="transfer_conn")
        if log is not None and log.conn != conn:
            st.info(f"ה-Log שייך לחיבור {log.conn}, ולכן אינו מוצג עם החיבור שנבחר.")
            log = None
    else:
        conn = transfers[0].conn

    timeline = Timeline(by_conn[conn], log)
    _render_overview(timeline)
    _render_checks(run_checks(timeline))
    _render_exchange(timeline)
    if log is not None:
        _render_window(log)
        _render_comparison(log)


def _upload_log(label: str, key: str) -> ClientLog | None:
    uploaded = st.file_uploader(label, type=["jsonl", "log", "txt"], key=key)
    if uploaded is None:
        return None
    try:
        log = read_client_log(uploaded.getvalue(), uploaded.name)
    except LogFormatError as error:
        st.error(str(error))
        return None
    if log.skipped_lines:
        st.warning(f"{log.skipped_lines} שורות ב-Log לא תקינות, והן לא נכללות בניתוח.")
    return log


# ---------------------------------------------------------------- overview

def _render_overview(timeline: Timeline) -> None:
    transfer, log = timeline.transfer, timeline.log
    st.dataframe(pd.DataFrame([
        ("Connection", str(transfer.conn)), ("Client", transfer.client), ("Server", transfer.server),
        ("Frames", f"{transfer.messages[0].frame} - {transfer.messages[-1].frame}"),
        *((name, str(log.settings[key])) for name, key in _SETTINGS.items() if log and key in log.settings),
    ], columns=["Field", "Value"]), hide_index=True, width="stretch")

    columns = st.columns(5)
    columns[0].metric("הודעות DATA בהקלטה", f"{len(transfer.data):,}")
    columns[1].metric("שידורים חוזרים בהקלטה", sum(RETRANSMISSION in m.marks for m in transfer.data))
    if log is None:
        for column, name in zip(columns[2:], ("נזרקו", "Timeouts", "זמן העברה")):
            column.metric(name, "-", help="נמצא רק ב-Log של הלקוח")
        return
    results = run_results(log)
    columns[2].metric("נזרקו לפני השליחה", results["dropped"])
    columns[3].metric("Timeouts", results["timeouts"])
    columns[4].metric("זמן העברה", f"{results['seconds']:.2f} s", help="מההודעה הראשונה ועד ה-ACK האחרון")


_SETTINGS = {"Congestion control": "cc", "window_size": "window_size", "Maximum message size": "max_msg_size",
             "timeout (s)": "timeout", "loss_prob": "loss_prob", "delay_ms": "delay_ms", "seed": "seed"}


# ---------------------------------------------------------------- checks

def _render_checks(results: list[CheckResult]) -> None:
    st.subheader("בדיקה אוטומטית")
    # A column for each status: in one right-to-left line, the browser reorders the English names away from their icons.
    for column, status in zip(st.columns(3), (PASS, WARNING, FAIL)):
        column.metric(f"{STATUS_ICONS[status]} {status}", sum(r.status == status for r in results))
    st.caption("FAIL = ההרצה הפרה כלל של הפרוטוקול. WARNING = אין מספיק מידע כדי לבדוק עד הסוף.")
    for title, group in (("הבדיקות שנדרשות במטלה", [r for r in results if r.required]),
                         ("בדיקות שהוספנו", [r for r in results if not r.required])):
        st.markdown(f"**{title}**")
        for result in group:
            with st.container(border=True):
                st.markdown(f"{STATUS_ICONS[result.status]} **{result.status}** · {result.title}")
                st.markdown(result.explanation)
                if result.evidence:
                    st.caption("הפריימים או האירועים שגרמו לתוצאה:")
                    evidence = [{**row, "Frame": str(row["Frame"] or "-")} for row in result.evidence]
                    st.dataframe(pd.DataFrame(evidence), hide_index=True, width="stretch")


# ---------------------------------------------------------------- the exchange

FILTERS = {
    "הכל": lambda row: True,
    "רק חריגים": lambda row: bool(row["Marks"]) or row["Source"] == "Log",
    "DATA": lambda row: row["Type"] in ("DATA", "DROPPED", "CANCELLED"),
    "ACK": lambda row: row["Type"] == "ACK",
    "בקרה": lambda row: row["Type"] in ("SYN", "SYN/ACK", "SIZE_REQ", "SIZE", "FIN", "FIN/ACK", "RST"),
}


_NARROW_COLUMNS = ("Frame", "Source", "From", "Seq", "Attempt", "ACK", "For", "Status", "Size")


def _render_exchange(timeline: Timeline) -> None:
    st.subheader("שחזור השיחה")
    rows = timeline.rows()
    st.plotly_chart(_exchange_figure(timeline, rows), width="stretch")
    st.caption("כל נקודה היא הודעת DATA, לפי הזמן והמספר הסידורי שלה. הקו הוא ה-ACK המצטבר: כשהוא שטוח, "
               "השרת מחכה להודעה שחסרה, וכשהיא מגיעה הוא קופץ למעלה.")

    chosen = st.radio("מה להציג", list(FILTERS), horizontal=True, key="exchange_filter")
    table = pd.DataFrame([row for row in rows if FILTERS[chosen](row)])
    if table.empty:
        st.info("אין הודעות מהסוג הזה.")
        return
    # As text, because an empty cell in a column of numbers is displayed as "None".
    for column in ("Frame", "Seq", "Attempt", "ACK", "For", "Status", "Size"):
        table[column] = ["" if pd.isna(value) else str(value if column == "Status" else int(value)) for value in table[column]]
    # Styling thousands of rows is slow in the browser, and the marks are written in the table anyway.
    st.dataframe(table.style.apply(_row_color, axis=1).format({"Time (s)": "{:.6f}"})
                 if len(table) <= 3000 else table, hide_index=True, width="stretch", height=460,
                 column_config={"Marks": st.column_config.Column(width=125), "Note": st.column_config.Column(width=185),
                                **{name: st.column_config.Column(width=58) for name in _NARROW_COLUMNS}})
    with st.expander("מה כל עמודה וכל סימון אומרים"):
        st.markdown(
            "- **Source**: מאיפה השורה. PCAP היא חבילה שעברה ברשת, ו-Log הוא אירוע בתוך הלקוח שאין לו פריים. "
            "בשורה כזו, Note מפנה לפריים שבא בעקבותיו.\n"
            "- **For**: ההודעה שגרמה ל-ACK. **ACK**: ההודעה האחרונה שהגיעה בלי חור לפניה.\n"
            "- **Size**: בתים של הקובץ, בלי הכותרת.\n"
            f"- **{RETRANSMISSION}**: הודעת DATA עם Attempt גדול מ-1.\n"
            f"- **{DROPPED}**: נזרקה ברשת המדומה לפני השליחה, ולכן אין לה פריים.\n"
            f"- **{GAP}**: ההודעה הגיעה לפני הודעה שקודמת לה. Note אומר מה חסר.\n"
            f"- **{DUPLICATE_MESSAGE}**: אותה הודעה כבר נשלחה בפריים קודם.\n"
            f"- **{DUPLICATE_ACK}**: אותו מספר ACK כמו קודם. שלושה כאלה ברצף, בגלל חור, הם סימן לאיבוד.\n"
            f"- **{OLD_ACK}**: ACK נמוך ממה שכבר התקבל.")


def _exchange_figure(timeline: Timeline, rows: list[dict]) -> go.Figure:
    figure = go.Figure()
    acks = [(timeline.relative(m.time), m.header["ack"], m.frame) for m in timeline.transfer.data_acks if m.header["ack"] >= 0]
    if acks:
        x, y, frames = zip(*acks)
        figure.add_scatter(x=x, y=y, customdata=frames, name="ACK", mode="lines", line={"color": AQUA, "width": 2, "shape": "hv"},
                           hovertemplate="ACK %{y}<br>frame %{customdata}<br>%{x:.3f} s<extra></extra>")
    groups = [("DATA", BLUE, "circle", 6, lambda r: r["Type"] == "DATA" and RETRANSMISSION not in r["Marks"]),
              (RETRANSMISSION, ORANGE, "diamond", 11, lambda r: r["Type"] == "DATA" and RETRANSMISSION in r["Marks"]),
              (DROPPED, RED, "x", 9, lambda r: r["Type"] == "DROPPED")]
    for name, color, symbol, size, belongs in groups:
        points = [r for r in rows if belongs(r)]
        if points:
            place = [f"frame {r['Frame']}" if r["Frame"] else r["Note"] for r in points]
            figure.add_scatter(x=[r["Time (s)"] for r in points], y=[r["Seq"] for r in points], customdata=place, name=name,
                               mode="markers", marker={"color": color, "symbol": symbol, "size": size},
                               hovertemplate=name + " %{y}<br>%{customdata}<br>%{x:.3f} s<extra></extra>")
    return _layout(figure, "Message number (seq)", height=380)


def _row_color(row: pd.Series) -> list[str]:
    marks = row["Marks"] or ""
    color = next((c for mark, c in MARK_COLORS.items() if mark in marks), LOG_ROW_COLOR if row["Source"] == "Log" else "")
    return [f"background-color: {color}" if color else ""] * len(row)


# ---------------------------------------------------------------- congestion window

def _render_window(log: ClientLog) -> None:
    changes = log.of("WINDOW")
    if not changes:
        return
    algorithm = log.settings.get("cc", "")
    st.subheader(f"חלון העומס לאורך זמן: {NAMES.get(algorithm, algorithm)}")
    figure = go.Figure()
    _add_window(figure, log, "Window")
    if algorithm == "compound":
        for part, color in (("cwnd", AQUA), ("dwnd", VIOLET)):
            points = [r for r in changes if part in r]
            figure.add_scatter(x=[r["t"] - changes[0]["t"] for r in points], y=[r[part] for r in points], name=part, mode="lines",
                               line={"color": color, "width": 2, "shape": "hv", "dash": "dot"},
                               hovertemplate=part + " %{y:.1f}<br>%{x:.3f} s<extra></extra>")
    _add_window_events(figure, log)
    st.plotly_chart(_layout(figure, "Window (messages)"), width="stretch")
    st.caption("הזמן נמדד מתחילת ההעברה. החלון נמדד בהודעות. "
               + ("החלון הוא הסכום של cwnd, שמגיב לאיבודים, ושל dwnd, שמגיב ל-RTT." if algorithm == "compound" else
                  "אחרי איבוד הוא יורד ל-70%, ואז חוזר לפי הנוסחה הקובית."))
    with st.expander("כל שינויי החלון"):
        columns = ["t", "old", "new", "cause", "seq", "ack", "ssthresh", "wmax", "cwnd", "dwnd", "rtt_ms", "base_rtt_ms", "diff"]
        table = pd.DataFrame(changes)
        table = table[[c for c in columns if c in table]].assign(t=lambda d: (d["t"] - d["t"].iloc[0]).round(6))
        st.dataframe(_whole_numbers(table, "seq", "ack"), hide_index=True, width="stretch")


def _add_window(figure: go.Figure, log: ClientLog, name: str) -> None:
    changes = log.of("WINDOW")
    figure.add_scatter(x=[r["t"] - changes[0]["t"] for r in changes], y=[r["new"] for r in changes],
                       customdata=[r["cause"] for r in changes], name=name, mode="lines",
                       line={"color": ALGORITHM_COLORS.get(log.settings.get("cc"), BLUE), "width": 2, "shape": "hv"},
                       hovertemplate=name + " %{y:.1f}<br>%{customdata}<br>%{x:.3f} s<extra></extra>")


def _add_window_events(figure: go.Figure, log: ClientLog) -> None:
    start = log.of("WINDOW")[0]["t"]
    for cause, name, symbol in (("loss", "Loss (3 duplicate ACKs)", "triangle-down"), ("timeout", "Timeout", "x")):
        points = [r for r in log.of("WINDOW") if r["cause"] == cause]
        if points:
            figure.add_scatter(x=[r["t"] - start for r in points], y=[r["old"] for r in points], name=name, mode="markers",
                               customdata=[[r.get("seq"), r["new"]] for r in points],
                               marker={"color": RED, "symbol": symbol, "size": 10},
                               hovertemplate=name + "<br>message %{customdata[0]}<br>%{y:.1f} to %{customdata[1]:.1f}"
                                                    "<br>%{x:.3f} s<extra></extra>")


# ---------------------------------------------------------------- comparison of two runs

_CONDITIONS = ("bytes", "max_msg_size", "window_size", "rwnd", "timeout", "loss_prob", "delay_ms", "seed")


def _render_comparison(log: ClientLog) -> None:
    st.subheader("השוואה להרצה נוספת")
    st.markdown("כדי להשוות את CUBIC ל-Compound, העלו את ה-Log של ההרצה השנייה, שרצה באותם תנאים.")
    other = _upload_log("Log של הרצה נוספת (jsonl)", "comparison_log")
    if other is None:
        return
    different = [key for key in _CONDITIONS if log.settings.get(key) != other.settings.get(key)]
    if other.conn == log.conn:
        st.warning("זה אותו Log. צריך Log של הרצה אחרת.")
        return
    if different:
        st.warning(f"ההשוואה לא הוגנת, כי התנאים שונים: {', '.join(different)}.")
    else:
        st.success("שתי ההרצות היו באותם תנאים: אותו גודל קובץ, חלון, timeout, איבוד, השהיה ו-seed.")

    logs = [log, other]
    names = [NAMES.get(run.settings.get("cc"), "?") for run in logs]
    if names[0] == names[1]:
        names = [f"{names[0]} (1)", f"{names[1]} (2)"]
    results = [run_results(run) for run in logs]
    measures = [("Total time (s)", "seconds", "{:.2f}"), ("Throughput (KB/s)", "kb_per_second", "{:.1f}"),
                ("Retransmissions", "retransmissions", "{}"), ("Timeouts", "timeouts", "{}"),
                ("Fast retransmits", "fast_retransmits", "{}"), ("Dropped", "dropped", "{}"),
                ("Average window", "average_window", "{:.1f}")]
    st.dataframe(pd.DataFrame([{"Measure": title, **{name: form.format(r[key]) for name, r in zip(names, results)}}
                               for title, key, form in measures]), hide_index=True, width="stretch")
    if all(run.of("WINDOW") for run in logs):
        figure = go.Figure()
        for run, name in zip(logs, names):
            _add_window(figure, run, name)
        if logs[0].settings.get("cc") == logs[1].settings.get("cc"):
            figure.data[1].line.color = VIOLET
        st.plotly_chart(_layout(figure, "Window (messages)"), width="stretch")


# ---------------------------------------------------------------- helpers

def _layout(figure: go.Figure, y_title: str, height: int = 340) -> go.Figure:
    figure.update_layout(height=height, margin=MARGIN, legend={"orientation": "h", "y": 1.12, "x": 0})
    figure.update_xaxes(title="Time (s)")
    figure.update_yaxes(title=y_title, rangemode="tozero")
    return figure


def _whole_numbers(table: pd.DataFrame, *columns: str) -> pd.DataFrame:
    """Empty cells turn a column of whole numbers into 3.0, 4.0... Int64 is a whole-number type that allows them."""
    return table.astype({c: "Int64" for c in columns if c in table})
