# EX3 Transport Protocol

A reliable, ordered file transfer that runs in the application layer on top of UDP.
UDP may lose, duplicate or reorder datagrams; everything TCP normally does about
that (handshake, segmentation, sliding window, ACKs, timer, retransmission,
congestion control) is done here by our own code.

The **client** is the sender of the file, the **server** is the receiver.

## 1. Message format

One UDP datagram = one message. A message is a header, optionally followed by data:

```
{"type":"DATA","conn":48213,"seq":2,"len":20,"attempt":1,"size_ver":0}\n<20 raw bytes of the file>
\_____________________________ header ______________________________/  \________ data _________/
```

* **Header:** one JSON object, UTF-8, on a single line that ends with `\n`.
* **Data:** raw bytes of the file, only in `DATA` messages. The other messages end after the `\n`.
* Everything up to the **first** `\n` is the header. `json.dumps()` never writes a raw
  newline, so a `\n` inside the data cannot be confused with the end of the header.
* No framing is needed between messages (unlike EX2): UDP keeps datagram boundaries.

Why this format: the header is readable in Wireshark, and the data stays exactly as it is
in the file. Putting the data inside the JSON would need Base64 (33% larger), because a cut
at an arbitrary byte can fall in the middle of a Hebrew letter.

Every header has these two fields:

| Field | Type | Meaning |
|-------|------|---------|
| `type` | string | One of the types in section 2. |
| `conn` | int | Random connection number chosen by the client. A message with another number belongs to an older run and is ignored. |

## 2. Message types

| Type | Direction | Purpose |
|------|-----------|---------|
| `SYN` | client → server | Open a connection |
| `SYN/ACK` | server → client | Accept it |
| `ACK` (`phase: "handshake"`) | client → server | Third step of the handshake |
| `SIZE_REQ` | client → server | "What is the largest message you accept?" |
| `SIZE` | server → client | The answer |
| `DATA` | client → server | One segment of the file |
| `ACK` (`phase: "data"`) | server → client | Cumulative acknowledgement |
| `FIN` | client → server | The whole file was acknowledged |
| `FIN/ACK` | server → client | Result of comparing the received file with the original |
| `RST` | both | The server refuses, or the client stops in the middle |

### Fields of each type

**`SYN`**, **`SYN/ACK`**, **`SIZE_REQ`**: only `type` and `conn`.

**`ACK` of the handshake:** `phase` = `"handshake"`.

**`SIZE`**

| Field | Type | Meaning |
|-------|------|---------|
| `max_msg_size` | int | Largest number of **data bytes** allowed in one `DATA` message (the header is not counted). |
| `size_ver` | int | Version of that size. Starts at 0, +1 on every change (section 5). |
| `rwnd` | int | Receiver window, in messages. Always 64. |
| `dynamic` | bool | Whether the server may change the size later. |

**`DATA`**

| Field | Type | Meaning |
|-------|------|---------|
| `seq` | int | Message number: 0, 1, 2 ... (M0, M1, M2 in the assignment). |
| `len` | int | Number of data bytes after the header. A mismatch means a damaged message; it is ignored. |
| `attempt` | int | 1 for the first transmission, 2 for the first retransmission, and so on. |
| `size_ver` | int | The size version by which this message was cut. |

**`ACK` of data**

| Field | Type | Meaning |
|-------|------|---------|
| `phase` | string | `"data"` |
| `ack` | int | Highest message number received **with no gap before it**. `-1` = nothing yet. |
| `for` | int | The `seq` of the message that caused this ACK. |
| `status` | string | What happened to that message, see below. |
| `max_msg_size`, `size_ver`, `rwnd` | int | As in `SIZE`. Sent in every ACK, so a lost ACK never hides a change. |

| `status` | Meaning |
|----------|---------|
| `"new"` | In order; `ack` moved forward. |
| `"gap"` | Arrived early: stored, but an earlier message is missing, so `ack` did not move. |
| `"duplicate"` | Already received; ignored. |
| `"stale"` | Cut by an old size version, or outside the receiver window; ignored. |

**`FIN`:** `last_seq` (int, `-1` for an empty file), `bytes` (int, file size), `sha256` (hex string of the original file).

**`FIN/ACK`:** `ok` (bool), `bytes` and `sha256` as computed from the **received** file.
`ok` is true only if both match the `FIN`.

**`RST`:** `reason` (string). The server sends it when another transfer is in progress, or for a connection it does not know
(for example, it was restarted). The client sends it when it stops in the middle, so the server is free at once.

A datagram that is not valid according to this section is ignored and written to the log.

## 3. Course of a transfer

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: SYN
    S->>C: SYN/ACK
    C->>S: ACK (handshake)
    C->>S: SIZE_REQ
    S->>C: SIZE (max_msg_size=20)
    C->>S: DATA seq=0
    C--xS: DATA seq=1 (dropped, never sent)
    C->>S: DATA seq=2
    S->>C: ACK ack=0 for=0 new
    S->>C: ACK ack=0 for=2 gap
    Note over C: timer of message 1 expires
    C->>S: DATA seq=1 attempt=2
    S->>C: ACK ack=2 for=1 new
    C->>S: FIN (bytes, sha256)
    S->>C: FIN/ACK ok=true
```

### Handshake, and what happens when a message is lost

| Lost message | Recovery |
|--------------|----------|
| `SYN` | The client gets no `SYN/ACK` within `timeout` and sends `SYN` again. |
| `SYN/ACK` | Same: the client repeats `SYN`; the server recognises `conn` and repeats `SYN/ACK`. |
| Handshake `ACK` | The server repeats `SYN/ACK` after `timeout`, and the client answers with `ACK` again. A `SIZE_REQ` with the right `conn` also proves that the client received the `SYN/ACK`, so the server accepts it as the third step. |
| `SIZE_REQ` / `SIZE` | The client repeats `SIZE_REQ` after `timeout`. |
| `FIN` / `FIN/ACK` | The client repeats `FIN`. The server remembers the last finished connection and repeats its answer. |

The client gives up with a clear error message after 10 consecutive attempts of the same
message. A server that hears nothing from its client for that long returns to listening.

No `DATA` is sent before the handshake is complete and the maximum size is known.

## 4. Segmentation, window and acknowledgements

**Segmentation.** The client cuts the file into messages of at most `max_msg_size` bytes. 80 bytes with a maximum of 20 give messages 0, 1, 2, 3. The last message may be shorter.

**Send window.** The number of messages that were sent and not yet acknowledged never exceeds

```
allowed = min(window_size, congestion window, rwnd)      (rounded down, at least 1)
```

The window moves only when an ACK arrives.

**Server.** Answers **every** `DATA` message immediately with one ACK:

1. The next expected message: it is written, any stored messages that now follow it are written too, and `ack` moves past all of them.
2. A later message: stored, and `ack` stays. Example: 0 arrives, then 2 → `ack=0`. When 1 arrives → `ack=2`.
3. A message that was already received: ignored, but still acknowledged, because the previous ACK may have been lost.

The one exception is a message above the maximum of its own size version. The client knew the limit, so the message is
ignored without an ACK and logged.

**Client, on an ACK:**

| ACK | Action |
|-----|--------|
| `ack` ≥ oldest unacknowledged message | Advance the window, move the timer, send new messages. |
| `ack` unchanged, `status: "gap"` | Duplicate ACK. The third in a row signals a loss (section 6). |
| `ack` unchanged, other status | Not a sign of loss; not counted. |
| `ack` lower than before | Old ACK that arrived late; ignored. |

## 5. Maximum message size

The **server** decides. Its value comes from the input file or from the user.
The client asks for it with `SIZE_REQ` and uses only the server's answer.

### Dynamic size

When `dynamic message size` is `True`, the server may change the size and announces it in its
ACKs, with `size_ver` increased by 1. **From the moment the client reads the new size, it never sends
a larger message, including retransmissions.**

This needs care: messages that were already numbered but not acknowledged were cut by the
old size, and sending them again unchanged could break the new limit. So on every change:

1. The server changes the size only at a point with no gap: nothing is stored ahead of `ack`.
2. The client cancels all unacknowledged messages, including those still waiting in its send
   queue, and cuts the file again **from the first unacknowledged byte** by the new size.
   Numbering continues from `ack + 1`, and `attempt` starts again from 1.
3. The new messages carry the new `size_ver`. Messages of the old version that were already on their
   way are answered with `status: "stale"` and ignored, so two different messages with the same number
   cannot be mixed up.

Example: `ack=4`, size 400 → 150. Messages 5, 6 (400 bytes each) were not acknowledged.
If the file ends there, those 800 bytes are sent as messages 5 to 10: five of 150 bytes and one of 50.

This is not a loss: the congestion window does not shrink, and the messages are not counted as retransmissions.

**When our server changes the size:** after every 20 messages received in order, it moves to the next of
100%, 50%, 75% of `maximum_msg_size` (at least 1 byte), and then starts over. The configured maximum is never
exceeded. A fixed order makes the runs repeatable.

## 6. Timer, retransmission and congestion control

The client has **one timer**, for the oldest message that was not acknowledged.

| Event | Timer |
|-------|-------|
| A message is sent and no timer is running | Start |
| An ACK moves the window, messages remain | Restart, now for the next oldest message |
| An ACK moves the window, nothing remains | Stop |
| The timer expires | Retransmit the oldest message, restart |

Two different signs of loss, because congestion control reacts to them differently:

* **Timeout:** no progress for `timeout` seconds. A strong sign of congestion: the congestion window returns to 1.
* **Three duplicate ACKs:** one message is missing but later ones arrive, so the network still works. The missing message is
  retransmitted without waiting for the timer, and the window shrinks by a factor.
  This needs three messages after the missing one, so with a window below 4 only the timer can detect a loss.

After three duplicate ACKs the client remembers the highest message sent so far. Until that message is acknowledged:
the window does not shrink again, and an ACK that moves forward but does not reach it reveals another missing
message, which is retransmitted at once.

**RTT** is measured from the moment a message is handed to the simulated network (section 7) until its ACK arrives,
for messages with `attempt` 1 only. After a retransmission it is impossible to know which copy was acknowledged.

### Congestion control

The user chooses `cubic` or `compound` (`cc`). Both decide the **congestion window**: how many messages may be sent and not
yet acknowledged. It is measured in messages, may be a fraction, and is rounded down when it is used (section 4).

Common to both:

* **Start:** the window is 2 and `ssthresh` is 64. A high `ssthresh` lets slow start end because of a loss and not because of an arbitrary number.
* **Slow start** (`cwnd < ssthresh`): +1 for every ACK that moves the window. Two messages leave for each one that arrived, so the window doubles every RTT.
* **Limit:** the window does not grow above `min(window_size, rwnd)`. A window that the client cannot use would say nothing about the network.
* **During recovery** from a loss the window does not grow, until everything that was sent before the loss was detected is acknowledged.
* A second timeout in a row, with a window that is already 1, changes neither the window nor `ssthresh` and `Wmax`. Otherwise the size that
  the network did carry before the congestion would be forgotten. The time `t` of CUBIC does start again.
* `ssthresh` is never below 2.

#### CUBIC

Above `ssthresh` the window depends on the **time** since the last congestion event, and not on the number of ACKs:

```
W(t) = C * (t - K)^3 + Wmax        K = cbrt(Wmax * (1 - BETA) / C)        C = 0.4, BETA = 0.7
```

`Wmax` is the window before the last congestion event, `t` is the time since it in seconds, and `K` is when the window is expected to
be back at `Wmax`. At `t=0` the formula gives exactly `0.7 * Wmax`.

| Event | Action |
|-------|--------|
| ACK, `cwnd` ≥ `ssthresh` | `cwnd = W(t)`, never lower than it already is |
| Three duplicate ACKs | `Wmax = cwnd`, `cwnd = 0.7 * cwnd`, `ssthresh = cwnd` |
| Timeout | `Wmax = cwnd`, `ssthresh = 0.7 * cwnd`, `cwnd = 1` |

If slow start reaches `ssthresh` without any loss, there is no `Wmax` yet. The current window is used, with `K = 0`.

Example: a loss with a window of 40 → 28. `K = cbrt(40 * 0.3 / 0.4) = 3.1` seconds. After 1 second the window is 36.3, after 2 seconds 39.5,
after 3.1 seconds 40, and after 5 seconds 42.7: fast, then almost flat around the size where the loss happened, then fast again.

#### Compound

The window is a sum: `wnd = min(cwnd + dwnd, rwnd)`.

* `cwnd` reacts to **losses**, like the classic TCP.
* `dwnd` reacts to **delay**. Once every RTT, the client estimates how many of its messages are waiting in queues:

```
Expected = wnd / BaseRTT        Actual = wnd / RTT        diff = (Expected - Actual) * BaseRTT
```

`BaseRTT` is the lowest RTT measured so far, and `RTT` is that of the last measured message.

| Event | Action |
|-------|--------|
| ACK, `cwnd` ≥ `ssthresh` | `cwnd += 1 / wnd`, which is about +1 every RTT |
| Once every RTT, `diff < 5` | `dwnd += 0.5 * wnd^0.75 - 1` (at least 0): the network looks free |
| Once every RTT, `diff ≥ 5` | `dwnd -= diff` (at least 0): messages are waiting, slow down **before** a loss |
| Three duplicate ACKs | `cwnd` and `dwnd` are halved, `ssthresh = cwnd` |
| Timeout | `ssthresh = wnd / 2`, `cwnd = 1`, `dwnd = 0` |

`dwnd` stays 0 during the first slow start, which is fast enough by itself. The 1 is subtracted because `cwnd` already adds it.

The form of the growth, `ALPHA * wnd^0.75 - 1`, is that of the original Compound TCP. The constants are ours. The original ones (`ALPHA = 1/8`, a threshold of
30 messages) are meant for windows of hundreds and thousands: with 1/8, `dwnd` does not grow at all below a window of 16, and our window is at most 64.

Example: `wnd = 20`, `BaseRTT = 40` ms, `RTT = 50` ms → `diff = (0.5 - 0.4) * 40 = 4` messages in queues.

## 7. Simulated network

On localhost nothing is lost and the RTT is tens of microseconds, so the client simulates a network for its `DATA`
messages, **before** the call to `sendto()`:

* **Loss.** A random number in [0,1) is drawn for each transmission. Below `loss_prob`, the message is not sent and is logged as `DROPPED`.
  It therefore does not appear in the PCAP either, and the log and the PCAP describe the same reality.
* **Delay.** Every other message waits `delay_ms` ± 10 ms and is then sent. The wait happens in a separate send
  queue, so the client keeps processing ACKs meanwhile. Messages leave in the order they entered: a message
  never overtakes the one before it, and a long delay also holds back those behind it. `delay_ms:0` turns the delay and the jitter off.

The random numbers depend on `seed`, `size_ver`, `seq` and `attempt`, and not on the order of the draws. With the same seed,
CUBIC and Compound lose the same messages on the same attempts, even though they send at different times.

**`attempt` and the PCAP.** A dropped message leaves no trace in the PCAP, so its retransmission is the first copy that appears there.
Without `attempt` it would look like an ordinary first transmission.

## 8. Input

Every value can come from an input file or from the user (command line, or typed when the program asks).
A value given on the command line overrides the file.

```
message:"./input.txt"
maximum_msg_size:400
window_size:4
timeout:5
dynamic message size:False
cc:cubic
loss_prob:0.02
delay_ms:50
seed:1
```

| Key | Used by | Values | Default |
|-----|---------|--------|---------|
| `message` | client | Path of the file to send, relative to the input file | required |
| `text` | client | The text itself, instead of `message`; our addition | none |
| `maximum_msg_size` | server | 1 to 60000 bytes | 400 |
| `window_size` | client | Messages, at least 1 | 4 |
| `timeout` | both | Seconds, above 0, fractions allowed | 5 |
| `dynamic message size` | server | `True` / `False` | `False` |
| `cc` | client | `cubic` / `compound` | `cubic` |
| `loss_prob` | client | 0 to 0.1 | 0.02 |
| `delay_ms` | client | 0 or more | 50 |
| `seed` | client | Integer | 1 |
| `drop` | client | Message numbers whose first attempt is always dropped, e.g. `3,7`. For a controlled loss scenario; our addition. | none |

An invalid value or an unknown key stops the program with a message that names it. So does a `timeout` that is not longer than
the simulated delay, since every message would then be retransmitted before its ACK can arrive.

## 9. Log

Each side writes one JSON object per line. The dashboard uses the client's log as the source of truth for losses,
and the PCAP to check independently what really passed through the network.

Every record has `conn`, `time` (wall clock, seconds since 1970, comparable with the PCAP), `t` (seconds since the start of the run)
and `event`:

| Event | Side | Additional fields |
|-------|------|-------------------|
| `QUEUED` | client | `seq`, `attempt`, `size_ver`, `len`; the message entered the simulated network |
| `SENT` | client | same; `sendto()` was called, matches a frame in the PCAP |
| `DROPPED` | client | same; never sent |
| `CANCELLED` | client | same; was still waiting in the queue when the size changed, never sent |
| `ACK` | client | `ack`, `for`, `status`, `rtt_ms` if measured |
| `TIMEOUT` | client | `seq` whose timer expired; for a control message, `waiting_for` and `attempt` |
| `FAST_RETRANSMIT` | client | `seq`, `ack` |
| `WINDOW` | client | `old`, `new`, `cause`, the `seq` or `ack` that caused it, `ssthresh`; for CUBIC also `wmax`; for Compound also `cwnd`, `dwnd`, `rtt_ms`, `base_rtt_ms`, `diff` |
| `SIZE` | both | `old`, `new`, `size_ver` |
| `RECEIVED` | server | `seq`, `attempt`, `size_ver`, `len`, `status`, `ack` |
| `STATE` | both | `state`: handshake, transfer, finished, failed. The client's `transfer` record also holds the settings of the run |
| `IGNORED` | both | `reason` |

Every change of the congestion window has a `WINDOW` record. Its `old` is always the `new` of the previous one, so the records are enough to draw the
window over time. The values of `cause`:

| `cause` | Algorithm | Meaning |
|---------|-----------|---------|
| `start` | both | The initial window |
| `slow_start` | both | An ACK below `ssthresh` |
| `cubic` | CUBIC | Growth by `W(t)` |
| `additive_increase` | Compound | Growth of `cwnd` |
| `delay_low`, `delay_high` | Compound | Growth or reduction of `dwnd` because of the RTT |
| `loss` | both | Three duplicate ACKs |
| `timeout` | both | The timer expired |

A `SENT` record and a PCAP frame are matched by `conn`, `size_ver`, `seq` and `attempt`, not only by time.
