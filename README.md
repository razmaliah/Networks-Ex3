# EX3 - Reliable Transport over UDP

A client and a server that transfer a file reliably over UDP, with our own version of the ideas behind TCP:
three-way handshake, segmentation, sliding window, cumulative ACKs, a timer, retransmission and
congestion control (CUBIC or Compound).
The protocol is described in [protocol.md](protocol.md).

```
client (sends a file)  --UDP-->  server (rebuilds it and checks that it is identical)
```

## Requirements

Python 3.10 or newer. The client and the server need no extra packages. The tests need `pytest`: `pip install pytest`.

## Running

```bash
# terminal 1
python server.py --config input_example.txt

# terminal 2
python client.py --config input_example.txt
```

The received file is saved to `received/output.txt`. The server keeps waiting for more transfers until `Ctrl+C`.

There are three ways to give the values, and they can be combined:

* **Input file:** `--config input_example.txt`. The same file can serve both programs; each uses its own keys.
* **Command line:** for example `--window-size 8`. Overrides the input file.
* **Typed by the user:** run `python server.py` or `python client.py` without any values, and the program asks for them.

```bash
python server.py --maximum-msg-size 20 --dynamic-message-size True --output received/notes.txt
python client.py --message notes.txt --window-size 8 --loss-prob 0.05
python client.py --text "hello" --delay-ms 0
```

### A controlled loss

`--drop 3,7` always loses the first attempt of messages 3 and 7, so the retransmission can be seen every time:

```bash
python client.py --config input_example.txt --loss-prob 0 --drop 3                    # found by 3 duplicate ACKs
python client.py --config input_example.txt --loss-prob 0 --drop 3 --window-size 2    # found by the timer
```

### Choosing the congestion control

`--cc cubic` or `--cc compound` (or `cc:` in the input file). With the same `--loss-prob`, `--delay-ms` and `--seed`, both algorithms
lose the same messages. To see the congestion window at work, `--window-size` has to be large and the file at least a few hundred KB;
with the default window of 4, the window of the user is the one that limits the client.

```bash
python client.py --message big_file.bin --window-size 64 --timeout 1 --loss-prob 0.01 --seed 1 --cc cubic
python client.py --message big_file.bin --window-size 64 --timeout 1 --loss-prob 0.01 --seed 1 --cc compound
```

Every change of the window is written to the log of the client, with its cause.

### Options

| Program | Options (defaults in parentheses) |
|---------|-----------------------------------|
| both | `--config`, `--host` (127.0.0.1), `--port` (5557), `--log` (a new file in `logs/`), `--timeout` (5 seconds) |
| `server.py` | `--maximum-msg-size` (400), `--dynamic-message-size` (False), `--output` (received/output.txt) |
| `client.py` | `--message` or `--text`, `--window-size` (4), `--cc` (cubic), `--loss-prob` (0.02), `--delay-ms` (50), `--seed` (1), `--drop` |

## Files

| File | What it is |
|------|------------|
| `client.py` | The client: handshake, size request, transfer, end |
| `sender.py` | The rules of the sending side: window, timer, retransmission |
| `congestion.py` | Congestion control: CUBIC and Compound |
| `network_sim.py` | The simulated loss and delay |
| `server.py` | The server: connections, answers, timers |
| `receiver.py` | The rules of the receiving side: order, ACKs, dynamic size |
| `messages.py` | Building and reading messages |
| `config.py` | Input file, command line and interactive input |
| `event_log.py` | The log of each run |
| `input_example.txt`, `input.txt` | Example input file, and the file it sends |
| `tests/` | Rules, congestion control, input, message format, and whole transfers over real sockets |

## Tests

```bash
python -m pytest tests -q
```
