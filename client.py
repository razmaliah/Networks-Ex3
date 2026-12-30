"""The client: opens a connection, asks for the maximum message size, and sends a file reliably over UDP.

    python client.py --config input_example.txt
    python client.py --message notes.txt --window-size 8 --loss-prob 0.05
    python client.py                      (asks for every value)

The protocol is described in protocol.md. The rules of the window, the timer and the retransmissions are in sender.py.
"""

from __future__ import annotations

import argparse
import hashlib
import random
import socket
import sys
import time
from pathlib import Path

import config as configuration
from config import Config, ConfigError
from congestion import ALGORITHMS
from event_log import EventLog, default_log_path
from messages import (ACK, FIN, FIN_ACK, PHASE_DATA, PHASE_HANDSHAKE, RECEIVE_BUFFER, RST, SIZE, SIZE_REQ, SYN, SYN_ACK,
                      InvalidMessage, Message, decode, encode)
from network_sim import SimulatedNetwork
from sender import MAX_ATTEMPTS, Sender, Statistics, TransferError

POLL_SECONDS = 0.5  # the longest single wait; on Windows a blocking recv() ignores Ctrl+C


class Client:
    """One connection to the server, from SYN to FIN/ACK."""

    def __init__(self, settings: Config, server: tuple[str, int], log: EventLog):
        self._settings = settings
        self._payload = settings.payload()
        self._log = log
        self._conn = random.SystemRandom().randrange(1, 2**31)
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # A connected UDP socket accepts datagrams only from this address.
        self._socket.connect(server)

    def run(self) -> Statistics:
        """Performs the whole transfer. Raises TransferError if it fails."""
        try:
            self._handshake()
            size = self._ask_for_size()
            started = time.perf_counter()
            stats = self._send_file(size)
            self._print_summary(stats, time.perf_counter() - started)
            self._finish()
            self._log.write("STATE", self._conn, state="finished")
            return stats
        except (TransferError, KeyboardInterrupt) as error:
            self._log.write("STATE", self._conn, state="failed", reason=str(error) or "interrupted")
            self._send(RST, reason="the client stopped")  # so the server does not wait for the rest
            raise
        finally:
            self._socket.close()

    # ------------------------------------------------------------ the four phases

    def _handshake(self) -> None:
        self._log.write("STATE", self._conn, state="handshake")
        self._request(SYN, expected=SYN_ACK)
        self._send(ACK, phase=PHASE_HANDSHAKE)
        print(f"connected (connection {self._conn})")

    def _ask_for_size(self) -> Message:
        size = self._request(SIZE_REQ, expected=SIZE)
        dynamic = ", may change during the transfer" if size["dynamic"] else ""
        print(f"maximum message size: {size['max_msg_size']} bytes{dynamic}")
        print(f"congestion control: {self._settings.cc}")
        return size

    def _send_file(self, size: Message) -> Statistics:
        settings = self._settings
        self._log.write("STATE", self._conn, state="transfer", bytes=len(self._payload),
                        max_msg_size=size["max_msg_size"], window_size=settings.window_size, rwnd=size["rwnd"],
                        timeout=settings.timeout, cc=settings.cc, loss_prob=settings.loss_prob,
                        delay_ms=settings.delay_ms, seed=settings.seed)
        network = SimulatedNetwork(self._send_datagram, self._log, settings.loss_prob, settings.delay_ms, settings.seed,
                                   settings.drop)
        try:
            sender = Sender(self._conn, self._payload, size["max_msg_size"], settings.window_size, size["rwnd"],
                            settings.timeout, ALGORITHMS[settings.cc](), network, self._log,
                            report=lambda text: print(f"  {text}"))
            sender.fill_window()
            while not sender.is_done:
                message = self._receive(sender.deadline)
                if message is None:
                    sender.on_timeout()
                elif message.type == ACK and message["phase"] == PHASE_DATA:
                    sender.on_ack(message)
            self._last_seq = sender.last_acknowledged
            return sender.stats
        finally:
            network.close()

    def _finish(self) -> None:
        checksum = hashlib.sha256(self._payload).hexdigest()
        answer = self._request(FIN, expected=FIN_ACK, last_seq=self._last_seq, bytes=len(self._payload), sha256=checksum)
        if not answer["ok"]:
            raise TransferError("the server received a different file")
        print(f"the server confirmed an identical file (SHA-256 {checksum[:16]}...)")

    # ------------------------------------------------------------ messages

    def _request(self, message_type: str, expected: str, **fields: object) -> Message:
        """Sends a control message and waits for its answer. No answer in time: sends it again."""
        for attempt in range(1, MAX_ATTEMPTS + 1):
            self._send(message_type, **fields)
            deadline = time.perf_counter() + self._settings.timeout
            while (message := self._receive(deadline)) is not None:
                if message.type == expected:
                    return message
                if message.type == SYN_ACK:
                    # The server repeats it because our ACK, the third step of the handshake, was lost.
                    self._send(ACK, phase=PHASE_HANDSHAKE)
            self._log.write("TIMEOUT", self._conn, waiting_for=expected, attempt=attempt)
            print(f"  no {expected} within {self._settings.timeout:g} s (attempt {attempt} of {MAX_ATTEMPTS})")
        raise TransferError(f"no {expected} from the server after {MAX_ATTEMPTS} attempts. Is it running?")

    def _send(self, message_type: str, **fields: object) -> None:
        self._send_datagram(encode(message_type, self._conn, **fields))

    def _send_datagram(self, datagram: bytes) -> None:
        try:
            self._socket.send(datagram)
        except OSError as error:  # not fatal: UDP promises nothing, and the message is repeated after the timeout
            self._log.write("IGNORED", self._conn, reason=f"sending failed: {error}")

    def _receive(self, deadline: float | None) -> Message | None:
        """The next valid message of this connection, or None once the deadline has passed."""
        assert deadline is not None, "waiting without a running timer would never end"
        while (remaining := deadline - time.perf_counter()) > 0:
            self._socket.settimeout(min(remaining, POLL_SECONDS))
            try:
                message = decode(self._socket.recv(RECEIVE_BUFFER))
            except TimeoutError:
                continue
            except ConnectionResetError:
                # Windows reports here that an earlier message reached a closed port. The server may still start.
                self._log.write("IGNORED", self._conn, reason="the server's port is closed")
                continue
            except InvalidMessage as error:
                self._log.write("IGNORED", self._conn, reason=str(error))
                continue
            if message.conn != self._conn:
                self._log.write("IGNORED", self._conn, reason=f"{message.type} of connection {message.conn}")
                continue
            if message.type == RST:
                raise TransferError(f"the server refused: {message['reason']}")
            return message
        return None

    def _print_summary(self, stats: Statistics, seconds: float) -> None:
        kilobytes = len(self._payload) / 1024
        print(f"sent {len(self._payload):,} bytes in {seconds:.2f} s ({kilobytes / max(seconds, 1e-6):,.1f} KB/s)")
        print(f"  transmissions: {stats.transmissions}, dropped: {stats.dropped}, "
              f"retransmissions: {stats.retransmissions}")
        print(f"  timeouts: {stats.timeouts}, fast retransmits: {stats.fast_retransmits}, "
              f"size changes: {stats.size_changes}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Sends a file reliably over UDP (see protocol.md).")
    parser.add_argument("--host", default="127.0.0.1", help="server address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5557, help="server port (default: 5557)")
    parser.add_argument("--log", type=Path, help="log file (default: a new file in logs/)")
    configuration.add_arguments(parser, configuration.CLIENT_KEYS)
    arguments = parser.parse_args()

    log = None
    try:
        settings = configuration.load(arguments, configuration.CLIENT_KEYS)
        log = EventLog(arguments.log or default_log_path("client"))
        Client(settings, (arguments.host, arguments.port), log).run()
        return 0
    except (ConfigError, TransferError) as error:
        print(f"error: {error}", file=sys.stderr)
    except (OSError, OverflowError) as error:  # an address that does not exist, an unwritable log
        print(f"error: {error}", file=sys.stderr)
    except KeyboardInterrupt:
        print("\nstopped by the user", file=sys.stderr)
    finally:
        if log is not None:
            log.close()
            print(f"log: {log.path}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
