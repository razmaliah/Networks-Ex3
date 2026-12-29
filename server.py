"""The server: receives files that client.py sends reliably over UDP.

    python server.py --config input_example.txt
    python server.py --maximum-msg-size 20 --output received/notes.txt
    python server.py                      (asks for every value)

It handles one transfer at a time and then waits for the next one, until Ctrl+C. The protocol is described in
protocol.md; the rules of ordering and ACKs are in receiver.py.
"""

from __future__ import annotations

import argparse
import socket
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

import config as configuration
from config import Config, ConfigError
from event_log import EventLog, default_log_path
from messages import (ACK, DATA, FIN, FIN_ACK, PHASE_DATA, PHASE_HANDSHAKE, RECEIVE_BUFFER, RECEIVER_WINDOW, RST, SIZE,
                      SIZE_REQ, SYN, SYN_ACK, InvalidMessage, Message, decode, encode)
from receiver import Receiver
from sender import MAX_ATTEMPTS

Address = tuple[str, int]

POLL_SECONDS = 0.5  # how often the loop wakes up without messages; on Windows a blocking recv() ignores Ctrl+C


@dataclass
class Connection:
    conn: int
    client: Address
    receiver: Receiver
    is_established: bool = False
    syn_ack_attempts: int = 0
    syn_ack_deadline: float = 0.0
    last_heard: float = field(default_factory=time.perf_counter)


class Server:
    def __init__(self, settings: Config, address: Address, output: Path, log: EventLog):
        self._settings = settings
        self._output = output
        self._log = log
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # A full window of the largest messages must fit, or the operating system itself would lose messages.
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RECEIVER_WINDOW * RECEIVE_BUFFER)
        self._socket.bind(address)
        self._socket.settimeout(POLL_SECONDS)
        self._connection: Connection | None = None
        # The last finished transfer: if its FIN/ACK is lost the client repeats FIN, and gets the same answer.
        self._finished: tuple[int, Address, dict[str, object]] | None = None
        self._is_running = True

    @property
    def address(self) -> Address:
        return self._socket.getsockname()

    def serve(self) -> None:
        """Handles messages until stop() or Ctrl+C."""
        try:
            while self._is_running:
                self._receive_one()
                self._check_timers()
        finally:
            if self._connection:
                self._abandon("the server stopped")
            self._socket.close()

    def stop(self) -> None:
        self._is_running = False

    # ------------------------------------------------------------ receiving

    def _receive_one(self) -> None:
        try:
            datagram, client = self._socket.recvfrom(RECEIVE_BUFFER)
        except TimeoutError:
            return
        except ConnectionResetError:
            return  # Windows: an earlier answer reached a client that already closed its socket
        try:
            message = decode(datagram)
        except InvalidMessage as error:
            self._log.write("IGNORED", None, reason=str(error))
            return

        if message.type == SYN:
            self._on_syn(message, client)
        elif self._connection and (message.conn, client) == (self._connection.conn, self._connection.client):
            self._connection.last_heard = time.perf_counter()
            self._on_message(self._connection, message)
        elif message.type == FIN and self._finished and self._finished[:2] == (message.conn, client):
            self._send(message.conn, client, FIN_ACK, **self._finished[2])
        elif message.type in (DATA, SIZE_REQ, FIN):
            # For example, the server was restarted in the middle of the transfer.
            self._send(message.conn, client, RST, reason="unknown connection")
            self._log.write("IGNORED", message.conn, reason=f"{message.type} of an unknown connection")

    def _on_syn(self, message: Message, client: Address) -> None:
        connection = self._connection
        if connection and (message.conn, client) != (connection.conn, connection.client):
            self._send(message.conn, client, RST, reason="busy with another transfer")
            return
        if connection is None:
            receiver = Receiver(self._output, self._settings.maximum_msg_size, self._settings.dynamic_message_size)
            self._connection = connection = Connection(message.conn, client, receiver)
            self._log.write("STATE", message.conn, state="handshake")
            print(f"connection {message.conn} from {client[0]}:{client[1]}")
        self._send_syn_ack(connection)  # also for a repeated SYN: our first answer was lost

    def _on_message(self, connection: Connection, message: Message) -> None:
        if message.type == ACK and message["phase"] == PHASE_HANDSHAKE:
            self._establish(connection)
        elif message.type == SIZE_REQ:
            # It can be sent only after SYN/ACK was received, so it completes the handshake even if the ACK was lost.
            self._establish(connection)
            receiver = connection.receiver
            self._send(connection.conn, connection.client, SIZE, max_msg_size=receiver.max_msg_size,
                       size_ver=receiver.size_ver, rwnd=RECEIVER_WINDOW, dynamic=receiver.dynamic)
        elif message.type == RST:
            self._abandon(message["reason"])
        elif message.type == DATA and connection.is_established:
            self._on_data(connection, message)
        elif message.type == FIN and connection.is_established:
            self._on_fin(connection, message)
        else:
            self._log.write("IGNORED", connection.conn, reason=f"unexpected {message.type}")

    def _on_data(self, connection: Connection, message: Message) -> None:
        receiver = connection.receiver
        status = receiver.on_data(message)
        if status is None:
            self._log.write("IGNORED", connection.conn, reason=f"message {message['seq']} has {len(message.data)} bytes, "
                                                              f"above the maximum of {receiver.max_msg_size}")
            return
        self._log.write("RECEIVED", connection.conn, seq=message["seq"], attempt=message["attempt"],
                        size_ver=message["size_ver"], len=len(message.data), status=status, ack=receiver.last_in_order)
        change = receiver.update_size()
        if change:
            old, new = change
            self._log.write("SIZE", connection.conn, old=old, new=new, size_ver=receiver.size_ver)
            print(f"  maximum message size changed from {old} to {new}, after message {receiver.last_in_order}")
        # Every message is answered at once, also a duplicate one: the ACK of the first copy may have been lost.
        self._send(connection.conn, connection.client, ACK, phase=PHASE_DATA, ack=receiver.last_in_order,
                   **{"for": message["seq"]}, status=status, max_msg_size=receiver.max_msg_size,
                   size_ver=receiver.size_ver, rwnd=RECEIVER_WINDOW)

    def _on_fin(self, connection: Connection, message: Message) -> None:
        if message["last_seq"] != connection.receiver.last_in_order:
            self._log.write("IGNORED", connection.conn, reason="FIN before all the messages arrived")
            return
        result = connection.receiver.finish(message)
        self._finished = (connection.conn, connection.client, result)
        self._connection = None
        self._send(connection.conn, connection.client, FIN_ACK, **result)
        self._log.write("STATE", connection.conn, state="finished" if result["ok"] else "failed", **result)
        if result["ok"]:
            print(f"  received {result['bytes']:,} bytes in {message['last_seq'] + 1} messages, identical to the original")
            print(f"  saved to {self._output}")
        else:
            print("  the received file is different from the original, and was not saved")

    # ------------------------------------------------------------ timers

    def _check_timers(self) -> None:
        connection = self._connection
        if connection is None:
            return
        now = time.perf_counter()
        if not connection.is_established and now >= connection.syn_ack_deadline:
            if connection.syn_ack_attempts >= MAX_ATTEMPTS:
                self._abandon("the handshake was not completed")
            else:
                self._send_syn_ack(connection)
        elif now - connection.last_heard > MAX_ATTEMPTS * self._settings.timeout:
            self._abandon("the client stopped answering")

    def _send_syn_ack(self, connection: Connection) -> None:
        self._send(connection.conn, connection.client, SYN_ACK)
        connection.syn_ack_attempts += 1
        connection.syn_ack_deadline = time.perf_counter() + self._settings.timeout

    def _establish(self, connection: Connection) -> None:
        if not connection.is_established:
            connection.is_established = True
            self._log.write("STATE", connection.conn, state="transfer")

    def _abandon(self, reason: str) -> None:
        assert self._connection is not None
        self._connection.receiver.abandon()
        self._log.write("STATE", self._connection.conn, state="failed", reason=reason)
        print(f"  connection {self._connection.conn} ended before the file was complete: {reason}")
        self._connection = None

    def _send(self, conn: int, client: Address, message_type: str, **fields: object) -> None:
        try:
            self._socket.sendto(encode(message_type, conn, **fields), client)
        except OSError as error:
            self._log.write("IGNORED", conn, reason=f"sending {message_type} failed: {error}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Receives files over UDP (see protocol.md).")
    parser.add_argument("--host", default="127.0.0.1", help="address to listen on (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5557, help="port to listen on (default: 5557)")
    parser.add_argument("--output", type=Path, default=Path("received/output.txt"),
                        help="where to save the received file (default: received/output.txt)")
    parser.add_argument("--log", type=Path, help="log file (default: a new file in logs/)")
    configuration.add_arguments(parser, configuration.SERVER_KEYS)
    arguments = parser.parse_args()

    log = None
    try:
        settings = configuration.load(arguments, configuration.SERVER_KEYS)
        log = EventLog(arguments.log or default_log_path("server"))
        server = Server(settings, (arguments.host, arguments.port), arguments.output, log)
        dynamic = " (dynamic)" if settings.dynamic_message_size else ""
        print(f"listening on {arguments.host}:{arguments.port}, maximum message size {settings.maximum_msg_size} "
              f"bytes{dynamic}. Ctrl+C to stop.")
        server.serve()
    except KeyboardInterrupt:
        print("\nstopped")
        return 0
    except (ConfigError, OSError, OverflowError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    finally:
        if log is not None:
            log.close()
            print(f"log: {log.path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
