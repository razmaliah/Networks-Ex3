"""Shared tools for the tests: a real server in a thread, and a relay that loses chosen messages."""

import json
import socket
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from client import Client  # noqa: E402
from config import Config  # noqa: E402
from event_log import EventLog  # noqa: E402
from messages import decode  # noqa: E402
from server import Server  # noqa: E402


class Relay:
    """Stands between the client and the server, and loses the messages that `should_drop` chooses.

    should_drop(message, count): count is 1 for the first message of this type and direction, 2 for the second...
    """

    def __init__(self, server_address, should_drop):
        self._server = server_address
        self._should_drop = should_drop
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._socket.bind(("127.0.0.1", 0))
        self._socket.settimeout(0.1)
        self.address = self._socket.getsockname()
        self.passed = []  # (direction, message) of everything that was not dropped
        self._client = None
        self._counts = {}
        self._is_running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        while self._is_running:
            try:
                datagram, source = self._socket.recvfrom(65535)
            except (TimeoutError, ConnectionResetError):
                continue
            from_server = source == self._server
            if not from_server:
                self._client = source
            message = decode(datagram)
            direction = "server" if from_server else "client"
            key = (direction, message.type)
            self._counts[key] = self._counts.get(key, 0) + 1
            if not self._should_drop(direction, message, self._counts[key]):
                self.passed.append((direction, message))
                self._socket.sendto(datagram, self._client if from_server else self._server)

    def stop(self):
        self._is_running = False
        self._thread.join()
        self._socket.close()


class TransferLab:
    """Runs transfers against a real server on a free port, and gives access to the logs and the received file."""

    def __init__(self, folder: Path):
        self._folder = folder
        self.output = folder / "received" / "output.bin"
        self._cleanup = []

    def start_server(self, **settings) -> Server:
        log = EventLog(self._folder / "server.jsonl")
        server = Server(Config(**{"timeout": 0.3, **settings}), ("127.0.0.1", 0), self.output, log)
        server._socket.settimeout(0.05)  # the tests should not wait half a second for every check of the timers
        self.server_address = server.address
        thread = threading.Thread(target=server.serve, daemon=True)
        thread.start()
        self._cleanup.append(lambda: (server.stop(), thread.join(), log.close()))
        return server

    def start_relay(self, should_drop) -> Relay:
        relay = Relay(self.server_address, should_drop)
        self._cleanup.append(relay.stop)
        return relay

    def send(self, payload: bytes, address=None, **settings):
        source = self._folder / "source.bin"
        source.write_bytes(payload)
        settings = {"message": str(source), "timeout": 0.3, "delay_ms": 0, "loss_prob": 0, **settings}
        log = EventLog(self._folder / "client.jsonl")
        try:
            return Client(Config(**settings), address or self.server_address, log).run()
        finally:
            log.close()

    def events(self, side: str, name: str | None = None) -> list[dict]:
        lines = (self._folder / f"{side}.jsonl").read_text(encoding="utf-8").splitlines()
        records = [json.loads(line) for line in lines]
        return [record for record in records if name is None or record["event"] == name]

    def close(self):
        for action in reversed(self._cleanup):
            action()


@pytest.fixture
def lab(tmp_path):
    lab = TransferLab(tmp_path)
    yield lab
    lab.close()
