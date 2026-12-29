"""Reading the input: from a file, from the command line, or typed by the user (protocol.md, section 8).

All three ways end in the same parsing and the same checks, so a value is treated identically wherever it came from.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from messages import MAX_DATA_BYTES

JITTER_MS = 10.0  # the delay of each message is delay_ms plus or minus this


class ConfigError(ValueError):
    """An invalid value, an unknown key or a missing file. The text is shown to the user as is."""


@dataclass
class Config:
    message: str | None = None          # path of the file to send
    text: str | None = None             # or the text itself, typed by the user
    maximum_msg_size: int = 400
    window_size: int = 4
    timeout: float = 5.0
    dynamic_message_size: bool = False
    cc: str = "cubic"
    loss_prob: float = 0.02
    delay_ms: float = 50.0
    seed: int = 1
    drop: tuple[int, ...] = ()

    def payload(self) -> bytes:
        """The bytes the client has to send."""
        if self.text is not None:
            return self.text.encode("utf-8")
        if self.message is None:
            raise ConfigError("nothing to send: give a file (message) or a text")
        try:
            return Path(self.message).read_bytes()
        except OSError as error:
            raise ConfigError(f"cannot read the file to send, {self.message}: {error.strerror}") from error


# ---------------------------------------------------------------- parsing one value

def _integer(minimum: int, maximum: int | None = None) -> Callable[[str], int]:
    def parse(text: str) -> int:
        value = int(text)
        if value < minimum or (maximum is not None and value > maximum):
            raise ValueError
        return value
    return parse


def _number(is_valid: Callable[[float], bool]) -> Callable[[str], float]:
    def parse(text: str) -> float:
        value = float(text)
        if not is_valid(value):  # also refuses nan, because every comparison with it is false
            raise ValueError
        return value
    return parse


def _boolean(text: str) -> bool:
    try:
        return {"true": True, "false": False}[text.lower()]
    except KeyError:
        raise ValueError from None


def _congestion_control(text: str) -> str:
    if text.lower() not in ("cubic", "compound"):
        raise ValueError
    return text.lower()


def _sequence_numbers(text: str) -> tuple[int, ...]:
    numbers = tuple(int(part) for part in text.split(",") if part.strip())
    if any(number < 0 for number in numbers):
        raise ValueError
    return numbers


def _text(text: str) -> str:
    if not text:
        raise ValueError
    return text


# key -> (how to parse it, what to tell the user when it is invalid, question in interactive mode)
_KEYS: dict[str, tuple[Callable[[str], Any], str, str]] = {
    "message": (_text, "a file path", "File to send"),
    "text": (str, "text", "Text to send"),
    "maximum_msg_size": (_integer(1, MAX_DATA_BYTES), f"a whole number from 1 to {MAX_DATA_BYTES}",
                         "Maximum message size (bytes)"),
    "window_size": (_integer(1), "a whole number, at least 1", "Window size (messages)"),
    "timeout": (_number(lambda v: 0 < v < 3600), "a number of seconds above 0", "Timeout (seconds)"),
    "dynamic_message_size": (_boolean, "True or False", "Dynamic message size (True/False)"),
    "cc": (_congestion_control, "cubic or compound", "Congestion control (cubic/compound)"),
    "loss_prob": (_number(lambda v: 0 <= v <= 0.1), "a number from 0 to 0.1", "Loss probability (0 to 0.1)"),
    "delay_ms": (_number(lambda v: 0 <= v < 60_000), "a number of milliseconds, 0 or more", "Delay (ms)"),
    "seed": (int, "a whole number", "Random seed"),
    "drop": (_sequence_numbers, "message numbers separated by commas, e.g. 3,7",
             "Messages to drop on the first attempt (e.g. 3,7; empty for none)"),
}

CLIENT_KEYS = ("message", "text", "window_size", "timeout", "cc", "loss_prob", "delay_ms", "seed", "drop")
SERVER_KEYS = ("maximum_msg_size", "dynamic_message_size", "timeout")


def _parse(key: str, text: str) -> Any:
    parse, expected, _question = _KEYS[key]
    try:
        return parse(text)
    except ValueError:
        raise ConfigError(f"invalid value for {key}: {text!r} (expected {expected})") from None


# ---------------------------------------------------------------- the three sources

def read_input_file(path: Path) -> dict[str, Any]:
    """Reads an input file with one key:value per line. Empty lines and lines that start with # are skipped."""
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except OSError as error:
        raise ConfigError(f"cannot read the input file {path}: {error.strerror}") from error
    except UnicodeDecodeError:
        raise ConfigError(f"the input file {path} is not a UTF-8 text file") from None

    values: dict[str, Any] = {}
    for number, line in enumerate(lines, start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Only the first colon separates, because a Windows path has one of its own (C:\...).
        name, colon, text = line.partition(":")
        # "dynamic message size" is written with spaces in the assignment.
        key = name.strip().lower().replace(" ", "_")
        try:
            if not colon:
                raise ConfigError(f"expected key:value, got {line!r}")
            if key not in _KEYS:
                raise ConfigError(f"unknown key {name.strip()!r}")
            if key in values:
                raise ConfigError(f"{key} appears twice")
            values[key] = _parse(key, _without_quotes(text.strip()))
        except ConfigError as error:
            raise ConfigError(f"{path}, line {number}: {error}") from None
    if "message" in values:
        # "./input.txt" is relative to the input file, so the program can be started from any folder.
        values["message"] = str(path.parent / values["message"])
    return values


def _without_quotes(text: str) -> str:
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def add_arguments(parser: argparse.ArgumentParser, keys: tuple[str, ...]) -> None:
    """Adds --config and one option for each key, e.g. --window-size."""
    parser.add_argument("--config", type=Path, help="input file (see input_example.txt)")
    for key in keys:
        parser.add_argument("--" + key.replace("_", "-"), metavar="VALUE", help=_KEYS[key][1])


def load(arguments: argparse.Namespace, keys: tuple[str, ...]) -> Config:
    """Input file first, then the command line over it. With neither, the user is asked for every value."""
    values = read_input_file(arguments.config) if arguments.config else {}
    from_command_line = {key: _parse(key, getattr(arguments, key)) for key in keys if getattr(arguments, key) is not None}
    if "message" in from_command_line or "text" in from_command_line:
        # A source given on the command line replaces the one in the file, even if it is of the other kind.
        values.pop("message", None)
        values.pop("text", None)
    values.update(from_command_line)
    if not values:
        values = ask_user(keys)
    if "message" in values and "text" in values:
        raise ConfigError("give either message or text, not both")
    config = Config(**values)
    _check_combination(config, keys)
    return config


def ask_user(keys: tuple[str, ...]) -> dict[str, Any]:
    """Interactive mode. Enter keeps the default; an invalid answer is asked again."""
    print("Press Enter to accept the value in [brackets].")
    values: dict[str, Any] = {}
    remaining = list(keys)
    if "message" in remaining:
        remaining.remove("message")
        remaining.remove("text")
        source = "text" if _ask("Send a file or type a text? (file/text)", "file", ("file", "text")) == "text" else "message"
        values[source] = _ask_key(source, None)
    for key in remaining:
        values[key] = _ask_key(key, getattr(Config, key))
    return values


def _ask(question: str, default: str, options: tuple[str, ...]) -> str:
    while True:
        answer = _read_line(f"{question} [{default}]: ").strip().lower() or default
        if answer in options:
            return answer
        print(f"  please answer {' or '.join(options)}")


def _ask_key(key: str, default: Any) -> Any:
    question = _KEYS[key][2]
    shown = "" if default in (None, ()) else f" [{default}]"
    while True:
        answer = _read_line(f"{question}{shown}: ")
        if not answer.strip() and default is not None:
            return default
        try:
            return _parse(key, answer if key == "text" else _without_quotes(answer.strip()))
        except ConfigError as error:
            print(f"  {error}")


def _read_line(prompt: str) -> str:
    try:
        return input(prompt)
    except EOFError:
        raise ConfigError("no input: use --config or give the values on the command line") from None


def _check_combination(config: Config, keys: tuple[str, ...]) -> None:
    """Values that are valid one by one but cannot work together."""
    longest_delay = (config.delay_ms + JITTER_MS) / 1000 if config.delay_ms else 0.0
    if "delay_ms" in keys and config.timeout <= longest_delay:
        raise ConfigError(f"timeout ({config.timeout:g} s) must be longer than the simulated delay (up to "
                          f"{longest_delay:g} s), otherwise every message is retransmitted before its ACK can arrive")
