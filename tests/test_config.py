"""The input: file, command line and interactive mode."""

import argparse
import builtins

import pytest

import config
from config import CLIENT_KEYS, SERVER_KEYS, ConfigError, load, read_input_file

ASSIGNMENT_EXAMPLE = '''message:"./input.txt"
maximum_msg_size:400
window_size:4
timeout:5
dynamic message size:False
cc:cubic
'''


def write(tmp_path, text, name="config.txt"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def parse(keys, *arguments):
    parser = argparse.ArgumentParser()
    config.add_arguments(parser, keys)
    return load(parser.parse_args(arguments), keys)


def test_the_example_of_the_assignment(tmp_path):
    (tmp_path / "input.txt").write_bytes(b"content")
    settings = parse(CLIENT_KEYS, "--config", str(write(tmp_path, ASSIGNMENT_EXAMPLE)))
    assert (settings.maximum_msg_size, settings.window_size, settings.timeout) == (400, 4, 5)
    assert (settings.dynamic_message_size, settings.cc) == (False, "cubic")
    assert (settings.loss_prob, settings.delay_ms) == (0.02, 50)  # the defaults of the assignment
    assert settings.payload() == b"content"  # "./" is the folder of the input file, not the current one


def test_command_line_overrides_the_file(tmp_path):
    path = str(write(tmp_path, ASSIGNMENT_EXAMPLE))
    settings = parse(CLIENT_KEYS, "--config", path, "--window-size", "9", "--drop", "3, 7", "--text", "hi")
    assert (settings.window_size, settings.drop, settings.payload()) == (9, (3, 7), b"hi")
    assert parse(SERVER_KEYS, "--config", path, "--dynamic-message-size", "true").dynamic_message_size is True


@pytest.mark.parametrize("line, expected", [
    ("maximum_msg_size:0", "maximum_msg_size"),
    ("maximum_msg_size:60001", "maximum_msg_size"),
    ("window_size:-1", "window_size"),
    ("window_size:4.5", "window_size"),
    ("timeout:0", "timeout"),
    ("timeout:nan", "timeout"),
    ("dynamic message size:maybe", "dynamic_message_size"),
    ("cc:reno", "cc"),
    ("loss_prob:0.5", "loss_prob"),
    ("delay_ms:-5", "delay_ms"),
    ("drop:1,x", "drop"),
    ("message:", "message"),
    ("windowsize:4", "unknown key"),
    ("just some text", "key:value"),
    ("seed:1\nseed:2", "twice"),
])
def test_invalid_lines_name_the_problem_and_the_line(tmp_path, line, expected):
    path = write(tmp_path, "# comment\n\n" + line)
    with pytest.raises(ConfigError) as error:
        read_input_file(path)
    assert expected in str(error.value) and "line" in str(error.value)


def test_missing_files(tmp_path):
    with pytest.raises(ConfigError, match="cannot read the input file"):
        read_input_file(tmp_path / "missing.txt")
    with pytest.raises(ConfigError, match="cannot read the file to send"):
        parse(CLIENT_KEYS, "--message", str(tmp_path / "missing.txt")).payload()


def test_timeout_shorter_than_the_delay_is_refused():
    with pytest.raises(ConfigError, match="longer than the simulated delay"):
        parse(CLIENT_KEYS, "--text", "x", "--timeout", "0.05")
    assert parse(CLIENT_KEYS, "--text", "x", "--timeout", "0.05", "--delay-ms", "0").timeout == 0.05
    assert parse(SERVER_KEYS, "--timeout", "0.05").timeout == 0.05  # the server does not simulate a delay


def test_interactive_mode_asks_again_after_an_invalid_answer(monkeypatch):
    answers = iter(["text", "hello", "abc", "8", "", "compound", "", "0", "", "2"])
    monkeypatch.setattr(builtins, "input", lambda prompt: next(answers))
    settings = parse(CLIENT_KEYS)
    assert settings.payload() == b"hello"
    assert (settings.window_size, settings.timeout, settings.cc) == (8, 5.0, "compound")
    assert (settings.loss_prob, settings.delay_ms, settings.seed, settings.drop) == (0.02, 0, 1, (2,))


def test_no_input_at_all(monkeypatch):
    def closed_input(prompt):
        raise EOFError
    monkeypatch.setattr(builtins, "input", closed_input)
    with pytest.raises(ConfigError, match="no input"):
        parse(SERVER_KEYS)
