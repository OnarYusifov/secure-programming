"""Tests for the audit log (T17): the allow-lists, the file and the hooks."""

import json
import os
import sys
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import pytest

from yunarpass import audit, fsperm, storage
from yunarpass.audit import EVENTS, FAILURE, SUCCESS, AuditLog, format_event
from yunarpass.storage import LOG_FILE, LOG_FILE_OLD, DataDir, StorageError, UnsafeFileError

NOW = datetime(2026, 11, 27, 15, 2, 3, tzinfo=UTC)
ENTRY_ID = "3f9c0d2e8a7b4c61a2e5f0b9d8c7a6e1"
# A value for every field, as a caller would pass it.
GOOD: dict[str, str | int] = {
    "user": "alice",
    "entry": ENTRY_ID,
    "counter": 4,
    "reason": "auto",
    "error": "OSError",
}


@pytest.fixture
def data_dir(tmp_path: Path) -> DataDir:
    return DataDir.open(tmp_path / "data")


@pytest.fixture
def log(data_dir: DataDir) -> AuditLog:
    return AuditLog(data_dir, lambda: NOW)


def lines(data_dir: DataDir, name: str = LOG_FILE) -> list[dict[str, object]]:
    text = (data_dir.path / name).read_text("ascii")
    return [json.loads(line) for line in text.splitlines()]


# --- One line --------------------------------------------------------------------


@pytest.mark.parametrize("event", sorted(EVENTS))
def test_every_event_takes_exactly_its_own_fields(event: str) -> None:
    fields = {name: GOOD[name] for name in EVENTS[event]}
    line = format_event(event, SUCCESS, NOW, **fields)
    assert line.endswith(b"\n") and line.count(b"\n") == 1
    assert json.loads(line) == {
        "time": "2026-11-27T15:02:03Z",
        "event": event,
        "outcome": SUCCESS,
        **fields,
    }
    for name in GOOD.keys() - EVENTS[event]:
        with pytest.raises(ValueError, match="has no field"):
            format_event(event, SUCCESS, NOW, **{name: GOOD[name]})


def test_a_field_that_is_none_is_left_out() -> None:
    line = format_event("login", FAILURE, NOW, user=None)
    assert json.loads(line) == {
        "time": "2026-11-27T15:02:03Z",
        "event": "login",
        "outcome": "failure",
    }


def test_the_time_is_utc() -> None:
    local = datetime(2026, 11, 27, 17, 2, 3).astimezone()
    line = json.loads(format_event("login", SUCCESS, local, user="alice"))
    assert line["time"] == local.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.mark.parametrize(
    ("event", "outcome"),
    [("password", SUCCESS), ("login", "maybe"), ("", SUCCESS), ("LOGIN", SUCCESS)],
)
def test_unknown_events_and_outcomes_are_refused(event: str, outcome: str) -> None:
    with pytest.raises(ValueError):
        format_event(event, outcome, NOW)


SECRET = "correct horse battery staple"


@pytest.mark.parametrize(
    ("event", "field", "value"),
    [
        # A password typed into the username field: off the username allow-list.
        ("login", "user", SECRET),
        ("login", "user", "Alice"),
        ("login", "user", "alice\nforged"),
        ("login", "user", ""),
        ("login", "user", 7),
        ("entry.add", "entry", "github"),
        ("entry.add", "entry", ENTRY_ID.upper()),
        ("entry.add", "entry", ENTRY_ID[:-1]),
        ("entry.add", "counter", -1),
        ("entry.add", "counter", 2**63),
        ("entry.add", "counter", True),
        ("entry.add", "counter", "4"),
        ("lock", "reason", "because I said so"),
        ("error", "error", "OSError: [Errno 2] C:\\Users\\alice\\secret.txt"),
        ("error", "error", "Bad Name"),
    ],
)
def test_a_value_off_the_allow_list_is_refused_without_repeating_it(
    event: str, field: str, value: str | int
) -> None:
    with pytest.raises(ValueError) as caught:
        format_event(event, SUCCESS, NOW, **{field: value})
    if value != "":
        assert str(value) not in str(caught.value)


def test_a_line_is_ascii_json_with_every_control_character_escaped() -> None:
    # No allowed value has control characters, but the encoding alone would
    # still keep one event on one line (log injection, CWE-117).
    line = format_event("error", FAILURE, NOW, error="ValueError")
    assert line.isascii()
    assert all(byte >= 0x20 for byte in line[:-1])


def test_error_name_is_the_class_name_only() -> None:
    error = OSError(5, "I/O error", "C:\\Users\\alice\\vault.json")
    assert audit.error_name(error) == "OSError"
    weird = type("Not A Name", (Exception,), {})
    assert audit.error_name(weird()) == "Exception"


# --- The file --------------------------------------------------------------------


def test_record_appends_one_line_per_event_to_a_private_file(
    data_dir: DataDir, log: AuditLog
) -> None:
    log.record("register", SUCCESS, user="alice")
    log.record("login", FAILURE, user=None)
    log.record("login", SUCCESS, user="alice")
    assert [(line["event"], line["outcome"], line.get("user")) for line in lines(data_dir)] == [
        ("register", SUCCESS, "alice"),
        ("login", FAILURE, None),
        ("login", SUCCESS, "alice"),
    ]
    fd = os.open(data_dir.path / LOG_FILE, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        fsperm.check_private_fd(fd)  # created owner-only
    finally:
        os.close(fd)


def test_a_log_that_cannot_be_written_does_not_stop_the_caller(
    data_dir: DataDir, log: AuditLog, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(self: DataDir, line: bytes) -> None:
        raise StorageError("the audit log could not be written")

    monkeypatch.setattr(DataDir, "append_log", broken)
    log.record("login", SUCCESS, user="alice")  # no exception
    assert not (data_dir.path / LOG_FILE).exists()


def test_a_value_off_the_allow_list_writes_nothing(data_dir: DataDir, log: AuditLog) -> None:
    with pytest.raises(ValueError):
        log.record("login", FAILURE, user=SECRET)
    assert not (data_dir.path / LOG_FILE).exists()


def test_a_hard_link_in_place_of_the_log_is_refused(data_dir: DataDir, tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere.txt"
    elsewhere.write_bytes(b"")
    (data_dir.path / LOG_FILE).hardlink_to(elsewhere)
    with pytest.raises(UnsafeFileError):
        data_dir.append_log(b"x\n")
    assert elsewhere.read_bytes() == b""


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need a privilege on Windows")
def test_a_symlink_in_place_of_the_log_is_refused(data_dir: DataDir, tmp_path: Path) -> None:
    target = tmp_path / "target.txt"
    target.write_bytes(b"")
    (data_dir.path / LOG_FILE).symlink_to(target)
    with pytest.raises(UnsafeFileError):
        data_dir.append_log(b"x\n")
    assert target.read_bytes() == b""


def test_a_log_open_to_other_users_is_refused(
    data_dir: DataDir, grant_others_read: Callable[[Path], None]
) -> None:
    data_dir.append_log(b"first\n")
    grant_others_read(data_dir.path / LOG_FILE)
    with pytest.raises(UnsafeFileError):
        data_dir.append_log(b"second\n")
    assert (data_dir.path / LOG_FILE).read_bytes() == b"first\n"


def test_a_full_log_is_rotated(data_dir: DataDir, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(storage, "MAX_LOG_BYTES", 20)
    for number in range(5):
        data_dir.append_log(f"line {number}\n".encode())  # 7 bytes each
    # Two lines fit in 20 bytes; the third starts a new log.
    assert (data_dir.path / LOG_FILE_OLD).read_bytes() == b"line 2\nline 3\n"
    assert (data_dir.path / LOG_FILE).read_bytes() == b"line 4\n"


@pytest.mark.parametrize("line", [b"", b"x" * (storage.MAX_LOG_BYTES + 1)], ids=["empty", "over"])
def test_an_empty_or_oversized_line_is_refused(data_dir: DataDir, line: bytes) -> None:
    with pytest.raises(ValueError):
        data_dir.append_log(line)


# --- Errors on other threads -----------------------------------------------------


def test_an_error_on_a_thread_is_logged_by_class_and_prints_nothing(
    data_dir: DataDir,
    log: AuditLog,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(threading, "excepthook", threading.excepthook)
    monkeypatch.setattr(sys, "unraisablehook", sys.unraisablehook)
    audit.install_hooks(log)

    def fail() -> None:
        raise OSError(5, "I/O error", "C:\\Users\\alice\\secret-path")

    thread = threading.Thread(target=fail)
    thread.start()
    thread.join()
    captured = capfd.readouterr()
    assert captured.out == captured.err == ""
    (line,) = lines(data_dir)
    assert (line["event"], line["outcome"], line["error"]) == ("error", FAILURE, "OSError")
    assert "secret-path" not in (data_dir.path / LOG_FILE).read_text("ascii")


def test_a_write_that_makes_no_progress_ends_the_loop(
    data_dir: DataDir, log: AuditLog, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(os, "write", lambda fd, data: 0)
    with pytest.raises(StorageError):
        data_dir.append_log(b"x\n")
    log.record("login", SUCCESS, user="alice")  # the log stays silent
