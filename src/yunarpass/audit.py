"""The audit log: one JSON line for each key event (T17).

The log is audit.log in the data directory. Each line is one JSON object:

    {"time": "2026-11-27T15:02:03Z", "event": "login", "outcome": "failure"}
    {"time": "2026-11-27T15:02:09Z", "event": "login", "outcome": "success", "user": "alice"}
    {"time": "2026-11-27T15:03:40Z", "event": "entry.add", "outcome": "success",
     "user": "alice", "entry": "3f9c0d2e8a7b4c61a2e5f0b9d8c7a6e1", "counter": 4}

(The last line is broken in two here only to fit the page.)

A secret can never be written to the log, because the log accepts only what
is on its allow-lists:

- the event names in EVENTS, each with the fields it may have;
- for each field, the values its check accepts: a username on the username
  allow-list, an entry ID of 32 hex digits, a save counter, a reason from
  REASONS, the name of an exception class.

A value that fails its check is refused with ValueError, and nothing is
written. There is no field for free text, so there is no field that a
password, a recovery key, a key, an entry name, an entry username, a URL or a
note could go into. The callers also follow one more rule: a username is
logged only if an account has it. Somebody who types a password into the
username field by mistake then never puts that password in the log.

JSON escapes every control character, so a value can never start a new line
or forge a second entry (log injection, CWE-117). The allow-lists make that a
second line of defence.

A log that cannot be written never stops a command and is never reported on
the screen: the log is a record for the account owner, and an error message
about it could show a path (T17). The storage layer writes the file with the
same checks as every other data file (T11, T12).

Unexpected errors are logged by the name of their class only. The message of
an exception can contain a path or a value, and a traceback can show the
values of local variables; neither goes to the log or to the screen.
install_hooks() does the same for errors on other threads, such as the
auto-lock and clipboard timers, which Python would otherwise print with a
full traceback.
"""

import contextlib
import json
import re
import sys
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Final

from yunarpass.entries import ID
from yunarpass.storage import DataDir, StorageError
from yunarpass.vaultfile import USERNAME

SUCCESS: Final = "success"
FAILURE: Final = "failure"
OUTCOMES = frozenset({SUCCESS, FAILURE})

# Why a vault was locked, or why an operation was refused.
REASONS = frozenset(
    {
        "command",  # the lock command
        "auto",  # auto-lock after the idle time
        "exit",  # the program ended: quit, Ctrl-C, end of input
        "error",  # a failed operation closed the session
        "not-owner",  # the account no longer owns the vault (access control)
    }
)

# Every event with the fields it may carry; "time", "event" and "outcome" are
# always there.
EVENTS: dict[str, frozenset[str]] = {
    "register": frozenset({"user"}),
    "login": frozenset({"user"}),
    "lock": frozenset({"user", "reason"}),
    "passwd": frozenset({"user"}),
    "recover": frozenset({"user"}),
    "entry.add": frozenset({"user", "entry", "counter"}),
    "entry.edit": frozenset({"user", "entry", "counter"}),
    "entry.rm": frozenset({"user", "entry", "counter"}),
    "entry.copy": frozenset({"user", "entry"}),
    "access.denied": frozenset({"user", "reason"}),
    "error": frozenset({"error"}),
}

_CLASS_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_MAX_COUNTER = 2**63 - 1
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

type Value = str | int | None


def _check_field(name: str, value: str | int) -> None:
    """Raise ValueError unless the value is allowed for this field."""
    match name:
        case "user":
            ok = isinstance(value, str) and USERNAME.fullmatch(value) is not None
        case "entry":
            ok = isinstance(value, str) and ID.fullmatch(value) is not None
        case "counter":
            # bool is a subclass of int: True is not a counter.
            ok = type(value) is int and 0 <= value <= _MAX_COUNTER
        case "reason":
            ok = value in REASONS
        case "error":
            ok = isinstance(value, str) and _CLASS_NAME.fullmatch(value) is not None
        case _:
            ok = False
    if not ok:
        # The rule only, never the value: it might be the secret we keep out.
        raise ValueError(f"audit: the value of {name!r} is not allowed")


def format_event(event: str, outcome: str, now: datetime, **fields: Value) -> bytes:
    """One log line for an event, checked against the allow-lists. Raises ValueError.

    A field that is None is left out.
    """
    allowed = EVENTS.get(event)
    if allowed is None:
        raise ValueError("audit: not an event")
    if outcome not in OUTCOMES:
        raise ValueError("audit: not an outcome")
    record: dict[str, str | int] = {
        "time": now.astimezone(UTC).strftime(_TIME_FORMAT),
        "event": event,
        "outcome": outcome,
    }
    for name in sorted(fields):
        value = fields[name]
        if value is None:
            continue
        if name not in allowed:
            raise ValueError(f"audit: {event} has no field {name!r}")
        _check_field(name, value)
        record[name] = value
    # ensure_ascii: every character outside ASCII, and every control
    # character, is written as an escape. One event is always one line.
    return (json.dumps(record, ensure_ascii=True, separators=(", ", ": ")) + "\n").encode("ascii")


def error_name(error: BaseException) -> str:
    """The class name of an exception, the only part of it that is logged."""
    name = type(error).__name__
    return name if _CLASS_NAME.fullmatch(name) else "Exception"


class AuditLog:
    """Writes events to audit.log in a data directory."""

    def __init__(self, data_dir: DataDir, clock: Callable[[], datetime] | None = None) -> None:
        self._data_dir = data_dir
        self._clock = clock if clock is not None else lambda: datetime.now(UTC)
        self._lock = threading.Lock()  # one line at a time from this process

    def record(self, event: str, outcome: str, **fields: Value) -> None:
        """Write one event. A value off the allow-lists raises ValueError.

        A failure to write is ignored: the command that caused the event
        has already happened, and reporting the failure could show a path.
        """
        line = format_event(event, outcome, self._clock(), **fields)
        with self._lock, contextlib.suppress(StorageError):
            self._data_dir.append_log(line)

    def error(self, error: BaseException) -> None:
        """Log an unexpected error by its class name only. Never raises."""
        # Nothing may escape from here: it is the last line of defence.
        with contextlib.suppress(Exception):
            self.record("error", FAILURE, error=error_name(error))


def install_hooks(log: AuditLog) -> None:
    """Log errors on other threads by class name, and print nothing (T17).

    Python's default hooks print the full traceback to the terminal. That is
    replaced for uncaught errors on threads (threading.excepthook) and for
    errors that cannot be raised, such as those in a finalizer
    (sys.unraisablehook).
    """

    def on_thread_error(args: threading.ExceptHookArgs) -> None:
        if args.exc_value is not None:
            log.error(args.exc_value)

    def on_unraisable(unraisable: "sys.UnraisableHookArgs") -> None:
        if unraisable.exc_value is not None:
            log.error(unraisable.exc_value)

    threading.excepthook = on_thread_error
    sys.unraisablehook = on_unraisable
