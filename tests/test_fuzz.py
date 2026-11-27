"""Mutation fuzzing of the parsers and the output sanitizer (T7, T17, T19).

Fuzz testing, as in the Week 12 lecture on software testing and analysis:
start from a valid input, change it at random many times, and check that the
code only ever fails in the way it promises. A parser of untrusted data may
refuse a mutated input with its own error type, but it must never raise
anything else (a KeyError, a TypeError, a crash), and never hang.

Two kinds of mutation are used:

- byte mutations of the serialized form: flip a bit, delete, repeat or insert
  bytes, cut the end, put a JSON-significant byte in;
- structure mutations of a JSON document: drop a key, add an unknown one, or
  give a value another type (null, true, 1.5, a list, a huge integer, a long
  string).

The random generator has a fixed seed, so every run tests the same cases and
a failure can be repeated. A failure names the target and the case number,
never the input, which may hold key material.
"""

import json
import random
import string
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any

import pytest

from yunarpass import audit, crypto, entries, secrets_gen, text, users, vaultfile
from yunarpass.audit import EVENTS, OUTCOMES
from yunarpass.entries import EntryError
from yunarpass.vaultfile import Body, VaultFormatError

SEED = 2026
CASES = 2000
JSON_BYTES = b'{}[]",:\\\x00'
# Values of other types that a structure mutation puts in place of a value.
ODD_VALUES: tuple[object, ...] = (
    None,
    True,
    False,
    1.5,
    -1,
    0,
    2**64,
    10**400,
    [],
    [1, 2],
    {},
    {"a": 1},
    "",
    "x" * 5000,
    "\x00",
    "\x1b[2J",
    "‮",
    "\ud800",
)
PASSWORD = "correct horse battery staple"


# --- Valid inputs to start from (one Argon2id run in all) ------------------------


@pytest.fixture(scope="module")
def vault_bytes() -> bytes:
    vault, dek = vaultfile.create("alice", PASSWORD, bytes(20), Body())
    crypto.wipe(dek)
    return vaultfile.serialize(vault)


ENTRY = entries.new_login(
    "github", username="alice@example.com", password="s3cret!", url="https://github.com", notes="a"
).to_json()
BODY = vaultfile.serialize_body(Body(3, (ENTRY,)))
INDEX = users.serialize_index(
    {"alice": "3f9c0d2e8a7b4c61a2e5f0b9d8c7a6e1", "bob": "0123456789abcdef0123456789abcdef"}
)
RECOVERY_KEY = secrets_gen.format_recovery_key(bytes(range(20)))


# --- Mutators ---------------------------------------------------------------------


def mutate_bytes(rng: random.Random, data: bytes) -> bytes:
    """One to three random byte mutations of data."""
    out = bytearray(data)
    for _ in range(rng.randint(1, 3)):
        if not out:
            out += rng.randbytes(rng.randint(1, 8))
            continue
        pos = rng.randrange(len(out))
        end = min(len(out), pos + rng.randint(1, 16))
        match rng.randrange(6):
            case 0:  # flip one bit
                out[pos] ^= 1 << rng.randrange(8)
            case 1:  # delete a range
                del out[pos:end]
            case 2:  # repeat a range
                out[pos:pos] = out[pos:end]
            case 3:  # insert random bytes
                out[pos:pos] = rng.randbytes(rng.randint(1, 8))
            case 4:  # cut the end
                del out[pos:]
            case _:  # a byte that means something to JSON
                out[pos] = rng.choice(JSON_BYTES)
    return bytes(out)


def _paths(doc: Any, prefix: tuple[Any, ...] = ()) -> Iterator[tuple[Any, ...]]:
    """Every path to a value inside nested dicts and lists."""
    yield prefix
    if isinstance(doc, dict):
        for key, value in doc.items():
            yield from _paths(value, (*prefix, key))
    elif isinstance(doc, list):
        for index, value in enumerate(doc):
            yield from _paths(value, (*prefix, index))


def mutate_structure(rng: random.Random, doc: Any) -> Any:
    """A deep copy of a JSON document with one structural change."""
    doc = json.loads(json.dumps(doc))
    path = rng.choice([p for p in _paths(doc) if p])
    parent = doc
    for step in path[:-1]:
        parent = parent[step]
    last = path[-1]
    match rng.randrange(3):
        case 0 if isinstance(parent, dict):  # drop a key
            del parent[last]
        case 1 if isinstance(parent, dict):  # add an unknown key next to it
            parent[rng.choice(["extra", "__proto__", "Password", "id "])] = rng.choice(ODD_VALUES)
        case _:  # a value of another type
            parent[last] = rng.choice(ODD_VALUES)
    return doc


def random_text(rng: random.Random, size: int) -> str:
    """Random Unicode, biased towards characters that cause trouble."""
    pools = (
        string.printable,
        "\x00\x07\x08\x1b\x7f\x85\x9b  ‮⁦؜﻿",
        "\x1b[31m\x1b]0;title\x07\x1bP\x1b\\",
    )
    chars = []
    for _ in range(size):
        match rng.randrange(4):
            case 0 | 1:
                chars.append(rng.choice(rng.choice(pools)))
            case 2:
                chars.append(chr(rng.randrange(0x110000)))  # surrogates included
            case _:
                chars.append(chr(rng.randrange(0xD800, 0xE000)))  # lone surrogates
    return "".join(chars)


def fuzz(
    name: str,
    make: Callable[[random.Random], Any],
    check: Callable[[Any], object],
    allowed: tuple[type[BaseException], ...],
) -> int:
    """Run CASES generated inputs through check(); only allowed errors may come out.

    Returns how many inputs check() accepted, so a test can see that the
    mutations did not all fail the same trivial way.
    """
    rng = random.Random(f"{SEED}:{name}")  # noqa: S311 - reproducible inputs, not secrets
    accepted = 0
    for case in range(CASES):
        value = make(rng)
        try:
            check(value)
        except allowed:
            continue
        except Exception as error:  # anything else is a finding
            pytest.fail(f"{name}: case {case} (seed {SEED}) raised {type(error).__name__}")
        accepted += 1
    return accepted


# --- The parsers of untrusted data ------------------------------------------------


def test_the_vault_parser_raises_only_its_own_error(vault_bytes: bytes) -> None:
    def make(rng: random.Random) -> bytes:
        if rng.random() < 0.5:
            return mutate_bytes(rng, vault_bytes)
        return json.dumps(mutate_structure(rng, json.loads(vault_bytes))).encode()

    fuzz("vault", make, vaultfile.parse, (VaultFormatError,))


def test_the_body_parser_raises_only_its_own_error() -> None:
    def make(rng: random.Random) -> bytes:
        if rng.random() < 0.5:
            return mutate_bytes(rng, BODY)
        return json.dumps(mutate_structure(rng, json.loads(BODY))).encode()

    fuzz("body", make, vaultfile.parse_body, (VaultFormatError,))


def test_the_account_list_parser_raises_only_its_own_error() -> None:
    def make(rng: random.Random) -> bytes:
        if rng.random() < 0.5:
            return mutate_bytes(rng, INDEX)
        return json.dumps(mutate_structure(rng, json.loads(INDEX))).encode()

    accepted = fuzz("users.json", make, users.parse_index, (VaultFormatError,))
    assert accepted < CASES  # most mutations are refused


def test_the_entry_parser_raises_only_its_own_errors_and_accepts_only_valid_entries() -> None:
    def check(doc: object) -> None:
        entry = entries.from_json(doc)
        # Whatever it accepts passes every field check again.
        entries.check_name(entry.name)
        entries.check_username(entry.username)
        entries.check_password(entry.password)
        entries.check_url(entry.url)
        entries.check_notes(entry.notes)
        assert entries.ID.fullmatch(entry.id)

    fuzz("entry", lambda rng: mutate_structure(rng, ENTRY), check, (VaultFormatError, EntryError))


def test_the_recovery_key_parser_raises_only_value_error() -> None:
    def make(rng: random.Random) -> str:
        match rng.randrange(3):
            case 0:
                return mutate_bytes(rng, RECOVERY_KEY.encode()).decode("latin-1")
            case 1:
                keep = list(RECOVERY_KEY)
                keep[rng.randrange(len(keep))] = random_text(rng, 1)
                return "".join(keep)
            case _:
                return random_text(rng, rng.randint(0, 64))

    def check(typed: str) -> None:
        assert len(secrets_gen.parse_recovery_key(typed)) == crypto.RECOVERY_KEY_BYTES

    fuzz("recovery key", make, check, (ValueError,))


# --- The output side ---------------------------------------------------------------


def test_sanitize_never_lets_an_unsafe_character_through_and_is_idempotent() -> None:
    def check(raw: str) -> None:
        clean = text.sanitize(raw)
        assert not any(text.is_unsafe(char) for char in clean)
        assert "\x1b" not in clean
        assert text.sanitize(clean) == clean

    fuzz("sanitize", lambda rng: random_text(rng, rng.randint(0, 80)), check, ())


def test_an_audit_line_is_one_ascii_json_line_with_allowed_keys_only() -> None:
    now = datetime(2026, 11, 27, tzinfo=UTC)
    field_names = sorted({name for allowed in EVENTS.values() for name in allowed})
    events = sorted(EVENTS)

    def make(rng: random.Random) -> tuple[str, str, dict[str, Any]]:
        event = rng.choice([*events, "login ", "x"])
        outcome = rng.choice([*sorted(OUTCOMES), "ok"])
        fields: dict[str, Any] = {}
        for name in rng.sample(field_names, rng.randint(0, len(field_names))):
            fields[name] = rng.choice(
                [
                    random_text(rng, rng.randint(0, 40)),
                    "alice",
                    "3f9c0d2e8a7b4c61a2e5f0b9d8c7a6e1",
                    rng.randint(-5, 2**64),
                    "auto",
                    "OSError",
                    None,
                ]
            )
        return event, outcome, fields

    def check(args: tuple[str, str, dict[str, Any]]) -> None:
        event, outcome, fields = args
        line = audit.format_event(event, outcome, now, **fields)
        assert line.isascii()
        assert line.endswith(b"\n") and line.count(b"\n") == 1
        doc = json.loads(line)
        assert set(doc) <= {"time", "event", "outcome"} | EVENTS[event]

    accepted = fuzz("audit", make, check, (ValueError,))
    assert accepted > 0  # some random events are valid and get written
