"""Input-validation edge cases for every field, in one place (T19; also T11, T16).

Each value that a user, the environment or a file can supply is tried at its
boundaries: empty, the shortest and the longest allowed, one over, the wrong
type, and characters that must never get in: control characters, terminal
escape sequences, bidirectional controls, lone surrogates. Format-string
lookalikes such as "{0}" and "%s" are ordinary text: where a field allows
them, they are kept and printed exactly as typed.

The rule behind every check is an allow-list: what is valid is described, and
everything else is refused. Nothing is repaired or stripped silently, and an
error message names the rule, never the value.

The field-by-field tests in the other modules stay where they are; this module
is the overview, with one table of cases per field.
"""

import re
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import cast

import pytest

from yunarpass import cli, entries, policy, secrets_gen, storage
from yunarpass.autolock import IdleTimer
from yunarpass.cli import Console, Repl, UsageError
from yunarpass.clipboard import ClipboardGuard, NoClipboard
from yunarpass.entries import EntryError, EntrySummary, EntryView
from yunarpass.policy import PolicyError
from yunarpass.session import Session
from yunarpass.storage import DataDir
from yunarpass.users import USERNAME_RULE, AccountError, Accounts, Backoff, LoginError

PASSWORD = "correct horse battery staple"

# Characters that text.is_unsafe() names: removed from every printed line, so
# refused in every field that is stored or used as a key (DESIGN.md §4).
UNSAFE = {
    "NUL": "\x00",
    "BEL": "\x07",
    "BS": "\x08",
    "TAB": "\t",
    "LF": "\n",
    "CR": "\r",
    "ESC": "\x1b",
    "DEL": "\x7f",
    "NEL-C1": "\x85",
    "CSI-C1": "\x9b",
    "line-separator": "\u2028",
    "paragraph-separator": "\u2029",
    "lone-surrogate": "\ud800",
    "RLO-bidi": "\u202e",
    "LRI-bidi": "\u2066",
    "ALM-bidi": "\u061c",
}
# Whole terminal escape sequences: clear the screen, retitle the window, a
# hyperlink that shows one address and opens another.
ESCAPES = {
    "clear-screen": "\x1b[2J",
    "osc-title": "\x1b]0;pwned\x07",
    "osc-hyperlink": "\x1b]8;;https://evil.example\x1b\\click\x1b]8;;\x1b\\",
}
# Look like format strings; must be stored and printed literally.
FORMAT_LOOKALIKES = ["{0}", "{}", "{password}", "%s", "%n", "%(user)s", "%x%x%x"]
WRONG_TYPES = {"None": None, "int": 42, "bytes": b"text", "list": ["text"]}


def _unsafe(*, but: str = "") -> list[object]:
    return [pytest.param(char, id=name) for name, char in UNSAFE.items() if char not in but]


def _escapes() -> list[object]:
    return [pytest.param(seq, id=name) for name, seq in ESCAPES.items()]


def _wrong_types() -> list[object]:
    return [pytest.param(value, id=name) for name, value in WRONG_TYPES.items()]


def no_sleep(seconds: float) -> None:
    pass


# --- Account username (UC1, UC2; T4, T11) --------------------------------------------
#
# 3 to 32 characters from a-z, 0-9, '_' and '-', starting with a letter or a
# digit (vaultfile.USERNAME). Lowercase only, so "Alice" and "alice" can never
# be two accounts. A username never becomes a file name (T11).


@pytest.fixture
def accounts(tmp_path: Path) -> Accounts:
    return Accounts(DataDir.open(tmp_path / "data"), Backoff(sleep=no_sleep))


@pytest.mark.parametrize(
    "username",
    ["abc", "a" * 32, "0ab", "a-b", "a_b", "a--", "con", "nul", "lpt1"],
    ids=[
        "shortest",
        "longest",
        "digit-first",
        "dash",
        "underscore",
        "dashes",
        "con",
        "nul",
        "lpt1",
    ],
)
def test_allowed_usernames(accounts: Accounts, username: str) -> None:
    accounts.check_new_username(username)


@pytest.mark.parametrize(
    "username",
    [
        pytest.param("", id="empty"),
        pytest.param("ab", id="one-too-short"),
        pytest.param("a" * 33, id="one-too-long"),
        pytest.param("Alice", id="uppercase"),
        pytest.param(" alice", id="leading-space"),
        pytest.param("alice ", id="trailing-space"),
        pytest.param("-alice", id="dash-first"),
        pytest.param("_alice", id="underscore-first"),
        pytest.param("al ice", id="space"),
        pytest.param("al.ice", id="dot"),
        pytest.param("al@ice", id="at"),
        pytest.param("../alice", id="traversal"),
        pytest.param("a/b", id="slash"),
        pytest.param("a\\b", id="backslash"),
        pytest.param("alice\n", id="trailing-newline"),
        pytest.param("ałice", id="non-ascii-letter"),
        pytest.param("\u0661\u0662\u0663", id="arabic-indic-digits"),
        pytest.param("\uff41\uff42\uff43", id="fullwidth"),
        pytest.param("{0}abc", id="format-brace"),
        pytest.param("%s%s", id="format-percent"),
        *[pytest.param("alice" + char, id=name) for name, char in UNSAFE.items()],
        *[pytest.param("alice" + seq, id=name) for name, seq in ESCAPES.items()],
    ],
)
def test_refused_usernames(accounts: Accounts, username: str) -> None:
    with pytest.raises(AccountError) as caught:
        accounts.check_new_username(username)
    assert str(caught.value) == USERNAME_RULE  # the rule, never the value


@pytest.mark.parametrize("value", _wrong_types())
def test_a_username_that_is_not_text_is_refused(accounts: Accounts, value: object) -> None:
    with pytest.raises(AccountError):
        accounts.check_new_username(value)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "username",
    ["ALICE", "alice\x00", "../alice", "alice/"],
    ids=["uppercase", "NUL", "traversal", "slash"],
)
def test_login_with_a_username_off_the_allow_list_fails_like_any_other(
    accounts: Accounts, username: str
) -> None:
    # Not folded, trimmed or repaired into "alice": it is no account at all,
    # and fails exactly like a wrong password (T4).
    accounts.register("alice", PASSWORD)
    with pytest.raises(LoginError):
        accounts.login(username, PASSWORD)


# --- Master password (UC1, UC7, UC8; T1) ---------------------------------------------
#
# 12 to 1024 characters after NFC normalization, not one of the 10 000 most
# common, and none of the unsafe characters. Spaces count and are kept: a
# secret is never stripped.


@pytest.mark.parametrize(
    "password",
    [
        pytest.param("kq7#vb2!mz9p4w%", id="shortest"),
        pytest.param("x" * policy.MAX_LENGTH, id="longest"),
        pytest.param("   spaced out   ", id="surrounding-spaces"),
        pytest.param("x" * 14 + "e\u0301", id="nfd-counts-after-nfc"),
        pytest.param(
            "\u043f\u0430\u0440\u043e\u043b\u044c \U0001f511 \u4e2d\u6587\u5bc6\u7801 ok",
            id="unicode",
        ),
        pytest.param("{0}{1}%s%n%x!?{}", id="format-lookalikes"),
    ],
)
def test_allowed_master_passwords(password: str) -> None:
    policy.check_master_password(password)


@pytest.mark.parametrize(
    ("password", "rule"),
    [
        pytest.param("", "at least 15", id="empty"),
        pytest.param("kq7#vb2!mz9p4w", "at least 15", id="one-too-short"),
        pytest.param("x" * 13 + "e\u0301", "at least 15", id="nfd-one-too-short"),
        pytest.param("x" * (policy.MAX_LENGTH + 1), "at most 1024", id="one-too-long"),
        pytest.param("Films+Pic+Galeries", "most common", id="common-any-case"),
        *[
            pytest.param("correct horse" + char + "staple", "control character", id=name)
            for name, char in UNSAFE.items()
        ],
        *[
            pytest.param("correct horse" + seq, "control character", id=name)
            for name, seq in ESCAPES.items()
        ],
    ],
)
def test_refused_master_passwords(password: str, rule: str) -> None:
    with pytest.raises(PolicyError, match=rule) as caught:
        policy.check_master_password(password)
    if password:
        assert password not in str(caught.value)


@pytest.mark.parametrize("value", _wrong_types())
def test_a_master_password_that_is_not_text_is_refused(value: object) -> None:
    with pytest.raises(PolicyError, match="not text"):
        policy.check_master_password(value)  # type: ignore[arg-type]


# --- Recovery key (UC8; T5) ----------------------------------------------------------
#
# 32 Base32 characters (A-Z, 2-7) in either case; spaces and dashes are
# ignored; at most 64 characters typed. Anything else is refused before any
# decoding.

RAW_KEY = bytes(range(20))
KEY = secrets_gen.format_recovery_key(RAW_KEY)  # AAAQ-EAYE-...
COMPACT = KEY.replace("-", "")


@pytest.mark.parametrize(
    "typed",
    [
        pytest.param(KEY, id="as-printed"),
        pytest.param(KEY.lower(), id="lowercase"),
        pytest.param(COMPACT, id="no-dashes"),
        pytest.param(KEY.replace("-", " "), id="spaces"),
        pytest.param(" " + KEY + " ", id="surrounding-spaces"),
        pytest.param("-".join(COMPACT) + " ", id="longest-64"),
    ],
)
def test_allowed_recovery_keys(typed: str) -> None:
    assert secrets_gen.parse_recovery_key(typed) == RAW_KEY


@pytest.mark.parametrize(
    "typed",
    [
        pytest.param("", id="empty"),
        pytest.param(COMPACT[:-1], id="one-short"),
        pytest.param(COMPACT + "A", id="one-over"),
        pytest.param("-".join(COMPACT) + "  ", id="65-characters"),
        pytest.param("0" + COMPACT[1:], id="digit-0"),
        pytest.param("1" + COMPACT[1:], id="digit-1"),
        pytest.param("8" + COMPACT[1:], id="digit-8"),
        pytest.param("9" + COMPACT[1:], id="digit-9"),
        pytest.param(COMPACT[:-1] + "=", id="padding"),
        pytest.param("\u0391" + COMPACT[1:], id="greek-alpha"),
        pytest.param("\uff21" + COMPACT[1:], id="fullwidth-A"),
        pytest.param(KEY + "\n", id="trailing-newline"),
        pytest.param(KEY.replace("-", "\t"), id="tabs"),
        pytest.param(KEY.replace("-", "_"), id="underscores"),
        *[pytest.param(KEY[:9] + char + KEY[9:], id=name) for name, char in UNSAFE.items()],
    ],
)
def test_refused_recovery_keys(typed: str) -> None:
    with pytest.raises(ValueError, match="^not a valid recovery key$"):
        secrets_gen.parse_recovery_key(typed)


@pytest.mark.parametrize("value", _wrong_types())
def test_a_recovery_key_that_is_not_text_is_refused(value: object) -> None:
    with pytest.raises(ValueError, match="^not a valid recovery key$"):
        secrets_gen.parse_recovery_key(value)  # type: ignore[arg-type]


# --- Entry name (UC3; T19, T29) ------------------------------------------------------
#
# 1 to 64 characters from A-Z a-z 0-9 . _ @ -, starting with a letter or a
# digit. It is what a user types to find an entry, so it is plain ASCII.


@pytest.mark.parametrize(
    "name",
    ["a", "0", "a" * 64, "GitHub", "work.mail@corp-2", "a_b", "9lives"],
    ids=["shortest", "digit", "longest", "mixed-case", "all-symbols", "underscore", "digit-first"],
)
def test_allowed_entry_names(name: str) -> None:
    assert entries.check_name(name) == name


@pytest.mark.parametrize(
    "name",
    [
        pytest.param("", id="empty"),
        pytest.param("a" * 65, id="one-too-long"),
        pytest.param(".hidden", id="dot-first"),
        pytest.param("-rf", id="dash-first"),
        pytest.param("_x", id="underscore-first"),
        pytest.param("@home", id="at-first"),
        pytest.param("git hub", id="space"),
        pytest.param(" github", id="leading-space"),
        pytest.param("github ", id="trailing-space"),
        pytest.param("git/hub", id="slash"),
        pytest.param("git\\hub", id="backslash"),
        pytest.param("../etc", id="traversal"),
        pytest.param("..", id="dotdot"),
        pytest.param("na\u00efve", id="non-ascii"),
        pytest.param("\uff47\uff49\uff54", id="fullwidth"),
        pytest.param("\u0661\u0662", id="arabic-indic-digits"),
        pytest.param("git\u200bhub", id="zero-width-space"),
        pytest.param("github\n", id="trailing-newline"),
        pytest.param("{0}", id="format-brace"),
        pytest.param("a%s", id="format-percent"),
        pytest.param("git;rm", id="semicolon"),
        pytest.param("$(id)", id="command-substitution"),
        *[pytest.param("git" + char + "hub", id=name) for name, char in UNSAFE.items()],
        *[pytest.param("github" + seq, id=name) for name, seq in ESCAPES.items()],
    ],
)
def test_refused_entry_names(name: str) -> None:
    with pytest.raises(EntryError) as caught:
        entries.check_name(name)
    assert str(caught.value) == entries.NAME_RULE


@pytest.mark.parametrize("value", _wrong_types())
def test_an_entry_name_that_is_not_text_is_refused(value: object) -> None:
    with pytest.raises(EntryError):
        entries.check_name(value)


# --- Entry text fields: username, password, URL, notes (UC3; T19) --------------------
#
# Any character except the unsafe ones (notes may have a line break), up to a
# limit. The password must not be empty. Values are kept exactly as typed: not
# normalized, not trimmed.

type Check = Callable[[object], str]

TEXT_FIELDS = [
    pytest.param(entries.check_username, entries.MAX_USERNAME, "", id="username"),
    pytest.param(entries.check_password, entries.MAX_PASSWORD, "x", id="password"),
    pytest.param(entries.check_url, entries.MAX_URL, "", id="url"),
    pytest.param(entries.check_notes, entries.MAX_NOTES, "", id="notes"),
]


@pytest.mark.parametrize(("check", "limit", "shortest"), TEXT_FIELDS)
def test_text_fields_take_their_shortest_and_longest_values(
    check: Check, limit: int, shortest: str
) -> None:
    assert check(shortest) == shortest
    assert check("x" * limit) == "x" * limit
    # The limit counts characters, not bytes: four bytes each in UTF-8.
    assert check("\U0001f511" * limit) == "\U0001f511" * limit


@pytest.mark.parametrize(("check", "limit", "shortest"), TEXT_FIELDS)
def test_text_fields_refuse_one_character_over_the_limit(
    check: Check, limit: int, shortest: str
) -> None:
    with pytest.raises(EntryError, match=f"at most {limit} characters"):
        check("x" * (limit + 1))


def test_an_entry_password_cannot_be_empty() -> None:
    with pytest.raises(EntryError, match="needs a password"):
        entries.check_password("")


@pytest.mark.parametrize(("check", "limit", "shortest"), TEXT_FIELDS)
@pytest.mark.parametrize("char", _unsafe(but="\n"))
def test_text_fields_refuse_unsafe_characters(
    check: Check, limit: int, shortest: str, char: str
) -> None:
    value = "before" + char + "after"
    with pytest.raises(EntryError, match="control character") as caught:
        check(value)
    assert "before" not in str(caught.value)


@pytest.mark.parametrize(
    "check",
    [entries.check_username, entries.check_password, entries.check_url],
    ids=["username", "password", "url"],
)
def test_single_line_fields_refuse_a_line_break(check: Check) -> None:
    with pytest.raises(EntryError, match="control character"):
        check("first\nsecond")


def test_notes_take_line_feeds_but_not_carriage_returns() -> None:
    assert entries.check_notes("first\nsecond\n") == "first\nsecond\n"
    with pytest.raises(EntryError, match="control character"):
        entries.check_notes("first\r\nsecond")


@pytest.mark.parametrize(("check", "limit", "shortest"), TEXT_FIELDS)
@pytest.mark.parametrize("sequence", _escapes())
def test_text_fields_refuse_escape_sequences(
    check: Check, limit: int, shortest: str, sequence: str
) -> None:
    with pytest.raises(EntryError, match="control character"):
        check("text" + sequence)


@pytest.mark.parametrize(("check", "limit", "shortest"), TEXT_FIELDS)
@pytest.mark.parametrize("value", _wrong_types())
def test_text_fields_refuse_values_that_are_not_text(
    check: Check, limit: int, shortest: str, value: object
) -> None:
    with pytest.raises(EntryError, match="not text"):
        check(value)


@pytest.mark.parametrize(("check", "limit", "shortest"), TEXT_FIELDS)
@pytest.mark.parametrize(
    "value",
    [
        *FORMAT_LOOKALIKES,
        "  surrounding spaces  ",
        "caf\u00e9",  # NFC
        "cafe\u0301",  # NFD: kept as typed, not normalized
        "\u043f\u0440\u0438\u0432\u0435\u0442 \u4e16\u754c \U0001f511",
        "javascript:alert(1)",  # only text: a URL is never opened
        "'; DROP TABLE entries; --",
    ],
)
def test_text_fields_keep_any_other_text_exactly(
    check: Check, limit: int, shortest: str, value: str
) -> None:
    assert check(value) == value


# --- Name or ID typed to find an entry (UC3; T29) ------------------------------------
#
# 6 to 32 hex characters that start an entry's ID mean that entry; anything
# else that passes the name rule is a name, compared without regard to case.


@pytest.fixture(scope="module")
def session(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Session]:
    # One login for the whole module: these tests only read.
    data = DataDir.open(tmp_path_factory.mktemp("find") / "data")
    accounts = Accounts(data, Backoff(sleep=no_sleep))
    accounts.register("alice", PASSWORD)
    session = accounts.login("alice", PASSWORD)
    session.add("github", username="", password="pw", url="", notes="")
    yield session
    session.close()


def _github_id(session: Session) -> str:
    return session.summaries()[0].id


@pytest.mark.parametrize(
    "ref",
    [
        pytest.param(lambda i: "github", id="name"),
        pytest.param(lambda i: "GitHub", id="name-other-case"),
        pytest.param(lambda i: i, id="full-id"),
        pytest.param(lambda i: i.upper(), id="full-id-uppercase"),
        pytest.param(lambda i: i[:6], id="shortest-id-prefix"),
    ],
)
def test_a_name_or_an_id_finds_the_entry(session: Session, ref: Callable[[str], str]) -> None:
    entry_id = _github_id(session)
    assert [match.id for match in session.find(ref(entry_id))] == [entry_id]


@pytest.mark.parametrize(
    "ref",
    [
        pytest.param(lambda i: i[:5], id="id-prefix-one-too-short"),
        pytest.param(lambda i: i + "0", id="id-one-too-long"),
        pytest.param(lambda i: "githu", id="name-prefix"),
        pytest.param(lambda i: "github2", id="longer-name"),
    ],
)
def test_what_is_not_quite_a_name_or_an_id_finds_nothing(
    session: Session, ref: Callable[[str], str]
) -> None:
    assert session.find(ref(_github_id(session))) == []


@pytest.mark.parametrize(
    "ref",
    [
        pytest.param("", id="empty"),
        pytest.param("a" * 65, id="too-long"),
        pytest.param("../github", id="traversal"),
        pytest.param("git hub", id="space"),
        pytest.param("github\x00", id="NUL"),
        pytest.param("github\x1b[2J", id="escape"),
        pytest.param("{0}", id="format-brace"),
        pytest.param("git*", id="wildcard"),
        pytest.param("git.*", id="regex"),
    ],
)
def test_a_reference_off_the_name_rule_is_refused(session: Session, ref: str) -> None:
    # Never a pattern: "git*" and "git.*" are not searches, they are refused.
    with pytest.raises(EntryError) as caught:
        session.find(ref)
    assert str(caught.value) == entries.NAME_RULE


# --- The REPL: command lines, gen length, the rm confirmation (T16, T19) -------------


class OneEntry:
    """Stands in for an unlocked session with one entry, github."""

    def __init__(self, view: EntryView | None = None) -> None:
        self.removed: list[str] = []
        self._view = view or EntryView(
            "a" * 32, "aaaaaa", "github", "login", "alice", "", "", *(entries.timestamp(),) * 2
        )

    def find(self, ref: str) -> list[EntrySummary]:
        if entries.key(ref) != entries.key(self._view.name):
            return []
        view = self._view
        return [EntrySummary(view.id, view.short_id, view.name, view.type, view.username)]

    def view(self, entry_id: str) -> EntryView:
        return self._view

    def remove(self, entry_id: str) -> None:
        self.removed.append(entry_id)


class Prompt:
    """A REPL on typed lines, with no account store, clipboard or timer behind it."""

    def __init__(self, *lines: str, session: OneEntry | None = None) -> None:
        self.lines = list(lines)
        self.output: list[str] = []
        console = Console(self._read, self._read, self.output.append)
        self.repl = Repl(
            cast(Accounts, None),
            console,
            ClipboardGuard(NoClipboard("not in tests"), lambda seconds, callback: lambda: None),
            IdleTimer(),
            lambda seconds, callback: lambda: None,
        )
        self.repl.session = cast(Session, session)

    def _read(self, prompt: str) -> str:
        self.output.append(prompt)
        if not self.lines:
            raise EOFError
        return self.lines.pop(0)

    def execute(self, line: str) -> str:
        self.repl.execute(line)
        return "".join(self.output)


def test_a_line_is_measured_in_characters_not_bytes() -> None:
    # 256 characters but 512 bytes in UTF-8: not too long.
    line = "help " + "\u00e9" * (cli.MAX_LINE - 5)
    assert "help takes no arguments" in Prompt().execute(line)
    too_long = Prompt().execute(line + "\u00e9")
    assert f"at most {cli.MAX_LINE} characters" in too_long
    assert "\u00e9" not in too_long


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("HELP", id="uppercase"),
        pytest.param("Help", id="capitalized"),
        pytest.param("help\x00", id="NUL"),
        pytest.param("\x1b[2Jhelp", id="escape"),
        pytest.param("he lp", id="split"),
        pytest.param("login;rm", id="semicolon"),
        pytest.param("$(reboot)", id="command-substitution"),
        pytest.param("`id`", id="backticks"),
        pytest.param("help|id", id="pipe"),
        pytest.param("help&&id", id="and-list"),
        pytest.param("%s%n", id="format-percent"),
        pytest.param("{0}", id="format-brace"),
    ],
)
def test_only_an_exact_command_name_runs_and_nothing_is_echoed(line: str) -> None:
    # A command is a key in a dictionary, never a shell command or a pattern.
    out = Prompt().execute(line)
    assert out == cli.UNKNOWN_COMMAND + "\n"


@pytest.mark.parametrize("command", ["register", "login", "recover", "help", "quit"])
@pytest.mark.parametrize("args", ["hunter2-secret", "{0}", "%s", "x" * 200])
def test_commands_that_take_no_arguments_refuse_them_without_echo(command: str, args: str) -> None:
    prompt = Prompt()
    out = prompt.execute(f"{command} {args}")
    assert out == f"Error: {command} takes no arguments.\n"
    assert prompt.repl.session is None


@pytest.mark.parametrize(
    ("args", "length"),
    [("", 20), ("12", 12), ("128", 128), ("012", 12), ("064", 64)],
    ids=["default", "shortest", "longest", "leading-zero", "leading-zero-64"],
)
def test_allowed_gen_lengths(args: str, length: int) -> None:
    assert cli._password_length(args) == length


@pytest.mark.parametrize(
    "args",
    [
        pytest.param("11", id="one-too-short"),
        pytest.param("129", id="one-too-long"),
        pytest.param("0", id="zero"),
        pytest.param("-12", id="negative"),
        pytest.param("+12", id="plus-sign"),
        pytest.param("1e2", id="exponent"),
        pytest.param("12.0", id="decimal"),
        pytest.param("0x10", id="hex"),
        pytest.param("0012", id="four-digits"),
        pytest.param("9" * 5000, id="huge"),
        pytest.param("\u0661\u0662", id="arabic-indic-digits"),
        pytest.param("\uff11\uff12", id="fullwidth-digits"),
        pytest.param("\u00b2\u00b2", id="superscripts"),
        pytest.param("12\x00", id="NUL"),
        pytest.param("12 13", id="two-numbers"),
        pytest.param("{0}", id="format-brace"),
    ],
)
def test_refused_gen_lengths(args: str) -> None:
    with pytest.raises(UsageError) as caught:
        cli._password_length(args)
    assert str(caught.value) == "gen takes a length from 12 to 128: gen [length]"


@pytest.mark.parametrize("answer", ["yes", "YES", "Yes", "  yes  "])
def test_rm_deletes_only_after_yes(answer: str) -> None:
    session = OneEntry()
    out = Prompt(answer, session=session).execute("rm github")
    assert session.removed == ["a" * 32]
    assert "Deleted github (aaaaaa).\n" in out


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param("", id="empty"),
        pytest.param("y", id="y"),
        pytest.param("ye", id="ye"),
        pytest.param("yess", id="yess"),
        pytest.param("yes please", id="yes-please"),
        pytest.param("no", id="no"),
        pytest.param("yes\x00", id="NUL"),
        pytest.param("\x1b[Ayes", id="escape"),
        pytest.param("\uff59\uff45\uff53", id="fullwidth"),
        pytest.param("y\u0435s", id="cyrillic-e"),
    ],
)
def test_rm_deletes_nothing_on_any_other_answer(answer: str) -> None:
    session = OneEntry()
    out = Prompt(answer, session=session).execute("rm github")
    assert session.removed == []
    assert "Nothing was deleted.\n" in out


def test_format_lookalikes_in_an_entry_are_printed_literally() -> None:
    view = EntryView(
        "b" * 32,
        "bbbbbb",
        "site",
        "login",
        "{0}%s%n{password}",
        "%(url)s",
        "{}%x",
        *(entries.timestamp(),) * 2,
    )
    out = Prompt(session=OneEntry(view)).execute("show site")
    assert "  Username: {0}%s%n{password}\n" in out
    assert "  URL:      %(url)s\n" in out
    assert "  Notes:    {}%x\n" in out


# --- Paths: YUNARPASS_HOME and data file names (T11, T16) ----------------------------
#
# The data directory comes from the environment or the home directory, never
# from a command-line argument, and every file name in it comes from a fixed
# allow-list. No input ever becomes a path.

ABSOLUTE = "C:\\yunarpass-data" if sys.platform == "win32" else "/srv/yunarpass-data"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        pytest.param(None, Path.home() / ".yunarpass", id="unset"),
        pytest.param("", Path.home() / ".yunarpass", id="empty"),
        pytest.param(ABSOLUTE, Path(ABSOLUTE), id="absolute"),
    ],
)
def test_allowed_data_directories(value: str | None, expected: Path) -> None:
    environ = {} if value is None else {storage.HOME_ENV: value}
    assert storage.data_dir_path(environ) == expected


REFUSED_HOMES = [
    pytest.param("data", id="relative"),
    pytest.param("./data", id="dot-relative"),
    pytest.param("../data", id="parent-relative"),
    pytest.param("~/data", id="tilde-not-expanded"),
    pytest.param(ABSOLUTE + "/../elsewhere", id="dotdot-inside"),
    pytest.param(ABSOLUTE + "/..", id="dotdot-at-end"),
    pytest.param(ABSOLUTE + "\x00x", id="NUL"),
]
if sys.platform == "win32":
    REFUSED_HOMES += [
        pytest.param("C:data", id="drive-relative"),
        pytest.param("\\data", id="root-relative-no-drive"),
        pytest.param(ABSOLUTE + "\\..\\elsewhere", id="dotdot-backslash"),
    ]


@pytest.mark.parametrize("value", REFUSED_HOMES)
def test_refused_data_directories(value: str) -> None:
    with pytest.raises(storage.StorageError) as caught:
        storage.data_dir_path({storage.HOME_ENV: value})
    assert str(caught.value) == f"{storage.HOME_ENV} must be an absolute path without '..'"


VAULT = "vault-" + "a" * 32 + ".json"


@pytest.mark.parametrize(
    "name",
    [
        pytest.param("../users.json", id="traversal"),
        pytest.param("..\\users.json", id="traversal-backslash"),
        pytest.param("sub/users.json", id="subdirectory"),
        pytest.param("users.json/../users.json", id="dotdot-inside"),
        pytest.param("USERS.JSON", id="uppercase"),
        pytest.param("users.json ", id="trailing-space"),
        pytest.param("users.json.", id="trailing-dot"),
        pytest.param("users.json\x00", id="NUL"),
        pytest.param("users.json:stream", id="ntfs-stream"),
        pytest.param("users.json.bak.bak", id="double-backup"),
        pytest.param("vault-" + "a" * 31 + ".json", id="short-vault-id"),
        pytest.param("vault-" + "A" * 32 + ".json", id="uppercase-vault-id"),
        pytest.param("vault-alice.json", id="username-as-vault-id"),
        pytest.param("con", id="device-name"),
        pytest.param("", id="empty"),
    ],
)
def test_only_allow_listed_file_names_are_read(tmp_path: Path, name: str) -> None:
    data = DataDir.open(tmp_path / "data")
    with pytest.raises(ValueError, match="not an allowed data file name"):
        data.read(name)


@pytest.mark.parametrize("name", ["users.json.bak", VAULT + ".bak"])
def test_a_backup_is_never_written_by_name(tmp_path: Path, name: str) -> None:
    data = DataDir.open(tmp_path / "data")
    with pytest.raises(ValueError, match="not an allowed data file name"):
        data.write(name, b"{}")


@pytest.mark.parametrize(
    "vault_id",
    ["../" + "a" * 29, "A" * 32, "a" * 31, "a" * 33, "g" * 32, "a" * 31 + "\x00"],
    ids=["traversal", "uppercase", "short", "long", "not-hex", "NUL"],
)
def test_a_vault_file_name_needs_a_real_vault_id(vault_id: str) -> None:
    with pytest.raises(ValueError, match="not a vault ID"):
        storage.vault_file_name(vault_id)


# --- No input reaches a shell or an interpreter (T16) --------------------------------

_SOURCE = Path(entries.__file__).parent


@pytest.mark.parametrize(
    "pattern",
    [
        r"shell\s*=\s*True",
        r"\bos\.system\(",
        r"\bos\.popen\(",
        r"\bos\.exec\w*\(",
        r"\bsubprocess\.(getoutput|getstatusoutput)\(",
        r"(?<![\w.])eval\(",
        r"(?<![\w.])exec\(",
        r"^\s*(?:import|from)\s+(?:pickle|marshal|shelve)\b",
    ],
)
def test_no_code_runs_a_shell_or_evaluates_text(pattern: str) -> None:
    # The clipboard tools are the only programs run, by absolute path with an
    # argument list and the text on stdin (test_clipboard.py). Bandit checks
    # the same in CI; this keeps the rule next to the other input tests.
    found = [
        f"{path.name}:{number}"
        for path in sorted(_SOURCE.rglob("*.py"))
        for number, line in enumerate(path.read_text("utf-8").splitlines(), 1)
        if re.search(pattern, line)
    ]
    assert found == []
