"""Per-user access control: every record operation checks ownership, deny by default."""

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from yunarpass import crypto, storage
from yunarpass.cli import Console, Repl
from yunarpass.clipboard import ClipboardGuard
from yunarpass.entries import EntryError
from yunarpass.session import AccessDeniedError, Session, VaultLockedError
from yunarpass.storage import USERS_FILE, DataDir
from yunarpass.users import Accounts, Backoff, parse_index, serialize_index

PASSWORD = "correct horse battery staple"
SECRET = "s3cret-Password!"


class MemoryClipboard:
    def __init__(self) -> None:
        self.text: str | None = None

    def read(self) -> str | None:
        return self.text

    def write(self, text: str) -> None:
        self.text = text

    def clear(self) -> None:
        self.text = None


def no_timer(seconds: float, callback: Callable[[], None]) -> Callable[[], None]:
    return lambda: None


@pytest.fixture
def accounts(tmp_path: Path) -> Accounts:
    return Accounts(DataDir.open(tmp_path / "data"), Backoff(sleep=lambda seconds: None))


@pytest.fixture
def backend() -> MemoryClipboard:
    return MemoryClipboard()


@pytest.fixture
def clipboard(backend: MemoryClipboard) -> ClipboardGuard:
    return ClipboardGuard(backend, no_timer)


def login_with_entry(accounts: Accounts, username: str, name: str) -> tuple[Session, str]:
    accounts.register(username, PASSWORD)
    session = accounts.login(username, PASSWORD)
    added = session.add(name, username=f"{username}@example.com", password=SECRET, url="", notes="")
    return session, added.id


def rewrite_index(accounts: Accounts, change: Callable[[dict[str, str]], None]) -> None:
    data = accounts.data_dir.read(USERS_FILE)
    assert data is not None
    index = parse_index(data)
    change(index)
    accounts.data_dir.write(USERS_FILE, serialize_index(index))


def audit_events(accounts: Accounts) -> list[tuple[object, ...]]:
    text = (accounts.data_dir.path / storage.LOG_FILE).read_text("ascii")
    lines = [json.loads(line) for line in text.splitlines()]
    return [(line["event"], line.get("user"), line.get("reason")) for line in lines]


# --- Two users in one data directory ---------------------------------------------


def test_each_user_sees_only_their_own_entries(accounts: Accounts) -> None:
    alice, _ = login_with_entry(accounts, "alice", "github")
    bob, _ = login_with_entry(accounts, "bob", "bank")
    assert [entry.name for entry in alice.summaries()] == ["github"]
    assert [entry.name for entry in bob.summaries()] == ["bank"]
    assert alice.find("bank") == []
    assert bob.find("github") == []


def test_an_entry_id_of_another_user_fails_like_one_that_does_not_exist(
    accounts: Accounts, clipboard: ClipboardGuard, backend: MemoryClipboard
) -> None:
    alice, _ = login_with_entry(accounts, "alice", "github")
    _, bobs_id = login_with_entry(accounts, "bob", "bank")
    assert alice.find(bobs_id) == []
    unknown = "0" * 32
    operations: list[Callable[[str], object]] = [
        alice.view,
        lambda entry_id: alice.copy_password(entry_id, clipboard),
        lambda entry_id: alice.update(entry_id, notes="mine now"),
        alice.remove,
    ]
    for entry_id in (bobs_id, unknown):
        for operation in operations:
            with pytest.raises(EntryError, match="^there is no entry with that ID$"):
                operation(entry_id)
    assert backend.read() is None
    # Bob's entry is untouched.
    bob = accounts.login("bob", PASSWORD)
    assert bob.view(bobs_id).notes == ""


# --- The account no longer owns the vault ----------------------------------------

type Operation = Callable[[Session, str, ClipboardGuard], object]

OPERATIONS: dict[str, Operation] = {
    "list": lambda s, i, c: s.summaries(),
    "find": lambda s, i, c: s.find("github"),
    "show": lambda s, i, c: s.view(i),
    "copy": lambda s, i, c: s.copy_password(i, c),
    "add": lambda s, i, c: s.add("other", username="", password=SECRET, url="", notes=""),
    "edit": lambda s, i, c: s.update(i, notes="changed"),
    "rm": lambda s, i, c: s.remove(i),
    "passwd": lambda s, i, c: s.change_password(PASSWORD, "a brand new passphrase"),
}


def remove_alice(index: dict[str, str]) -> None:
    del index["alice"]


def give_alice_bobs_vault(index: dict[str, str]) -> None:
    index["alice"], index["bob"] = index["bob"], index["alice"]


@pytest.mark.parametrize("operation", OPERATIONS.values(), ids=OPERATIONS.keys())
@pytest.mark.parametrize("change", [remove_alice, give_alice_bobs_vault])
def test_every_operation_is_refused_once_the_account_does_not_own_the_vault(
    accounts: Accounts,
    clipboard: ClipboardGuard,
    backend: MemoryClipboard,
    operation: Operation,
    change: Callable[[dict[str, str]], None],
) -> None:
    alice, entry_id = login_with_entry(accounts, "alice", "github")
    login_with_entry(accounts, "bob", "bank")
    rewrite_index(accounts, change)
    vault_file = accounts.data_dir.path / storage.vault_file_name(alice.vault.header.vault_id)
    vault_before = vault_file.read_bytes()
    with pytest.raises(AccessDeniedError):
        operation(alice, entry_id, clipboard)
    # The session closed itself: the DEK is zero, and nothing was saved.
    assert alice.closed
    assert alice._dek == bytearray(crypto.KEY_BYTES)
    assert vault_file.read_bytes() == vault_before
    assert backend.read() is None
    with pytest.raises(VaultLockedError):
        alice.summaries()
    assert audit_events(accounts)[-2:] == [
        ("access.denied", "alice", "not-owner"),
        ("lock", "alice", "not-owner"),
    ]


def test_a_damaged_account_list_refuses_every_operation(accounts: Accounts) -> None:
    alice, _ = login_with_entry(accounts, "alice", "github")
    (accounts.data_dir.path / USERS_FILE).write_bytes(b"{not json")
    with pytest.raises(AccessDeniedError):
        alice.summaries()
    assert alice.closed


def test_another_users_session_is_not_affected(accounts: Accounts) -> None:
    login_with_entry(accounts, "alice", "github")
    bob, _ = login_with_entry(accounts, "bob", "bank")
    rewrite_index(accounts, remove_alice)
    assert [entry.name for entry in bob.summaries()] == ["bank"]


def test_the_prompt_reports_the_refusal_and_returns_to_the_login_prompt(
    accounts: Accounts, clipboard: ClipboardGuard
) -> None:
    accounts.register("alice", PASSWORD)
    output: list[str] = []
    lines = iter(["alice"])
    secrets = iter([PASSWORD])
    repl = Repl(
        accounts,
        Console(lambda prompt: next(lines), lambda prompt: next(secrets), output.append),
        clipboard,
        call_later=no_timer,
    )
    repl.execute("login")
    assert repl.session is not None
    rewrite_index(accounts, remove_alice)
    repl.execute("list")
    text = "".join(output)
    assert f"Error: {AccessDeniedError()}.\nVault locked.\n" in text
    assert repl.session is None
    assert "list" not in repl.commands()
