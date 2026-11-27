"""Memory-handling checks: locked, pinned and wiped key buffers, and no crash dumps.

Threats T13 (secrets read from memory) and T14 (secrets in swap or crash dumps).
"""

import copy
import gc
import os
import pickle
import subprocess
import sys
import textwrap
from collections.abc import Callable
from pathlib import Path

import pytest

from yunarpass import crypto, memory, secrets_gen, vaultfile
from yunarpass.crypto import KdfParams
from yunarpass.memory import SecretBuffer
from yunarpass.storage import DataDir
from yunarpass.users import Accounts, Backoff
from yunarpass.vaultfile import Body

PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "another long master password"
LOCKING_PLATFORMS = ("win32", "linux")

# --- SecretBuffer -------------------------------------------------------------------


def test_a_new_buffer_is_zero_filled() -> None:
    buf = SecretBuffer(32)
    assert buf == bytearray(32)
    assert len(buf) == 32


@pytest.mark.parametrize("size", [0, -1, True, 1.5, "32"])
def test_a_buffer_needs_a_positive_whole_size(size: object) -> None:
    with pytest.raises(ValueError, match="1 to MAX_SECRET_BYTES bytes"):
        SecretBuffer(size)  # type: ignore[arg-type]


def test_wipe_zeroes_the_buffer_in_place() -> None:
    buf = memory.random_secret(32)
    assert any(buf)
    same = buf
    buf.wipe()
    assert buf is same
    assert buf == bytearray(32)
    assert not buf.locked


def test_wiping_twice_does_nothing_more() -> None:
    buf = memory.random_secret(32)
    buf.wipe()
    buf.wipe()
    assert buf == bytearray(32)


def test_crypto_wipe_handles_secret_buffers_and_plain_bytearrays() -> None:
    secret = memory.random_secret(32)
    plain = bytearray(b"\x01" * 32)
    crypto.wipe(secret)
    crypto.wipe(plain)
    assert secret == plain == bytearray(32)
    assert not secret.locked


@pytest.mark.parametrize(
    "grow",
    [
        lambda b: b.extend(b"x"),
        lambda b: b.append(0),
        lambda b: b.__iadd__(b"x"),
        lambda b: b.__delitem__(0),
        lambda b: b.__setitem__(slice(0, 1), b"xy"),
        lambda b: b.clear(),
        lambda b: b.pop(),
    ],
)
def test_a_buffer_cannot_grow_shrink_or_move(grow: Callable[[SecretBuffer], object]) -> None:
    buf = SecretBuffer(32)
    with pytest.raises(BufferError):
        grow(buf)
    assert len(buf) == 32


def test_writing_in_place_is_still_allowed() -> None:
    buf = SecretBuffer(4)
    buf[:] = b"abcd"
    assert buf == b"abcd"


@pytest.mark.skipif(sys.platform not in LOCKING_PLATFORMS, reason="checked on Windows and Linux")
def test_a_buffer_is_locked_in_ram() -> None:
    gc.collect()  # buffers that earlier tests dropped give their pages back
    buf = SecretBuffer(32)
    assert buf.locked
    buf.wipe()
    assert not buf.locked


def test_the_repr_and_str_never_show_the_content() -> None:
    buf = SecretBuffer(16)
    buf[:] = b"S3CRET-KEY-BYTES"
    for text in (repr(buf), str(buf), f"{buf}", f"{buf!r}", repr([buf])):
        assert "S3CRET" not in text
        assert "16 bytes" in text


@pytest.mark.parametrize(
    "duplicate", [copy.copy, copy.deepcopy, pickle.dumps], ids=["copy", "deepcopy", "pickle"]
)
def test_a_buffer_cannot_be_copied_or_pickled(duplicate: Callable[[SecretBuffer], object]) -> None:
    with pytest.raises(TypeError, match="cannot be copied"):
        duplicate(SecretBuffer(32))


# --- Page bookkeeping ---------------------------------------------------------------


class FakeOs:
    """Records the lock and unlock calls instead of making them."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *, allow: bool = True) -> None:
        self.locks: list[int] = []
        self.unlocks: list[int] = []
        self.allow = allow
        gc.collect()  # buffers dropped by earlier tests give back their real pages first
        monkeypatch.setattr(memory, "_page_users", {})
        monkeypatch.setattr(memory, "_os_lock", self.lock)
        monkeypatch.setattr(memory, "_os_unlock", self.unlock)

    def lock(self, address: int, size: int) -> bool:
        assert size == memory._PAGE_BYTES
        if self.allow:
            self.locks.append(address)
        return self.allow

    def unlock(self, address: int, size: int) -> None:
        self.unlocks.append(address)


def test_a_page_shared_by_two_buffers_stays_locked_until_both_are_wiped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeOs(monkeypatch)
    page = 100 * memory._PAGE_BYTES
    first = memory._lock_pages(page + 16, 32)
    second = memory._lock_pages(page + 64, 32)
    assert fake.locks == [page]  # locked once, counted twice
    memory._unlock_pages(first)
    assert fake.unlocks == []  # the second buffer still uses it
    memory._unlock_pages(second)
    assert fake.unlocks == [page]
    assert memory._page_users == {}


def test_a_buffer_across_a_page_boundary_locks_both_pages(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeOs(monkeypatch)
    page = 100 * memory._PAGE_BYTES
    held = memory._lock_pages(page + memory._PAGE_BYTES - 8, 32)
    assert fake.locks == held == [page, page + memory._PAGE_BYTES]
    memory._unlock_pages(held)
    assert sorted(fake.unlocks) == held


def test_a_buffer_still_works_if_the_os_refuses_to_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeOs(monkeypatch, allow=False)
    buf = SecretBuffer(32)
    assert not buf.locked
    buf[:] = b"k" * 32
    buf.wipe()
    assert buf == bytearray(32)
    assert fake.unlocks == []  # nothing was locked, so nothing is unlocked
    assert memory._page_users == {}


def test_a_dropped_buffer_is_zeroed_and_unlocked_by_the_garbage_collector(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeOs(monkeypatch)  # collects the garbage of earlier tests first
    zeroed: list[int] = []
    real_zero = memory._zero

    def zero(address: int, size: int) -> None:
        zeroed.append(size)
        real_zero(address, size)

    monkeypatch.setattr(memory, "_zero", zero)
    buf = memory.random_secret(32)
    del buf
    gc.collect()
    assert zeroed == [32]
    assert fake.unlocks == fake.locks
    assert memory._page_users == {}


# --- Random keys ----------------------------------------------------------------------


def test_fill_random_fills_the_buffer_in_place() -> None:
    buf = SecretBuffer(64)
    same = buf
    memory.fill_random(buf)
    assert buf is same
    assert any(buf)


def test_new_keys_are_random_secret_buffers() -> None:
    first, second = crypto.new_key(), crypto.new_key()
    assert isinstance(first, SecretBuffer)
    assert len(first) == crypto.KEY_BYTES
    assert any(first)
    assert first != second


def test_new_recovery_keys_are_secret_buffers() -> None:
    key = secrets_gen.new_recovery_key()
    assert isinstance(key, SecretBuffer)
    assert len(key) == crypto.RECOVERY_KEY_BYTES
    assert secrets_gen.format_recovery_key(key)


def test_derived_and_unwrapped_keys_are_secret_buffers() -> None:
    params = KdfParams.new()
    kek = crypto.derive_kek(PASSWORD, params)
    recovery_kek = crypto.derive_recovery_kek(bytes(crypto.RECOVERY_KEY_BYTES), bytes(16))
    dek = crypto.new_key()
    sealed = crypto.wrap_dek(kek, dek, b"aad")
    unwrapped = crypto.unwrap_dek(kek, sealed.nonce, sealed.ct, b"aad")
    for key in (kek, recovery_kek, unwrapped):
        assert isinstance(key, SecretBuffer)
    assert unwrapped == dek


def test_a_failed_unwrap_leaves_no_key_behind(monkeypatch: pytest.MonkeyPatch) -> None:
    made: list[SecretBuffer] = []
    real = memory.SecretBuffer.__init__

    def track(self: SecretBuffer, size: int) -> None:
        real(self, size)
        made.append(self)

    kek = crypto.new_key()
    sealed = crypto.wrap_dek(kek, crypto.new_key(), b"aad")
    monkeypatch.setattr(memory.SecretBuffer, "__init__", track)
    with pytest.raises(crypto.CryptoError):
        crypto.unwrap_dek(crypto.new_key(), sealed.nonce, sealed.ct, b"aad")
    assert made[-1] == bytearray(crypto.KEY_BYTES)
    assert not made[-1].locked


# --- Keys in the account flows ------------------------------------------------------------


@pytest.fixture
def accounts(tmp_path: Path) -> Accounts:
    return Accounts(DataDir.open(tmp_path / "data"), Backoff(sleep=lambda seconds: None))


@pytest.fixture
def keks(monkeypatch: pytest.MonkeyPatch) -> list[SecretBuffer]:
    """Every KEK derived from now on, from a password or from a recovery key."""
    made: list[SecretBuffer] = []
    real_password, real_recovery = crypto.derive_kek, crypto.derive_recovery_kek

    def from_password(password: str, params: KdfParams) -> SecretBuffer:
        made.append(real_password(password, params))
        return made[-1]

    def from_recovery_key(recovery_key: crypto.Key, salt: bytes) -> SecretBuffer:
        made.append(real_recovery(recovery_key, salt))
        return made[-1]

    monkeypatch.setattr(crypto, "derive_kek", from_password)
    monkeypatch.setattr(crypto, "derive_recovery_kek", from_recovery_key)
    return made


def all_wiped(buffers: list[SecretBuffer]) -> bool:
    return all(buf == bytearray(len(buf)) and not buf.locked for buf in buffers)


def test_every_kek_is_wiped_after_register_and_login(
    accounts: Accounts, keks: list[SecretBuffer]
) -> None:
    accounts.register("alice", PASSWORD)
    session = accounts.login("alice", PASSWORD)
    assert len(keks) == 3  # register: password and recovery copy; login: password
    assert all_wiped(keks)
    session.close()


def test_the_kek_is_wiped_after_a_failed_login(
    accounts: Accounts, keks: list[SecretBuffer]
) -> None:
    accounts.register("alice", PASSWORD)
    keks.clear()
    with pytest.raises(Exception, match="login failed"):
        accounts.login("alice", "a wrong master password")
    with pytest.raises(Exception, match="login failed"):
        accounts.login("nobody", "a wrong master password")
    assert len(keks) == 2
    assert all_wiped(keks)


def test_every_kek_is_wiped_after_a_password_change(
    accounts: Accounts, keks: list[SecretBuffer]
) -> None:
    accounts.register("alice", PASSWORD)
    session = accounts.login("alice", PASSWORD)
    keks.clear()
    accounts.change_password(session, PASSWORD, NEW_PASSWORD)
    assert len(keks) == 2  # the current password, then the new one
    assert all_wiped(keks)
    session.close()


def test_every_kek_is_wiped_after_a_recovery(accounts: Accounts, keks: list[SecretBuffer]) -> None:
    shown = accounts.register("alice", PASSWORD)
    keks.clear()
    session, _ = accounts.recover("alice", shown, NEW_PASSWORD)
    assert len(keks) == 4  # the old recovery key twice, the new key, the new password
    assert all_wiped(keks)
    session.close()


def test_the_dek_is_a_locked_buffer_until_the_session_closes(accounts: Accounts) -> None:
    gc.collect()
    accounts.register("alice", PASSWORD)
    session = accounts.login("alice", PASSWORD)
    dek = session._dek
    assert isinstance(dek, SecretBuffer)
    if sys.platform in LOCKING_PLATFORMS:
        assert dek.locked
    session.close()
    assert dek == bytearray(crypto.KEY_BYTES)
    assert not dek.locked


def test_create_returns_the_dek_in_a_secret_buffer() -> None:
    _, dek = vaultfile.create("alice", PASSWORD, secrets_gen.new_recovery_key(), Body())
    assert isinstance(dek, SecretBuffer)
    crypto.wipe(dek)
    assert dek == bytearray(crypto.KEY_BYTES)


# --- Process hardening (T14) -----------------------------------------------------------

_CHILD = textwrap.dedent(
    """
    import sys
    from yunarpass import memory

    import faulthandler
    assert faulthandler.is_enabled()  # the child starts with -X faulthandler
    done = sorted(memory.harden_process())
    assert not faulthandler.is_enabled()
    if sys.platform == "win32":
        import ctypes
        state = ctypes.WinDLL("kernel32").GetErrorMode() & 3
    else:
        import resource
        state = list(resource.getrlimit(resource.RLIMIT_CORE))
        if sys.platform == "linux":
            import ctypes
            state.append(ctypes.CDLL(None).prctl(memory.PR_GET_DUMPABLE, 0, 0, 0, 0))
    print(done, state)
    """
)


def test_harden_process_switches_off_crash_dumps() -> None:
    # In a child process: the limits cannot be raised again once they are set.
    env = dict(os.environ, PYTHONPATH=str(Path(memory.__file__).parents[1]))
    result = subprocess.run(  # noqa: S603 - our own interpreter and code
        [sys.executable, "-X", "faulthandler", "-c", _CHILD],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    output = result.stdout.strip()
    if sys.platform == "win32":
        assert output == "['no-crash-dialog', 'no-fault-traceback'] 3"
    elif sys.platform == "linux":
        assert output == "['no-core-dumps', 'no-fault-traceback', 'not-dumpable'] [0, 0, 0]"
    else:
        assert output == "['no-core-dumps', 'no-fault-traceback'] [0, 0]"


class _Huge:
    """Says it is 2**32 bytes long: one more than a Windows ULONG can hold."""

    def __len__(self) -> int:
        return 2**32


@pytest.mark.parametrize("buf", [bytearray(), _Huge()], ids=["empty", "over-ulong"])
def test_a_length_out_of_range_never_reaches_the_os_call(buf: object) -> None:
    with pytest.raises(ValueError, match="out of range"):
        memory.fill_random(buf)  # type: ignore[arg-type]


def test_a_secret_buffer_has_an_upper_size_limit() -> None:
    with pytest.raises(ValueError):
        SecretBuffer(memory.MAX_SECRET_BYTES + 1)


def test_main_hardens_the_process_first(monkeypatch: pytest.MonkeyPatch) -> None:
    from yunarpass import cli

    calls: list[str] = []

    def harden() -> frozenset[str]:
        calls.append("harden")
        return frozenset()

    monkeypatch.setattr(memory, "harden_process", harden)
    assert cli.main(["--version"]) == 0
    assert calls == ["harden"]
