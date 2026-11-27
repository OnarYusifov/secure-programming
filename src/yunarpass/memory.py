"""Secure memory: buffers for key material and process hardening (T13, T14).

SecretBuffer is a bytearray for keys:

- Its memory is locked in RAM (VirtualLock on Windows, mlock on POSIX), so the
  OS does not write the key to the pagefile or to swap (T14). This is best
  effort: if the OS refuses, the buffer still works and `locked` is False.
- It is pinned. A ctypes view holds an export of the buffer, and while an
  export exists a bytearray cannot grow or shrink. So its memory never moves,
  and no copy of the key stays behind at an old address.
- wipe() overwrites it with zeros through memset and unlocks it. The garbage
  collector calls wipe() too, so a buffer that a caller forgot to wipe is
  zeroed before its memory is given back.
- Its repr shows only the length, and it cannot be copied or pickled, so a
  key cannot leak into a traceback, a log or a second object by accident.

Locking works on whole pages, and the OS does not count nested locks: one
unlock frees the page. Two buffers can share a page, so this module counts
the buffers that use each page and unlocks a page only when the last of them
is wiped.

fill_random() writes OS CSPRNG output straight into a buffer, so a new key
never exists as an immutable bytes object.

harden_process() switches off crash dumps, which would write the memory of
the process, keys included, to disk (T14).

Limits: Python str and bytes cannot be overwritten, so the master password,
the typed recovery key and the decrypted entries are dropped, not wiped. The
cryptography library may keep its own copies of a key. See DESIGN.md, T13.
"""

import contextlib
import ctypes
import faulthandler
import mmap
import sys
import threading
from pathlib import Path
from typing import NoReturn, SupportsIndex

if sys.platform == "win32":
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.VirtualLock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    _kernel32.VirtualLock.restype = ctypes.c_int
    _kernel32.VirtualUnlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    _kernel32.VirtualUnlock.restype = ctypes.c_int
    _kernel32.GetErrorMode.argtypes = []
    _kernel32.GetErrorMode.restype = ctypes.c_uint
    _kernel32.SetErrorMode.argtypes = [ctypes.c_uint]
    _kernel32.SetErrorMode.restype = ctypes.c_uint

    _bcrypt = ctypes.WinDLL("bcrypt")
    _bcrypt.BCryptGenRandom.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    _bcrypt.BCryptGenRandom.restype = ctypes.c_long
else:
    import resource

    _libc = ctypes.CDLL(None, use_errno=True)
    _libc.mlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    _libc.mlock.restype = ctypes.c_int
    _libc.munlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    _libc.munlock.restype = ctypes.c_int
    if sys.platform == "linux":
        _libc.prctl.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
        _libc.prctl.restype = ctypes.c_int

# Windows: no "critical error" message boxes and no crash dialog (Windows Error
# Reporting), which would offer to send a dump of the process.
SEM_FAILCRITICALERRORS = 0x0001
SEM_NOGPFAULTERRORBOX = 0x0002
# BCryptGenRandom without an algorithm handle: the system's preferred CSPRNG.
_BCRYPT_USE_SYSTEM_PREFERRED_RNG = 0x00000002
# Linux prctl options.
PR_GET_DUMPABLE = 3
PR_SET_DUMPABLE = 4

# The names harden_process() returns for what it switched on.
NO_CRASH_DIALOG = "no-crash-dialog"
NO_CORE_DUMPS = "no-core-dumps"
NOT_DUMPABLE = "not-dumpable"
NO_FAULT_TRACEBACK = "no-fault-traceback"

# Windows ULONG, the type of BCryptGenRandom's length, is 32 bits wide. ctypes
# does not check the range: a larger Python int would be cut to its low 32
# bits, and the call would fill less than the buffer (integer truncation, as
# in CVE-2025-27363). So every length is checked against it first.
_MAX_ULONG = 2**32 - 1
# Key material is a few dozen bytes. The limit keeps a wrong size from
# locking a large part of RAM.
MAX_SECRET_BYTES = 1024 * 1024

_PAGE_BYTES = mmap.PAGESIZE

# How many live buffers use each locked page, by the page's start address.
_page_users: dict[int, int] = {}
_pages_lock = threading.Lock()


# --- Page locking ----------------------------------------------------------------------


def _os_lock(address: int, size: int) -> bool:
    """Lock a region in RAM. Returns False if the OS refuses."""
    if sys.platform == "win32":
        return bool(_kernel32.VirtualLock(address, size))
    else:
        return bool(_libc.mlock(address, size) == 0)


def _os_unlock(address: int, size: int) -> None:
    if sys.platform == "win32":
        _kernel32.VirtualUnlock(address, size)
    else:
        _libc.munlock(address, size)


def _page_starts(address: int, size: int) -> range:
    """The start address of every page that the region touches."""
    return range(address - address % _PAGE_BYTES, address + size, _PAGE_BYTES)


def _lock_pages(address: int, size: int) -> list[int]:
    """Lock the pages of a region. Returns the pages that are now held for it.

    A page that another buffer holds is locked already, so only its count goes
    up. A page that the OS refuses to lock is left out.
    """
    held = []
    with _pages_lock:
        for page in _page_starts(address, size):
            users = _page_users.get(page, 0)
            if users == 0 and not _os_lock(page, _PAGE_BYTES):
                continue
            _page_users[page] = users + 1
            held.append(page)
    return held


def _unlock_pages(pages: list[int]) -> None:
    """Give back pages from _lock_pages(); unlock each one that no buffer uses now."""
    with _pages_lock:
        for page in pages:
            users = _page_users.get(page, 0) - 1
            if users > 0:
                _page_users[page] = users
            elif users == 0:
                del _page_users[page]
                _os_unlock(page, _PAGE_BYTES)
            # users < 0: the page was not counted, so there is nothing to give back.


def _zero(address: int, size: int) -> None:
    # memset is a call into C, so no optimizer can leave it out.
    ctypes.memset(address, 0, size)


# --- Secret buffers ----------------------------------------------------------------------


class SecretBuffer(bytearray):
    """A bytearray for key material: locked in RAM, pinned, zeroed by wipe()."""

    def __init__(self, size: int) -> None:
        if not isinstance(size, int) or isinstance(size, bool) or not 1 <= size <= MAX_SECRET_BYTES:
            raise ValueError("a secret buffer has 1 to MAX_SECRET_BYTES bytes")
        super().__init__(size)
        # While this view exists the bytearray cannot be resized, so its
        # memory never moves (and no copy is left at an old address).
        self._view: ctypes.Array[ctypes.c_char] | None = (ctypes.c_char * size).from_buffer(self)
        self._address = ctypes.addressof(self._view)
        self._pages = _lock_pages(self._address, size)
        self.locked = len(self._pages) == len(_page_starts(self._address, size))

    def wipe(self) -> None:
        """Overwrite the buffer with zeros and unlock it. Calling it again does nothing."""
        view, self._view = self._view, None
        if view is None:
            return
        _zero(self._address, len(view))
        del view  # the export ends here; the buffer holds only zeros now
        pages, self._pages = self._pages, []
        self.locked = False
        _unlock_pages(pages)

    def __del__(self) -> None:
        # The garbage collector wipes a buffer that a caller forgot to wipe.
        # A finalizer must never raise, also not while Python shuts down.
        with contextlib.suppress(Exception):
            if getattr(self, "_view", None) is not None:
                self.wipe()

    def __repr__(self) -> str:
        return f"<SecretBuffer: {len(self)} bytes>"

    __str__ = __repr__

    def __reduce_ex__(self, protocol: SupportsIndex, /) -> NoReturn:
        # copy.copy(), copy.deepcopy() and pickle all come here.
        raise TypeError("a secret buffer cannot be copied or pickled")


def fill_random(buf: bytearray) -> None:
    """Fill buf with bytes from the OS CSPRNG, in place.

    The bytes go straight into buf; they never exist as a bytes object.
    Raises OSError if the OS random number generator fails, and ValueError if
    buf is empty or too long for the OS call.
    """
    size = len(buf)
    # Both bounds before the length reaches C (Integer Security).
    if not 0 < size <= _MAX_ULONG:
        raise ValueError("the buffer size is out of range for the random number generator")
    if sys.platform == "win32":
        view = (ctypes.c_char * size).from_buffer(buf)
        try:
            status = _bcrypt.BCryptGenRandom(
                None, ctypes.addressof(view), size, _BCRYPT_USE_SYSTEM_PREFERRED_RNG
            )
        finally:
            del view
        if status != 0:
            raise OSError("the system random number generator failed")
        return
    with Path("/dev/urandom").open("rb", buffering=0) as source, memoryview(buf) as target:
        filled = 0
        while filled < size:
            count = source.readinto(target[filled:])
            if not count:
                raise OSError("the system random number generator failed")
            filled += count


def random_secret(size: int) -> SecretBuffer:
    """A new SecretBuffer of size bytes from the OS CSPRNG."""
    buf = SecretBuffer(size)
    try:
        fill_random(buf)
    except BaseException:
        buf.wipe()
        raise
    return buf


# --- Process hardening -------------------------------------------------------------------


def harden_process() -> frozenset[str]:
    """Switch off crash dumps for this process (T14). Never raises.

    - POSIX: the core-dump size limit becomes 0, the hard limit too, so the
      process cannot raise it again.
    - Linux: the process is not dumpable. This also stops other processes of
      the same user from attaching to it with ptrace and reading its memory.
    - Windows: no critical-error boxes and no crash dialog of Windows Error
      Reporting, which would offer to send a dump of the process.

    - Everywhere: Python's fault handler is off, so a crash does not print a
      traceback with file paths and code lines (Week 9: no stack traces).

    Returns the names of the measures that took effect.
    """
    done: set[str] = set()
    faulthandler.disable()
    if not faulthandler.is_enabled():
        done.add(NO_FAULT_TRACEBACK)
    if sys.platform == "win32":
        with contextlib.suppress(OSError, AttributeError):
            mode = _kernel32.GetErrorMode()
            _kernel32.SetErrorMode(mode | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX)
            done.add(NO_CRASH_DIALOG)
    else:
        with contextlib.suppress(OSError, ValueError):
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            done.add(NO_CORE_DUMPS)
        if sys.platform == "linux" and _libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0:
            done.add(NOT_DUMPABLE)
    return frozenset(done)
