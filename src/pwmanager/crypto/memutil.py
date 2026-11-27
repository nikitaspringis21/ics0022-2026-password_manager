"""Small helpers for reducing the time secrets spend in memory.

Honest caveat (see docs/threat-model.md, V1): Python strings are
immutable and the interpreter/GC can leave copies around that this
module cannot reach. Use `bytearray` for anything sensitive so it is at
least possible to overwrite it in place; avoid `str` for secrets
wherever practical.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import os
import sys


def zero(buf: bytearray) -> None:
    """Overwrite a bytearray in place with zeros.

    Only meaningful on the *original* buffer: `zero(bytearray(x))` wipes
    a fresh copy and leaves `x` untouched, so callers must keep secrets
    in a bytearray from the start and pass that same object here.
    """
    buf[:] = bytes(len(buf))


def disable_core_dumps() -> bool:
    """Stop the OS from writing a core file (which would contain the key
    and decrypted entries) if the process crashes (V2). On Linux also
    mark the process non-dumpable, which blocks ptrace from other
    processes of the same user. Best effort; returns True on success."""
    if os.name != "posix":
        return False
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, ValueError, OSError):
        return False
    if sys.platform.startswith("linux"):
        try:
            PR_SET_DUMPABLE = 4
            ctypes.CDLL(None, use_errno=True).prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
        except (OSError, AttributeError):
            pass
    return True


def _libc():
    name = ctypes.util.find_library("c")
    return ctypes.CDLL(name, use_errno=True) if name else None


def mlock(buf: bytearray) -> bool:
    """Ask the OS not to swap `buf` to disk (V1). Best effort: fails
    quietly (returns False) if unsupported or over the RLIMIT_MEMLOCK."""
    if os.name != "posix" or not buf:
        return False
    try:
        libc = _libc()
        if libc is None:
            return False
        addr = ctypes.addressof((ctypes.c_char * len(buf)).from_buffer(buf))
        return libc.mlock(ctypes.c_void_p(addr), ctypes.c_size_t(len(buf))) == 0
    except (OSError, AttributeError, TypeError):
        return False


def munlock(buf: bytearray) -> None:
    if os.name != "posix" or not buf:
        return
    try:
        libc = _libc()
        if libc is not None:
            addr = ctypes.addressof((ctypes.c_char * len(buf)).from_buffer(buf))
            libc.munlock(ctypes.c_void_p(addr), ctypes.c_size_t(len(buf)))
    except (OSError, AttributeError, TypeError):
        pass
