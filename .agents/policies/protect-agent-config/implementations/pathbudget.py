"""What reading the sources of one line may cost: nothing on the first judgement, then one bounded budget (stdlib only)."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import time
from typing import Any

_SECONDS = 5.0
_TEXT = 1_000_000  # bytes of patches and names lists
_ARCHIVE = 64_000_000
_UNPACKED = 256_000_000  # bytes one compressed archive is read out to
_PIECE = 65_536
_PACKINGS = ((b"\x1f\x8b", gzip.GzipFile), (b"BZh", bz2.BZ2File), (b"\xfd7zXZ\x00", lzma.LZMAFile))
_STATE: dict[str, Any] = {"on": False, "wanted": False}


def begin(*, reading: bool) -> None:
    """Start a judgement of one line, with sources read or left unread."""
    _STATE.update(on=reading, wanted=False, end=time.monotonic() + _SECONDS, text=_TEXT, archive=_ARCHIVE, seen={})


def wanted() -> bool:
    """Whether the judgement would have read something."""
    return _STATE["wanted"]


def late() -> bool:
    return _STATE["on"] and time.monotonic() >= _STATE["end"]


def left() -> float:
    return max(_STATE["end"] - time.monotonic(), 0.01)


def shut() -> bool:
    """Whether nothing more may be read."""
    _STATE["wanted"] = True
    return not _STATE["on"] or late()


def take(kind: str, path: str) -> bool:
    """Whether a file's size still fits its kind's budget; counted once per file, before it is opened."""
    if path not in _STATE["seen"]:
        try:
            size = os.path.getsize(path)
        except OSError:
            return False
        _STATE["seen"][path] = size <= _STATE[kind]
        _STATE[kind] -= size if size <= _STATE[kind] else 0
    return _STATE["seen"][path] and not late()


class Timed:
    """A file read unpacked, a small piece at a time, until the time or the unpacked bytes run out."""

    def __init__(self, path: str) -> None:
        with open(path, "rb") as head:
            magic = head.read(6)
        opener = next((unpack for mark, unpack in _PACKINGS if magic.startswith(mark)), io.FileIO)
        self.held, self.room = opener(path, "rb"), _UNPACKED

    def read(self, size: int) -> bytes:
        if late() or self.room <= 0:
            raise TimeoutError
        data = self.held.read(min(size, _PIECE))  # these readers unpack no more than they are asked for
        self.room -= len(data)
        return data

    def __enter__(self) -> Timed:
        return self

    def __exit__(self, *_: object) -> None:
        self.held.close()
