"""protect-agent-config: no source holds the guard past its budget, and listing one runs nothing."""

from __future__ import annotations

import bz2
import gzip
import lzma
import tarfile
import time
from pathlib import Path

import pytest
from policies import test_protect_agent_config_sources as sources

guard, repo, _git = sources.guard, sources.repo, sources._git

PACKERS = {"gz": gzip.compress, "bz2": bz2.compress, "xz": lzma.compress}
_CHUNK = 10 * 1024 * 1024  # a whole number of tar blocks


def _member(name: str, size: int) -> bytes:
    info = tarfile.TarInfo(name)
    info.size = size
    return info.tobuf()


def _bomb(path: Path, pack: str, chunks: int) -> None:
    """A zero-filled member of `chunks` x 10 MB, then a guarded one; concatenated streams make it cheap to write."""
    squeeze = PACKERS[pack]
    with path.open("wb") as out:
        out.write(squeeze(_member("zeros", chunks * _CHUNK)))
        zeros = squeeze(bytes(_CHUNK))
        for _ in range(chunks):
            out.write(zeros)
        out.write(squeeze(_member("AGENTS.md", 0) + bytes(10240)))


def _timed(raw: str) -> tuple[str | None, float]:
    start = time.monotonic()
    return guard.check(raw), time.monotonic() - start


@pytest.mark.parametrize("pack", PACKERS)
def test_a_stream_that_expands_without_end_is_left_at_the_byte_bound(
    repo: Path, monkeypatch: pytest.MonkeyPatch, pack: str
) -> None:
    _bomb(repo / "bomb.tar", pack, 3)
    assert guard.check("tar -xf bomb.tar") == guard.REASON
    monkeypatch.setitem(guard.begin.__globals__, "_UNPACKED", _CHUNK)
    assert guard.check("tar -xf bomb.tar") is None


@pytest.mark.parametrize("pack", PACKERS)
def test_a_stream_that_expands_without_end_is_left_when_the_time_is_up(
    repo: Path, monkeypatch: pytest.MonkeyPatch, pack: str
) -> None:
    _bomb(repo / "bomb.tar", pack, 300)
    monkeypatch.setitem(guard.begin.__globals__, "_SECONDS", 0.5)
    monkeypatch.setitem(guard.begin.__globals__, "_UNPACKED", 10**12)
    verdict, seconds = _timed("tar -xf bomb.tar")
    assert verdict is None
    assert seconds < 8


def test_matching_exclusions_stops_when_the_time_is_up(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with tarfile.open(repo / "deep.tar", "w", format=tarfile.PAX_FORMAT) as out:
        out.addfile(tarfile.TarInfo("a/" * 10_000 + "b"))
    monkeypatch.setitem(guard.begin.__globals__, "_SECONDS", 0.5)
    verdict, seconds = _timed("tar -xf deep.tar --exclude=zz")
    assert verdict is None
    assert seconds < 8


def test_listing_a_commit_runs_no_signature_program(repo: Path, tmp_path: Path) -> None:
    marker, program = tmp_path / "ran", tmp_path / "gpg.sh"
    program.write_text(
        f'#!/bin/sh\necho ran >> "{marker}"\ncase "$*" in *--verify*) exit 1;; esac\ncat > "{tmp_path}/in"\n'
        "echo '[GNUPG:] SIG_CREATED ' >&2\n"
        "printf -- '-----BEGIN PGP SIGNATURE-----\\nx\\n-----END PGP SIGNATURE-----\\n'\n"
    )
    program.chmod(0o755)
    _git(repo, "config", "gpg.format", "openpgp")  # whatever format the machine signs with
    _git(repo, "config", "gpg.program", str(program))
    _git(repo, "switch", "-qc", "signed", "main")
    _git(repo, "commit", "-qS", "--allow-empty", "-m", "signed")
    _git(repo, "switch", "-q", "main")
    _git(repo, "config", "log.showSignature", "true")
    marker.unlink()
    assert guard.check("git format-patch -1 signed --stdout | git am") is None
    assert not marker.exists()
