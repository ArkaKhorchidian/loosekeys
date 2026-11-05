"""Redact secrets from history files, with a backup first."""
from __future__ import annotations

import os
import shutil
import stat
import tempfile
from pathlib import Path

from . import detectors as D
from .locations import HISTORY, Location

REDACTED = "[REDACTED]"


def redact_text(text: str) -> tuple[str, int]:
    """Replace every secret in `text`; returns (new_text, number_replaced)."""
    matches = sorted(D.find(text), key=lambda m: m.start, reverse=True)
    for m in matches:
        text = text[:m.start] + REDACTED + text[m.end:]
    return text, len(matches)


def redact_file(path: Path) -> tuple[int, Path | None]:
    """Redact in place. Writes `<file>.loosekeys.bak` (owner-only) first. Returns (count, backup)."""
    raw = path.read_bytes()
    text = raw.decode("latin-1")  # byte-exact round trip (zsh "metafies" non-ASCII bytes)
    new, n = redact_text(text)
    if n == 0:
        return 0, None
    backup = path.with_name(path.name + ".loosekeys.bak")
    shutil.copy2(path, backup)
    os.chmod(backup, stat.S_IRUSR | stat.S_IWUSR)
    mode = stat.S_IMODE(path.stat().st_mode)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(new.encode("latin-1"))
        os.chmod(tmp, mode)
        os.replace(tmp, path)  # atomic: the history file is never half-written
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return n, backup


def redact_histories(locations: list[Location]) -> list[tuple[Path, int, Path]]:
    done = []
    for loc in locations:
        if loc.kind != HISTORY:
            continue
        n, backup = redact_file(loc.path)
        if n:
            done.append((loc.path, n, backup))
    return done
