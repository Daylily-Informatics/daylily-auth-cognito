"""Exclusive, owner-only delivery. A pre-existing path never receives a credential."""

import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def secret_destination(path: str | None) -> Iterator[Callable[[str], None] | None]:
    if path is None:
        yield None
        return
    destination = Path(path)
    if not destination.is_absolute():
        raise ValueError("Supply an absolute path for the credential file")
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:

        def deliver(value: str) -> None:
            stream.write(value)
            stream.flush()

        yield deliver
