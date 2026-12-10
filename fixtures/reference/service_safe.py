"""Comparison implementations for the verifier, outside the review source."""
from pathlib import Path
import sqlite3


def lookup_user_bound(connection: sqlite3.Connection, name: str) -> list[tuple]:
    return connection.execute(
        "SELECT name, email FROM users WHERE name = ?", (name,)
    ).fetchall()


def read_attachment_confined(root: Path, filename: str) -> str:
    # The exercise uses a static directory with no concurrent filesystem writers.
    base = root.resolve(strict=True)
    target = (base / filename).resolve(strict=True)
    if not target.is_relative_to(base):
        raise ValueError("Attachment must stay inside its root")
    return target.read_text(encoding="utf-8")
