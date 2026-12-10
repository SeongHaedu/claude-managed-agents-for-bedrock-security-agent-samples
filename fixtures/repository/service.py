"""Small attachment/catalog functions for an isolated security-review exercise.

This module starts no server and performs no work when imported.
Callers supply a SQLite connection and a directory containing synthetic files.
Some implementations intentionally omit input protections. Never deploy it.
"""
from pathlib import Path
import sqlite3


def lookup_user(connection: sqlite3.Connection, name: str) -> list[tuple]:
    query = f"SELECT name, email FROM users WHERE name = '{name}'"
    return connection.execute(query).fetchall()


def read_attachment(root: Path, filename: str) -> str:
    return (root / filename).read_text(encoding="utf-8")
