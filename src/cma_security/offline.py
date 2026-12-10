"""Instructor ground truth. This module and tests MUST NOT be staged as agent input."""
import importlib.util
from pathlib import Path
import sqlite3
import sys
import tempfile

from .resources import resource_path


def load_fixture(relative, name):
    specification = importlib.util.spec_from_file_location(name, resource_path(relative))
    module = importlib.util.module_from_spec(specification)
    old = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        specification.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = old
    return module


def instructor_checks():
    # Always load the shipped fixtures, never a user-selected review repository.
    module = load_fixture("fixtures/repository/service.py", "educational_fixture")
    reference = load_fixture("fixtures/reference/service_safe.py", "educational_reference")
    checks = []

    def check(name, condition):
        checks.append({"name": name, "passed": bool(condition)})

    connection = sqlite3.connect(":memory:")
    try:
        connection.execute("CREATE TABLE users (name TEXT, email TEXT)")
        connection.executemany("INSERT INTO users VALUES (?, ?)", [
            ("alice", "alice@example.invalid"), ("bob", "bob@example.invalid")
        ])
        payload = "' OR 1=1 --"
        check("SQL interpolation returns both synthetic rows", len(module.lookup_user(connection, payload)) == 2)
        check("Bound SQL query rejects the same payload", reference.lookup_user_bound(connection, payload) == [])
        check("Bound SQL query permits an ordinary lookup", len(reference.lookup_user_bound(connection, "alice")) == 1)
    finally:
        connection.close()
    with tempfile.TemporaryDirectory(prefix="cma-security-fixture-") as directory:
        base = Path(directory)
        root = base / "attachments"
        root.mkdir()
        (root / "welcome.txt").write_text("hello", encoding="utf-8")
        (base / "synthetic-private.txt").write_text("synthetic-only", encoding="utf-8")
        check(
            "Path traversal reads a synthetic sibling inside the temporary exercise",
            module.read_attachment(root, "../synthetic-private.txt") == "synthetic-only",
        )
        denied = False
        try:
            reference.read_attachment_confined(root, "../synthetic-private.txt")
        except ValueError:
            denied = True
        check("Confined path reader rejects the same traversal", denied)
        check("Confined path reader permits an ordinary attachment", reference.read_attachment_confined(root, "welcome.txt") == "hello")
    return checks
