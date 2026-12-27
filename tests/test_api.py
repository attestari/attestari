"""The facade's own surface: constructors, lifecycle, argument checks, types."""

from __future__ import annotations

import base64
import importlib.resources
import os
import sqlite3
from pathlib import Path

import pytest

import attestari
from attestari import (
    Cardinality,
    EnvelopeCipher,
    LexicalEntityResolver,
    Memory,
    default_registry,
    generate_kek,
)

DSN = os.environ.get("ATTESTARI_DATABASE_URL")
needs_postgres = pytest.mark.skipif(
    not DSN, reason="set ATTESTARI_DATABASE_URL to run Postgres tests"
)


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=needs_postgres)])
def durable(request: pytest.FixtureRequest, tmp_path: Path):
    """The tier's classmethod constructor, on empty storage."""
    if request.param == "sqlite":
        return lambda **kw: Memory.local(tmp_path / "log.db", **kw)
    attestari.PostgresEventStore(DSN).truncate()
    return lambda **kw: Memory.postgres(DSN, **kw)


def test_the_durable_tiers_take_what_memory_takes(durable) -> None:
    registry = default_registry()
    registry.declare("lives_in", Cardinality.MULTI)
    resolver = LexicalEntityResolver()
    mem = durable(predicates=registry, resolver=resolver)
    mem.add("I live in Berlin.", subject_id="u1")
    mem.add("I live in Rome.", subject_id="u1")
    assert [e.alive for e in mem.timeline(subject_id="u1")] == [True, True]
    assert mem.resolver is resolver


def test_a_ledger_can_have_a_kek_of_its_own(durable, monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("cryptography")
    monkeypatch.setenv("ATTESTARI_KEK", generate_kek())  # not the one used
    kek = generate_kek()
    cipher = EnvelopeCipher(base64.b64decode(kek))
    with durable(cipher=cipher) as mem:
        mem.add("I live in Berlin.", subject_id="u1")
        assert attestari.verify_certificate(mem.forget("u1"), kek)


def test_close_releases_the_store(durable) -> None:
    with durable() as mem:
        mem.add("I live in Berlin.", subject_id="u1")
    with pytest.raises(Exception, match="closed"):
        mem.timeline()
    with durable() as again:
        assert again.answer("where do they live", subject_id="u1") == "Berlin"


def test_close_is_a_no_op_in_memory() -> None:
    with Memory() as mem:
        mem.add("I live in Berlin.", subject_id="u1")
    assert mem.timeline()


def test_a_negative_limit_is_refused_on_every_tier(durable) -> None:
    """In memory it quietly dropped results from the end; Postgres raised its own error."""
    for mem in (Memory(), durable()):
        mem.add("I live in Berlin. I use Python.", subject_id="u1")
        with pytest.raises(ValueError, match="limit must be 0 or more"):
            mem.search("where", limit=-1)
        assert mem.search("where", limit=0) == []


def test_the_type_hints_are_shipped() -> None:
    assert importlib.resources.files("attestari").joinpath("py.typed").is_file()


def test_versions_agree() -> None:
    import json
    import tomllib

    root = Path(__file__).resolve().parent.parent
    project = tomllib.loads((root / "pyproject.toml").read_text())["project"]
    server = json.loads((root / "server.json").read_text())
    versions = {project["version"], server["version"], server["packages"][0]["version"]}
    assert versions == {attestari.__version__}


def test_the_rest_server_reports_the_package_version() -> None:
    pytest.importorskip("fastapi")
    from attestari.server import create_app

    assert create_app(Memory()).version == attestari.__version__


def test_an_unreadable_sqlite_path_is_not_a_ledger(tmp_path: Path) -> None:
    (tmp_path / "notes.txt").write_text("not a database, but long enough to look at" * 40)
    with pytest.raises(sqlite3.DatabaseError):
        attestari.SQLiteEventStore(tmp_path / "notes.txt", read_only=True)
