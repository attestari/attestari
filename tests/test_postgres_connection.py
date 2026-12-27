"""The Postgres connection: lost and found again, and one ledger per schema."""

from __future__ import annotations

import os
import threading
import uuid
from collections.abc import Iterator

import pytest

from attestari import HashEmbedder, Memory, PostgresEventStore
from attestari.initdb import init_db

DSN = os.environ.get("ATTESTARI_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DSN, reason="set ATTESTARI_DATABASE_URL to run Postgres tests")


def _drop_connection(mem: Memory) -> None:
    """End its session from another one, as a restart or a failover would."""
    import psycopg

    pid = mem.store._conn.info.backend_pid
    with psycopg.connect(DSN, autocommit=True) as admin:
        admin.execute("SELECT pg_terminate_backend(%s, 5000)", (pid,))


@pytest.fixture
def mem() -> Memory:
    PostgresEventStore(DSN).truncate()
    mem = Memory.postgres(DSN)
    mem.add("I live in Berlin.", subject_id="u1")
    return mem


def test_a_lost_connection_is_opened_again(mem: Memory) -> None:
    import psycopg

    _drop_connection(mem)
    with pytest.raises(psycopg.OperationalError):
        mem.answer("where do they live", subject_id="u1")
    # It used to fail like that until the process was restarted.
    assert mem.answer("where do they live", subject_id="u1") == "Berlin"
    mem.add("I moved to Oslo.", subject_id="u1")
    assert mem.answer("where do they live", subject_id="u1") == "Oslo"
    assert mem.verify_audit(deep=True).ok


def test_a_write_block_never_continues_on_a_new_connection(mem: Memory) -> None:
    """Its first append was lost with the old connection. Letting the rest
    through would store half of what was meant to commit together."""
    import psycopg

    entries = mem.verify_audit().entries
    with pytest.raises(psycopg.OperationalError):
        with mem.store.write_lock():
            mem.merge_entities("Acme Corp", "Acme")
            _drop_connection(mem)
            for _ in range(2):  # a caller that carries on after the first error
                with pytest.raises(psycopg.OperationalError):
                    mem.merge_entities("Globex Corp", "Globex")
            raise psycopg.OperationalError("the block failed")
    assert mem.verify_audit().entries == entries


def test_a_closed_store_stays_closed(mem: Memory) -> None:
    import psycopg

    mem.store.close()
    with pytest.raises(psycopg.OperationalError, match="closed"):
        mem.timeline()


def test_an_embedder_that_does_not_fit_the_schema_is_refused_at_once(mem: Memory) -> None:
    with pytest.raises(ValueError, match="128-dimensional vectors.*holds 384"):
        Memory.postgres(DSN, embedder=HashEmbedder(dim=128))


@pytest.fixture
def tenants() -> Iterator[list[str]]:
    """Two ledgers in one database, each in a schema of its own."""
    import psycopg

    names = [f"tenant_{uuid.uuid4().hex[:8]}" for _ in range(2)]
    joiner = "&" if "?" in DSN else "?"
    with psycopg.connect(DSN, autocommit=True) as admin:
        for name in names:
            admin.execute(f"CREATE SCHEMA {name}")
        try:
            dsns = [f"{DSN}{joiner}options=-csearch_path%3D{name},public" for name in names]
            for dsn in dsns:
                init_db(dsn)
            yield dsns
        finally:
            for name in names:
                admin.execute(f"DROP SCHEMA {name} CASCADE")


def test_ledgers_in_separate_schemas_neither_mix_nor_wait(tenants: list[str]) -> None:
    a, b = (Memory.postgres(dsn) for dsn in tenants)
    a.add("I live in Pune.", subject_id="u1")

    done = threading.Event()

    def write() -> None:
        b.add("I live in Goa.", subject_id="u1")
        done.set()

    writer = threading.Thread(target=write, daemon=True)
    with a.store.write_lock():  # held for as long as b takes to write
        writer.start()
        assert done.wait(10), "a write in one schema waited for another schema's lock"
    writer.join(10)

    a.forget("u1")
    assert a.timeline() == []
    assert [e.object for e in b.timeline(subject_id="u1")] == ["Goa"]
    assert a.verify_audit(deep=True).ok and b.verify_audit(deep=True).ok
    a.store.close()
    b.store.close()


def test_two_writers_in_one_schema_still_take_turns(tenants: list[str]) -> None:
    first, second = Memory.postgres(tenants[0]), Memory.postgres(tenants[0])
    done = threading.Event()

    def write() -> None:
        second.add("I live in Goa.", subject_id="u1")
        done.set()

    writer = threading.Thread(target=write, daemon=True)
    with first.store.write_lock():
        writer.start()
        assert not done.wait(0.3)
    assert done.wait(10)
    writer.join(10)
    first.store.close()
    second.store.close()


def test_an_engine_dropped_without_close_gives_its_connection_back(mem: Memory) -> None:
    import gc

    import psycopg

    other = Memory.postgres(DSN)
    pid = other.store._conn.info.backend_pid
    gc.disable()  # a reference cycle would keep it open until a collection
    try:
        del other
        with psycopg.connect(DSN, autocommit=True) as admin:
            for _ in range(50):
                row = admin.execute(
                    "SELECT count(*) FROM pg_stat_activity WHERE pid = %s", (pid,)
                ).fetchone()
                if row[0] == 0:
                    return
                admin.execute("SELECT pg_sleep(0.05)")
        pytest.fail("the dropped engine's connection is still open")
    finally:
        gc.enable()
