"""Deep audit verification: field coverage, payload check, shred-awareness,
and the Postgres append-order regression (the 2026-07-06 LLD-validation gaps).

Gap 1 — Postgres deep verify must hold on interleaved logs (event_seq order).
Gap 2 — digest() commits every semantic field (spans, confidence, scope, ...).
Gap 3 — a payload edited in place (stored content_hash kept) is caught.
Gap 4 — deep verify survives a sanctioned crypto-shred (key destroyed + tombstone)
        and fails on a rogue shred (key destroyed, no tombstone).
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import uuid

import pytest

from attestari import Memory
from attestari.events import EpisodeIngested, FactAsserted, Scope


def _seed() -> Memory:
    mem = Memory()
    mem.add("My name is Dana. I live in Delhi.", subject_id="u1", valid_from="2019-01-01")
    mem.add("I moved to Berlin.", subject_id="u1", valid_from="2026-03-01")
    return mem


def _tamper_first_fact(mem: Memory, **changes) -> int:
    log = mem.store._log
    idx = next(i for i, e in enumerate(log) if isinstance(e, FactAsserted))
    log[idx] = dataclasses.replace(log[idx], **changes)
    return idx


# --- gap 2: every semantic field is committed ------------------------------ #

@pytest.mark.parametrize(
    "field",
    ["char_span", "confidence", "valid_to", "recorded_at"],
)
def test_deep_verify_catches_field_tamper(field: str) -> None:
    from attestari.events import utcnow

    mem = _seed()
    changes = {
        "char_span": {"char_span": (0, 4)},          # re-point provenance
        "confidence": {"confidence": 0.5},           # weaken/strengthen a fact
        "valid_to": {"valid_to": utcnow()},          # close a validity window
        "recorded_at": {"recorded_at": utcnow()},    # re-date the record
    }[field]
    idx = _tamper_first_fact(mem, **changes)
    assert mem.verify_audit().ok  # chain-only can't see content
    deep = mem.verify_audit(deep=True)
    assert not deep.ok
    assert deep.broken_at == idx + 1


def test_deep_verify_catches_scope_retag() -> None:
    from attestari.events import Scope

    mem = _seed()
    idx = _tamper_first_fact(mem, scope=Scope(subject_id="mallory"))
    deep = mem.verify_audit(deep=True)
    assert not deep.ok and deep.broken_at == idx + 1


# --- gap 3: payload re-hashed against content_hash ------------------------- #

def test_deep_verify_catches_payload_edit_keeping_content_hash() -> None:
    mem = _seed()
    log = mem.store._log
    idx = next(i for i, e in enumerate(log) if isinstance(e, EpisodeIngested))
    # Edit the raw payload but keep the stored content_hash — the digest alone
    # would still match, so this is exactly what the re-hash check must catch.
    log[idx] = dataclasses.replace(log[idx], payload="My name is Mallory.")
    deep = mem.verify_audit(deep=True)
    assert not deep.ok
    assert deep.broken_at == idx + 1


# --- gap 4: sanctioned shreds survive, rogue shreds fail -------------------- #

def _crypto_mem() -> Memory:
    pytest.importorskip("cryptography")
    from attestari.crypto import EnvelopeCipher, generate_kek
    from attestari.store import InMemoryEventStore

    cipher = EnvelopeCipher(base64.b64decode(generate_kek()))
    store = InMemoryEventStore(cipher=cipher)
    mem = Memory(store=store)
    mem.add("My name is Dana. I live in Delhi.", subject_id="u1", valid_from="2019-01-01")
    mem.add("I'm Ravi. I live in Chennai.", subject_id="u2", valid_from="2021-01-01")
    return mem


def test_deep_verify_survives_sanctioned_shred() -> None:
    mem = _crypto_mem()
    assert mem.verify_audit(deep=True).ok
    mem.forget("u1")  # tombstone + key destruction
    deep = mem.verify_audit(deep=True)
    assert deep.ok, f"deep verify must survive a sanctioned crypto-shred: {deep}"
    # And the other subject's content is still fully verified.
    assert mem.verify_audit().ok


def test_deep_verify_flags_rogue_key_deletion() -> None:
    mem = _crypto_mem()
    # Destroy u2's key with NO SubjectForgotten tombstone — an unsanctioned
    # erasure. Reads go dark, but deep verification must scream, not shrug.
    mem.store._keys.shred("u2")
    deep = mem.verify_audit(deep=True)
    assert not deep.ok
    assert deep.broken_at is not None


# --- gap 1: Postgres append-order regression -------------------------------- #

DSN = os.environ.get("ATTESTARI_DATABASE_URL")
pg = pytest.mark.skipif(not DSN, reason="set ATTESTARI_DATABASE_URL to run Postgres tests")


def _pg_reset() -> None:
    from attestari import PostgresEventStore

    store = PostgresEventStore(DSN)
    store.truncate()
    store.close()


@pg
def test_postgres_deep_verify_holds_on_interleaved_log() -> None:
    _pg_reset()
    mem = Memory.postgres(DSN)
    mem.add("Hi, I'm Alice. I live in Berlin.", subject_id="u1")
    mem.add("I work at Acme.", subject_id="u1")
    mem.add("Hi, I'm Bob. I use Rust.", subject_id="u2")
    deep = mem.verify_audit(deep=True)
    assert deep.ok, f"clean interleaved log must deep-verify: {deep}"


@pg
def test_postgres_deep_verify_catches_sql_tamper() -> None:
    _pg_reset()
    mem = Memory.postgres(DSN)
    mem.add("Hi, I'm Alice. I live in Berlin.", subject_id="u1")
    mem.add("I work at Acme.", subject_id="u1")
    mem.store._conn.execute(
        "UPDATE fact_event SET object = 'Pyongyang' WHERE op = 'asserted' AND object = 'Berlin'"
    )
    assert mem.verify_audit().ok  # ledger untouched — chain-only is fooled
    deep = mem.verify_audit(deep=True)
    assert not deep.ok and deep.broken_at is not None


@pg
def test_postgres_deep_verify_survives_shred(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("cryptography")
    from attestari.crypto import generate_kek

    monkeypatch.setenv("ATTESTARI_KEK", generate_kek())
    _pg_reset()
    mem = Memory.postgres(DSN)
    mem.add("My name is Dana. I live in Delhi.", subject_id="u1", valid_from="2019-01-01")
    mem.add("I'm Ravi. I live in Chennai.", subject_id="u2", valid_from="2021-01-01")
    assert mem.verify_audit(deep=True).ok
    mem.forget("u1")
    deep = mem.verify_audit(deep=True)
    assert deep.ok, f"deep verify must survive a sanctioned crypto-shred on Postgres: {deep}"
    _pg_reset()


@pg
def test_postgres_keyed_commitments(monkeypatch: pytest.MonkeyPatch) -> None:
    """Encrypted content is committed with keyed hashes (k1:), which deep
    verification re-derives, so an encrypted object rewritten in place under
    the subject's own key is caught."""
    pytest.importorskip("cryptography")
    from attestari.crypto import COMMIT_PREFIX, generate_kek

    monkeypatch.setenv("ATTESTARI_KEK", generate_kek())
    _pg_reset()
    mem = Memory.postgres(DSN)
    mem.add("Hi, I'm Dana. I live in Berlin.", subject_id="u1")
    mem.add("I'm Ravi. I live in Chennai.", subject_id="u2")
    conn = mem.store._conn
    episodes = conn.execute("SELECT content_hash FROM episode").fetchall()
    facts = conn.execute("SELECT object_hash FROM fact_event WHERE op = 'asserted'").fetchall()
    assert episodes and all(r["content_hash"].startswith(COMMIT_PREFIX) for r in episodes)
    assert facts and all(r["object_hash"].startswith(COMMIT_PREFIX) for r in facts)

    mem.forget("u1")
    assert mem.verify_audit(deep=True).ok

    conn.execute(
        """UPDATE fact_event SET object = %s
           WHERE op = 'asserted' AND predicate = 'lives_in'
             AND source_episode IN (SELECT episode_id FROM episode WHERE subject_id = 'u2')""",
        (mem.store._keys.encrypt_for("u2", "Pyongyang"),),
    )
    assert mem.verify_audit().ok  # ledger untouched
    assert not mem.verify_audit(deep=True).ok
    _pg_reset()


# --- altered ciphertext, on every durable tier ------------------------------ #


def _flip_last_byte(token: str) -> str:
    raw = bytearray(base64.b64decode(token))
    raw[-1] ^= 1
    return base64.b64encode(bytes(raw)).decode()


@pytest.mark.parametrize("change", [_flip_last_byte, lambda token: "not base64"])
@pytest.mark.parametrize("kind", ["episode_ingested", "fact_asserted"])
def test_sqlite_deep_verify_locates_altered_ciphertext(
    tmp_path, monkeypatch: pytest.MonkeyPatch, kind: str, change
) -> None:
    """Deep verification used to stop with a bare InvalidTag here."""
    pytest.importorskip("cryptography")
    from attestari.crypto import generate_kek

    monkeypatch.setenv("ATTESTARI_KEK", generate_kek())
    mem = Memory.local(tmp_path / "log.db")
    mem.add("I live in Berlin.", subject_id="u1")
    mem.add("I live in Rome.", subject_id="u2")
    conn = mem.store._conn
    seq, payload = conn.execute(
        "SELECT seq, payload FROM event WHERE kind = ? ORDER BY seq DESC LIMIT 1", (kind,)
    ).fetchone()
    event = json.loads(payload)
    field = "payload" if kind == "episode_ingested" else "object"
    event[field] = change(event[field])
    conn.execute("UPDATE event SET payload = ? WHERE seq = ?", (json.dumps(event), seq))

    fresh = Memory.local(tmp_path / "log.db")
    report = fresh.verify_audit(deep=True)
    assert (report.ok, report.broken_at) == (False, seq)
    # A read still refuses it, and says how to find it.
    with pytest.raises(Exception) as caught:
        fresh.timeline()
    assert "verify --deep" in " ".join(caught.value.__notes__)


@pytest.mark.skipif(not DSN, reason="set ATTESTARI_DATABASE_URL to run Postgres tests")
def test_postgres_deep_verify_locates_altered_ciphertext(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("cryptography")
    from attestari.crypto import generate_kek

    monkeypatch.setenv("ATTESTARI_KEK", generate_kek())
    _pg_reset()
    mem = Memory.postgres(DSN)
    mem.add("I live in Berlin.", subject_id="u1")
    row = mem.store._conn.execute(
        "SELECT event_seq, object FROM fact_event WHERE op = 'asserted'"
    ).fetchone()
    mem.store._conn.execute(
        "UPDATE fact_event SET object = %s WHERE event_seq = %s",
        (_flip_last_byte(row["object"]), row["event_seq"]),
    )
    report = mem.verify_audit(deep=True)
    assert (report.ok, report.broken_at) == (False, row["event_seq"])


@pytest.mark.skipif(not DSN, reason="set ATTESTARI_DATABASE_URL to run Postgres tests")
def test_postgres_is_verified_by_a_role_that_can_only_read(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    pytest.importorskip("cryptography")
    from urllib.parse import urlsplit, urlunsplit

    from attestari.cli import main
    from attestari.crypto import generate_kek

    monkeypatch.setenv("ATTESTARI_KEK", generate_kek())
    _pg_reset()
    mem = Memory.postgres(DSN)
    mem.add("I live in Berlin.", subject_id="u1")
    mem.add("I live in Rome.", subject_id="u2")
    mem.forget("u1")
    # Leave the search tables behind the log, as an add() that fails while
    # extracting does: opening the ledger normally would bring them up to date.
    mem.store.append(
        EpisodeIngested(str(uuid.uuid4()), hashlib.sha256(b"x").hexdigest(), "x", Scope())
    )
    conn, role = mem.store._conn, f"auditor_{uuid.uuid4().hex[:8]}"
    schema = conn.execute("SELECT current_schema() AS s").fetchone()["s"]
    conn.execute(f"CREATE ROLE {role} LOGIN PASSWORD 'auditor'")
    try:
        conn.execute(f'GRANT SELECT ON ALL TABLES IN SCHEMA "{schema}" TO {role}')
        parts = urlsplit(DSN)
        host = parts.netloc.rpartition("@")[2]
        monkeypatch.setenv(
            "ATTESTARI_DATABASE_URL",
            urlunsplit(parts._replace(netloc=f"{role}:auditor@{host}")),
        )
        assert main(["verify", "--deep", "--user", "u1"]) == 0
        monkeypatch.delenv("ATTESTARI_KEK")
        assert main(["verify", "--user", "u1"]) == 0
        assert main(["verify", "--deep"]) == 2
        assert "BROKEN" not in capsys.readouterr().out
    finally:
        conn.execute(f"DROP OWNED BY {role}")
        conn.execute(f"DROP ROLE {role}")
