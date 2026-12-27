"""Setting, losing or mistyping ATTESTARI_KEK never costs a ledger.

The README starts without a KEK and turns encryption on later, so a ledger can
hold messages from before it was set. A process can also be started without the
KEK, or with the wrong one.
"""

from __future__ import annotations

import base64
import os
from collections.abc import Callable
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from attestari import (  # noqa: E402
    EncryptionKeyError,
    EnvelopeCipher,
    HashEmbedder,
    InMemoryEventStore,
    Memory,
    NullCipher,
    cipher_from_env,
    generate_kek,
    verify_certificate,
)

DSN = os.environ.get("ATTESTARI_DATABASE_URL")
KEK = generate_kek()

Open = Callable[[str | None], Memory]


def _cipher(kek: str | None) -> NullCipher | EnvelopeCipher:
    return EnvelopeCipher(base64.b64decode(kek)) if kek else NullCipher()


@pytest.fixture(
    params=[
        "sqlite",
        pytest.param(
            "postgres",
            marks=pytest.mark.skipif(
                not DSN, reason="set ATTESTARI_DATABASE_URL to run Postgres tests"
            ),
        ),
    ]
)
def reopen(request: pytest.FixtureRequest, tmp_path: Path) -> Open:
    """`reopen(kek)` opens the same ledger the way a new process would."""
    from attestari import PostgresEventStore, PostgresProjectionBackend, SQLiteEventStore

    if request.param == "sqlite":
        return lambda kek: Memory(store=SQLiteEventStore(tmp_path / "log.db", _cipher(kek)))

    PostgresEventStore(DSN, NullCipher()).truncate()

    def open_postgres(kek: str | None) -> Memory:
        store, embedder = PostgresEventStore(DSN, _cipher(kek)), HashEmbedder()
        backend = PostgresProjectionBackend(store, embedder)
        return Memory(store=store, embedder=embedder, backend=backend)

    return open_postgres


def _cities(mem: Memory, subject_id: str) -> list[str]:
    return [
        e.object for e in mem.timeline(subject_id=subject_id) if e.predicate == "lives_in"
    ]


# --- a KEK set on a ledger that began without one -------------------------- #


def test_memories_from_before_the_kek_stay_readable(reopen: Open) -> None:
    reopen(None).add("I live in Berlin.", subject_id="alice", source_ref="msg-1")
    reopen(None).add("I live in Rome.", subject_id="bob")

    mem = reopen(KEK)
    assert _cities(mem, "alice") == ["Berlin"]
    assert mem.answer("where do they live", subject_id="bob") == "Rome"

    # New content is encrypted, and supersedes the old as it always did.
    mem.add("I moved to Oslo.", subject_id="alice")
    for engine in (mem, reopen(KEK)):
        assert _cities(engine, "alice") == ["Berlin", "Oslo"]
        assert engine.answer("where do they live", subject_id="alice") == "Oslo"
        old = engine.timeline(subject_id="alice")[0]
        assert engine.get_provenance(old.fact_id).source_ref == "msg-1"
        assert engine.verify_audit(deep=True).ok
    at_rest = mem.store.at_rest({"alice", "bob", "nobody"})
    assert (at_rest["alice"].clear, at_rest["alice"].sealed, at_rest["alice"].key) == (1, 1, True)
    assert (at_rest["bob"].clear, at_rest["bob"].sealed, at_rest["bob"].key) == (1, 0, False)
    assert (at_rest["nobody"].clear, at_rest["nobody"].sealed) == (0, 0)


def test_erasing_plain_text_is_not_certified_as_a_shred(reopen: Open) -> None:
    reopen(None).add("I live in Berlin.", subject_id="alice")
    mem = reopen(KEK)
    mem.add("I work at Acme.", subject_id="alice")
    mem.add("I live in Rome.", subject_id="bob")

    # Alice's first message is still plain text in the log, so her certificate
    # is unsigned. All of bob's were encrypted, so his is a proof.
    alice, bob = mem.forget("alice"), mem.forget("bob")
    assert alice.signature is None
    assert verify_certificate(bob, KEK)

    engine = reopen(KEK)
    assert engine.timeline() == []
    assert engine.verify_audit(deep=True).ok


# --- the KEK missing, or the wrong one ------------------------------------- #


def test_an_encrypted_ledger_refuses_plain_text_writes(reopen: Open) -> None:
    reopen(KEK).add("I live in Berlin.", subject_id="alice")

    with pytest.warns(RuntimeWarning, match="ATTESTARI_KEK is not set"):
        keyless = reopen(None)
    entries = keyless.verify_audit().entries
    for subject_id in ("alice", "bob", None):
        with pytest.raises(EncryptionKeyError, match="Nothing was written"):
            keyless.add("I live in Rome.", subject_id=subject_id)
    assert keyless.verify_audit().entries == entries

    mem = reopen(KEK)
    assert _cities(mem, "alice") == ["Berlin"]
    assert mem.answer("where do they live", subject_id="alice") == "Berlin"


def test_the_wrong_kek_writes_nothing(reopen: Open) -> None:
    reopen(KEK).add("I live in Berlin.", subject_id="alice")

    wrong = reopen(generate_kek())
    entries = wrong.verify_audit().entries
    for subject_id in ("alice", "bob"):
        with pytest.raises(EncryptionKeyError, match="doesn't open with the current"):
            wrong.add("I live in Rome.", subject_id=subject_id)
    assert wrong.verify_audit().entries == entries
    assert _cities(reopen(KEK), "alice") == ["Berlin"]


def test_a_subject_can_be_erased_without_the_kek(reopen: Open) -> None:
    """Destroying a key doesn't need the KEK. Only the signature does."""
    reopen(KEK).add("I live in Berlin.", subject_id="alice")
    with pytest.warns(RuntimeWarning):
        cert = reopen(None).forget("alice")
    assert cert.signature is None
    mem = reopen(KEK)
    assert mem.timeline() == []
    assert mem.store.at_rest({"alice"})["alice"].key is False
    assert mem.verify_audit(deep=True).ok


@pytest.mark.parametrize("kek", ["not-base64!", "abcd", " "])
def test_a_malformed_kek_says_how_to_make_one(kek: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ATTESTARI_KEK", kek)
    with pytest.raises(EncryptionKeyError, match="generate_kek"):
        cipher_from_env()


def test_in_memory_store_reports_what_is_at_rest() -> None:
    mem = Memory(store=InMemoryEventStore(_cipher(KEK)))
    mem.add("I live in Berlin.", subject_id="alice")
    assert mem.store.key_missing() is False
    before = mem.store.at_rest({"alice"})["alice"]
    assert (before.sealed, before.clear, before.key) == (1, 0, True)
    mem.forget("alice")
    after = mem.store.at_rest({"alice"})["alice"]
    assert (after.sealed, after.clear, after.key) == (1, 0, False)
