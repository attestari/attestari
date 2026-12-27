"""Tests for the `attestari verify` CLI.

Run with `python -m pytest -q` (pyproject sets pythonpath=src). The command is
driven through `main(..., memory=...)` so the tests never touch a real on-disk
ledger.
"""

from __future__ import annotations

import sqlite3
import stat
from pathlib import Path

import pytest

from attestari import Memory, SQLiteEventStore, generate_kek
from attestari.cli import main

KEK = generate_kek()


def _seed() -> Memory:
    mem = Memory()
    mem.add("Hi, I'm Dana. I live in Delhi.", subject_id="u1", valid_from="2020-01-01")
    mem.add("I'm Ravi and I live in Chennai.", subject_id="u2", valid_from="2021-01-01")
    return mem


def test_verify_chain_ok(capsys) -> None:
    rc = main(["verify"], memory=_seed())
    out = capsys.readouterr().out
    assert rc == 0
    assert "ok=True" in out


def test_verify_user_erased_passes_and_untouched_fails(capsys) -> None:
    mem = _seed()
    mem.forget("u1")

    # A forgotten subject with no live data left -> verified erased, exit 0.
    rc = main(["verify", "--user", "u1"], memory=mem)
    out = capsys.readouterr().out
    assert rc == 0
    assert "erased" in out

    # A subject never forgotten -> not erased, exit 1 (a real audit mismatch).
    rc2 = main(["verify", "--user", "u2"], memory=mem)
    out2 = capsys.readouterr().out
    assert rc2 == 1
    assert "NOT erased" in out2


def test_verify_no_subcommand_prints_help(capsys) -> None:
    rc = main([], memory=_seed())
    assert rc == 2


# --- finding, and not disturbing, the ledger -------------------------------- #


@pytest.fixture
def ledger(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An encrypted ledger where the server would keep it, seen by someone
    who has the file but not the KEK."""
    pytest.importorskip("cryptography")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("ATTESTARI_DATABASE_URL", raising=False)
    path = tmp_path / "ledger" / "agent.db"
    monkeypatch.setenv("ATTESTARI_KEK", KEK)
    mem = Memory.local(path)
    mem.add("Hi, I'm Dana. I live in Delhi.", subject_id="u1")
    mem.add("I'm Ravi and I live in Chennai.", subject_id="u2")
    mem.store.close()
    monkeypatch.delenv("ATTESTARI_KEK")
    monkeypatch.setenv("ATTESTARI_SQLITE_PATH", str(path))
    return path


def test_verify_checks_the_ledger_the_server_uses(ledger: Path, capsys) -> None:
    assert main(["verify"]) == 0
    assert "6 entries" in capsys.readouterr().out


def test_a_missing_ledger_is_an_error_not_a_pass(ledger, tmp_path, monkeypatch, capsys) -> None:
    for path in (tmp_path / "typo.db", None):  # None: the default location, also empty
        monkeypatch.setenv("ATTESTARI_SQLITE_PATH", str(path or ""))
        assert main(["verify"]) == 2
        assert main(["evidence", "--out", str(tmp_path / "out")]) == 2
    assert "no ledger at" in capsys.readouterr().err
    assert not (tmp_path / "typo.db").exists()
    assert not (tmp_path / "home").exists()
    assert not (tmp_path / "out").exists()


def test_deep_without_the_kek_asks_for_it(ledger: Path, monkeypatch, capsys) -> None:
    """It used to answer BROKEN at seq 1: a false alarm on an intact ledger."""
    assert main(["verify", "--deep"]) == 2
    out = capsys.readouterr()
    assert "BROKEN" not in out.out and "ATTESTARI_KEK" in out.err

    monkeypatch.setenv("ATTESTARI_KEK", KEK)
    assert main(["verify", "--deep"]) == 0
    monkeypatch.setenv("ATTESTARI_KEK", generate_kek())
    assert main(["verify", "--deep"]) == 2


def test_deep_needs_no_kek_once_everything_is_erased(ledger: Path, monkeypatch) -> None:
    monkeypatch.setenv("ATTESTARI_KEK", KEK)
    mem = Memory.local(ledger)
    mem.forget("u1")
    mem.forget("u2")
    mem.store.close()
    assert main(["verify", "--deep"]) == 0
    monkeypatch.delenv("ATTESTARI_KEK")
    assert main(["verify", "--deep", "--user", "u1"]) == 0


def test_a_read_only_copy_is_checked_and_left_alone(ledger: Path) -> None:
    before = ledger.read_bytes()
    ledger.chmod(0o400)
    ledger.parent.chmod(0o500)
    try:
        assert main(["verify", "--user", "u1"]) == 1  # not erased, and it says so
        assert main(["verify"]) == 0
        assert stat.S_IMODE(ledger.stat().st_mode) == 0o400
        assert [p.name for p in ledger.parent.iterdir()] == [ledger.name]
    finally:
        ledger.parent.chmod(0o700)
    assert ledger.read_bytes() == before


def test_a_read_only_store_refuses_writes(ledger: Path, monkeypatch) -> None:
    monkeypatch.setenv("ATTESTARI_KEK", KEK)
    mem = Memory(store=SQLiteEventStore(ledger, read_only=True))
    assert len(mem.timeline(subject_id="u1")) == 2
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        mem.add("I live in Pune.", subject_id="u1")


# --- a head hash recorded earlier ------------------------------------------- #


def test_a_recorded_head_is_found_after_the_ledger_grows(capsys) -> None:
    mem = _seed()
    recorded = mem.verify_audit().head
    mem.add("I moved to Pune.", subject_id="u1")

    assert main(["verify", "--head", recorded], memory=mem) == 0
    assert f"head {mem.verify_audit().head}" in capsys.readouterr().out  # in full, to record
    assert main(["verify", "--head", recorded[:12] + "…"], memory=mem) == 0


def test_a_rewritten_history_does_not_hold_the_recorded_head(capsys) -> None:
    recorded = _seed().verify_audit().head
    rewritten = _seed()  # internally consistent, so the chain check alone passes
    assert main(["verify"], memory=rewritten) == 0
    assert main(["verify", "--head", recorded], memory=rewritten) == 1
    assert "NOT on the chain" in capsys.readouterr().out
    assert main(["verify", "--head", "abc"], memory=rewritten) == 1
