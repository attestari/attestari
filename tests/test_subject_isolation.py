"""One data subject's facts never close, or stand in for, another's.

Claude extracts facts about third parties ("Acme", "Jane Doe"), so two people's
messages can produce facts about the same entity. Each person's facts are still
their own: they are superseded only by that person's later messages, and erased
only with that person.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from attestari import ExtractedFact, Memory

DSN = os.environ.get("ATTESTARI_DATABASE_URL")

TIERS = [
    "memory",
    "sqlite",
    pytest.param(
        "postgres",
        marks=pytest.mark.skipif(
            not DSN, reason="set ATTESTARI_DATABASE_URL to run Postgres tests"
        ),
    ),
]


class TripleExtractor:
    """Reads "subject|predicate|object", standing in for Claude's free-form triples."""

    def extract(self, text: str, scope: object) -> list[ExtractedFact]:
        return [ExtractedFact(*text.split("|"))]


@pytest.fixture(params=TIERS)
def mem(request: pytest.FixtureRequest, tmp_path: Path) -> Memory:
    if request.param == "memory":
        return Memory(extractor=TripleExtractor())
    if request.param == "sqlite":
        return Memory.local(tmp_path / "log.db", extractor=TripleExtractor())
    from attestari import PostgresEventStore

    PostgresEventStore(DSN).truncate()
    return Memory.postgres(DSN, extractor=TripleExtractor())


def _live(mem: Memory, subject_id: str | None) -> list[str]:
    return [e.object for e in mem.timeline() if e.subject_id == subject_id and e.alive]


def _found(mem: Memory, subject_id: str) -> list[str]:
    return [r.edge.object for r in mem.search("Acme", subject_id=subject_id)]


def test_a_different_value_from_someone_else_does_not_supersede(mem: Memory) -> None:
    mem.add("Acme|ceo_is|Ann", subject_id="a")
    mem.add("Acme|ceo_is|Bob", subject_id="b")

    assert _found(mem, "a") == ["Ann"]
    assert _found(mem, "b") == ["Bob"]

    # The same person's later message still supersedes their own value.
    mem.add("Acme|ceo_is|Cy", subject_id="a")
    assert _live(mem, "a") == ["Cy"]
    assert _live(mem, "b") == ["Bob"]


def test_the_same_fact_from_two_people_is_stored_for_both(mem: Memory) -> None:
    assert mem.add("Acme|based_in|Pune", subject_id="a")
    assert mem.add("Acme|based_in|Pune", subject_id="b")
    assert mem.add("Acme|based_in|Pune", subject_id="b") == []  # b's own repeat is a duplicate

    mem.forget("a")
    assert _found(mem, "a") == []
    assert _found(mem, "b") == ["Pune"]


def test_facts_with_no_subject_id_are_a_scope_of_their_own(mem: Memory) -> None:
    mem.add("Acme|ceo_is|Ann")
    mem.add("Acme|ceo_is|Bob", subject_id="b")
    assert _live(mem, None) == ["Ann"]
    mem.add("Acme|ceo_is|Cy")
    assert _live(mem, None) == ["Cy"]
    assert _live(mem, "b") == ["Bob"]


def test_conflicts_are_found_within_one_subject_id(mem: Memory) -> None:
    mem.add("Acme|ceo_is|Ann", subject_id="a")
    mem.add("Acme|ceo_is|Bob", subject_id="b")
    assert mem.conflicts() == []

    mem.add("Acme|ceo_is|Cy", subject_id="a")
    (group,) = mem.conflicts()
    assert group["subject_id"] == "a"
    assert [v["object"] for v in group["values"]] == ["Ann", "Cy"]
