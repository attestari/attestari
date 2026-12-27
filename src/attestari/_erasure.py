"""How complete is an erasure, re-checked against the ledger as it is now?

Shared by the evidence bundle and `attestari verify --user`, so the two can't
disagree about what counts as erased.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ErasureCheck:
    """What remains of a subject with a forget on record.

    `method` is how they were erased: "cryptographic" (their messages are
    ciphertext and the key is gone), "logical" (dropped from every read, but
    messages recorded without a KEK are still plain text in the log), "empty"
    (nothing was ever recorded for them), or None for a custom store that
    can't say."""

    live_facts: int
    method: str | None
    key_destroyed: bool | None
    messages_in_clear: int | None

    @property
    def complete(self) -> bool:
        return not self.live_facts and self.key_destroyed is not False

    def describe(self) -> str:
        if self.live_facts:
            return f"INCOMPLETE — {self.live_facts} live fact(s)"
        if self.key_destroyed is False:
            return "INCOMPLETE — the subject's data key is still in the keyring"
        if self.method == "cryptographic":
            return "erased — no live data, key destroyed"
        if self.method == "logical":
            return (
                f"erased — no live data; logical only: {self.messages_in_clear} message(s) "
                "still in the log as plain text"
            )
        if self.method == "empty":
            return "erased — no live data; nothing had been recorded"
        return "erased — no live data"


def check_erasures(memory, subject_ids: Iterable[str]) -> dict[str, ErasureCheck]:
    """An `ErasureCheck` for each subject. Needs no KEK."""
    ids = set(subject_ids)
    if not ids:
        return {}
    live = dict.fromkeys(ids, 0)
    for edge in memory.timeline():
        if edge.subject_id in live:
            live[edge.subject_id] += 1

    at_rest_fn = getattr(memory.store, "at_rest", None)
    at_rest = at_rest_fn(ids) if callable(at_rest_fn) else {}
    out: dict[str, ErasureCheck] = {}
    for sid in ids:
        kept = at_rest.get(sid)
        if kept is None:
            out[sid] = ErasureCheck(live[sid], None, None, None)
            continue
        method = "logical" if kept.clear else "cryptographic" if kept.sealed else "empty"
        out[sid] = ErasureCheck(live[sid], method, not kept.key, kept.clear)
    return out
