"""SQLiteEventStore — the durable, zero-infrastructure adapter.

The middle rung of the storage ladder: `Memory()` (in-memory, ephemeral) →
**`Memory.local()` (this: one SQLite file, survives restarts, stdlib only)** →
`Memory.postgres()` (concurrent production service with SQL hybrid retrieval).
Built for the one-process case — a personal agent, an MCP server spawned by
Claude Desktop, a prototype that must not lose memory on restart.

Implements the same `EventStore` protocol as the other adapters and inherits
the guarantees from the same shared components — `audit.next_entry` extends the
chain, `crypto.KeyManager` owns the DEK lifecycle — so the moat properties
(tamper-evident history, crypto-shred deletion, deep verification) hold here by
construction, not reimplementation.

Storage model: each event is one row, serialized to JSON (PII fields already
encrypted when a cipher is on), with `seq` = its audit entry's seq — one total
append order, so deep verification aligns entries to events exactly. Appends
are atomic (event row + audit row in one `BEGIN IMMEDIATE` transaction) and
serialized across threads and processes, so the chain can never fork. WAL
journaling with `synchronous=FULL` makes a committed append survive a crash.

Concurrency contract: safe across threads in one process and across processes
on one machine (file locking); it is **not** a multi-writer server — that's
what `Memory.postgres()` is for.
"""

from __future__ import annotations

import dataclasses
import json
import os
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from .audit import GENESIS, AuditEntry, next_entry
from .crypto import AtRest, EnvelopeCipher, KeyManager, NullCipher, cipher_from_env
from .events import (
    EntityMerged,
    EntityUnmerged,
    EpisodeIngested,
    Event,
    FactAsserted,
    FactInvalidated,
    Scope,
    SubjectForgotten,
)
from .store import LOG_START, ForgottenSubjectError, LogPosition, content_subject

DEFAULT_PATH = "~/.attestari/attestari.db"

_EVENT_TYPES: dict[str, type] = {
    "episode_ingested": EpisodeIngested,
    "fact_asserted": FactAsserted,
    "fact_invalidated": FactInvalidated,
    "entity_merged": EntityMerged,
    "entity_unmerged": EntityUnmerged,
    "subject_forgotten": SubjectForgotten,
}

_DT_FIELDS = ("ingested_at", "valid_from", "valid_to", "recorded_at")


def _encode(event: Event) -> str:
    """Event -> JSON. Datetimes as isoformat (µs + offset preserved, so audit
    digests re-derive byte-identically after a round-trip); everything else is
    JSON-native. `dataclasses.asdict` folds the nested Scope to a dict."""
    d = dataclasses.asdict(event)
    for k in _DT_FIELDS:
        if d.get(k) is not None:
            d[k] = d[k].isoformat()
    return json.dumps(d, ensure_ascii=False)


def _decode(kind: str, payload: str) -> Event:
    """JSON -> the exact original event (tuple spans, Scope, aware/naive
    datetimes all restored faithfully)."""
    cls = _EVENT_TYPES[kind]
    d = json.loads(payload)
    for k in _DT_FIELDS:
        if d.get(k) is not None:
            d[k] = datetime.fromisoformat(d[k])
    if d.get("char_span") is not None:
        d["char_span"] = tuple(d["char_span"])
    if d.get("scope") is not None:
        d["scope"] = Scope(**d["scope"])
    return cls(**d)


class _SQLiteKeyring:
    """Keyring adapter over the `keyring` table (wrapped DEKs at rest)."""

    def __init__(self, conn: sqlite3.Connection, lock: threading.RLock) -> None:
        self._conn = conn
        self._lock = lock

    def get(self, subject_id: str) -> bytes | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT wrapped_dek FROM keyring WHERE subject_id = ?", (subject_id,)
            ).fetchone()
        return bytes(row["wrapped_dek"]) if row is not None else None

    def put(self, subject_id: str, wrapped_dek: bytes) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO keyring (subject_id, wrapped_dek) VALUES (?, ?)",
                (subject_id, wrapped_dek),
            )

    def delete(self, subject_id: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM keyring WHERE subject_id = ?", (subject_id,))

    def all(self) -> dict[str, bytes]:
        with self._lock:
            rows = self._conn.execute("SELECT subject_id, wrapped_dek FROM keyring").fetchall()
        return {r["subject_id"]: bytes(r["wrapped_dek"]) for r in rows}


def _connect_read_only(path: Path) -> sqlite3.Connection:
    if not path.is_file():
        raise FileNotFoundError(f"no ledger at {path}")

    def connect(mode: str) -> sqlite3.Connection:
        conn = sqlite3.connect(
            f"{path.resolve().as_uri()}?{mode}",
            uri=True,
            check_same_thread=False,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("SELECT count(*) FROM audit_entry").fetchone()
        return conn

    try:
        return connect("mode=ro")
    except sqlite3.OperationalError:
        # A copy in a folder we can't write to: SQLite can't create the index
        # file it reads a write-ahead log through. With no log beside the copy
        # there is nothing to index, and the file can be read as it stands.
        wal = path.with_name(path.name + "-wal")
        if wal.exists() and wal.stat().st_size:
            raise
        return connect("immutable=1")


class SQLiteEventStore:
    """Durable, totally-ordered event log in a single local SQLite file."""

    def __init__(
        self,
        path: str | os.PathLike | None = None,
        cipher: NullCipher | EnvelopeCipher | None = None,
        *,
        read_only: bool = False,
    ) -> None:
        """Open the ledger at `path`, creating it if it isn't there.

        `read_only=True` is for checking a ledger without touching it: the file
        must exist, and neither it nor its permissions change."""
        p = Path(path if path is not None else DEFAULT_PATH).expanduser()
        self._lock = threading.RLock()
        self._write_depth = 0  # see write_lock
        self._scrub_due = False  # see _scrub_wal
        if read_only:
            self.path = p
            self._conn = _connect_read_only(p)
            self._attach_keys(cipher)
            return
        if str(p) != ":memory:":
            existed = p.exists()
            p.parent.mkdir(parents=True, exist_ok=True)
            self._restrict(p.parent, 0o700)
            if not existed:
                p.touch()
            # The file can hold plaintext (NullCipher) or wrapped DEKs — either
            # way it's private data: owner-only, best effort (no-op on Windows).
            self._restrict(p, 0o600)
        self.path = p
        # isolation_level=None -> autocommit; transactions are explicit (BEGIN
        # IMMEDIATE), so an append is exactly one atomic unit. The RLock
        # serialises threads in this process; BEGIN IMMEDIATE + busy_timeout
        # serialise other processes on the same file.
        self._conn = sqlite3.connect(str(p), check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")  # a committed append survives a crash
        self._conn.execute("PRAGMA busy_timeout=5000")
        # A deleted row's bytes otherwise stay in the file until something
        # overwrites them, and a shredded key must not (see _scrub_wal).
        self._conn.execute("PRAGMA secure_delete=ON")
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS event (
                seq     INTEGER PRIMARY KEY,  -- = audit_entry.seq (global append order)
                kind    TEXT NOT NULL,
                payload TEXT NOT NULL         -- JSON event (PII already encrypted at rest)
            );
            -- Finds the tombstones a write checks for (see append).
            CREATE INDEX IF NOT EXISTS event_kind_idx ON event (kind);
            CREATE TABLE IF NOT EXISTS audit_entry (
                seq          INTEGER PRIMARY KEY,
                kind         TEXT NOT NULL,
                ref          TEXT NOT NULL,
                payload_hash TEXT NOT NULL,
                prev_hash    TEXT NOT NULL,
                entry_hash   TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS keyring (
                subject_id  TEXT PRIMARY KEY,
                wrapped_dek BLOB NOT NULL
            );
            """
        )
        self._attach_keys(cipher)

    def _attach_keys(self, cipher: NullCipher | EnvelopeCipher | None) -> None:
        # Encryption is opt-in: EnvelopeCipher when ATTESTARI_KEK is set, else NullCipher.
        self.cipher = cipher or cipher_from_env()
        self._keys = KeyManager(self.cipher, _SQLiteKeyring(self._conn, self._lock))
        self._keys.warn_if_key_missing()

    @staticmethod
    def _restrict(p: Path, mode: int) -> None:
        try:
            p.chmod(mode)
        except OSError:  # pragma: no cover - platform-dependent (e.g. some Windows FS)
            pass

    # --- crypto-shred key management ------------------------------------ #

    def shred_subject(self, subject_id: str) -> None:
        """Destroy the subject's DEK — their ciphertext becomes unrecoverable.
        No copy of the wrapped key is left in the database file or its WAL."""
        with self.write_lock():
            self._keys.shred(subject_id)
            self._scrub_due = True

    def _scrub_wal(self) -> None:
        """Empty the write-ahead log once a shred has committed. Its older pages
        still hold the key, and so does the main file until they are copied
        back. If another connection is mid-read this can't finish; it is tried
        again after the next write, and on close."""
        busy = self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]
        self._scrub_due = bool(busy)

    def commit_keys(self) -> dict[str, bytes]:
        """Commitment keys of the subjects whose DEK is intact (deep verify)."""
        return self._keys.commit_keys()

    def key_missing(self) -> bool:
        """Is this ledger encrypted, and opened without its KEK?"""
        return self._keys.key_missing()

    def at_rest(self, subject_ids: set[str]) -> dict[str, AtRest]:
        """How each subject's messages are stored: sealed or in the clear, and
        whether their data key remains (see `AtRest`)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT kind, payload FROM event WHERE kind = 'episode_ingested'"
            ).fetchall()
            return self._keys.at_rest(
                subject_ids, (_decode(r["kind"], r["payload"]) for r in rows)
            )

    def erased_refs(self) -> set[str]:
        """Ids of episodes/facts erased by a `forget()` (see `KeyManager`)."""
        return self._keys.erased_refs(self._raw_events())

    # --- write path ----------------------------------------------------- #

    @contextmanager
    def write_lock(self) -> Iterator[None]:
        """Hold the log for a block of appends: one BEGIN IMMEDIATE transaction,
        so they commit together and no other connection (thread or process)
        appends in between. Re-entrant: the outermost block owns the
        transaction."""
        with self._lock:
            if self._write_depth:
                self._write_depth += 1
                try:
                    yield
                finally:
                    self._write_depth -= 1
                return
            self._conn.execute("BEGIN IMMEDIATE")
            self._write_depth = 1
            try:
                yield
            except BaseException:
                self._conn.execute("ROLLBACK")
                self._scrub_due = False
                raise
            else:
                self._conn.execute("COMMIT")
            finally:
                self._write_depth = 0
            if self._scrub_due:
                self._scrub_wal()

    def _is_forgotten(self, subject_id: str) -> bool:
        # instr() narrows the tombstones to those containing the id as _encode
        # writes it, without needing SQLite's optional JSON functions; parsing
        # confirms the match is the subject_id field.
        rows = self._conn.execute(
            "SELECT payload FROM event WHERE kind = 'subject_forgotten' AND instr(payload, ?) > 0",
            (json.dumps(subject_id, ensure_ascii=False),),
        ).fetchall()
        return any(json.loads(r["payload"])["subject_id"] == subject_id for r in rows)

    def append(self, event: Event) -> None:
        with self.write_lock():
            # Checked inside the transaction, so a forget() from another
            # connection lands before this write or refuses it.
            sid = content_subject(event)
            if sid is not None and self._is_forgotten(sid):
                raise ForgottenSubjectError(sid)
            # Seal inside the transaction so a freshly-minted DEK commits
            # atomically with the event it protects (KeyManager.seal).
            committed, stored = self._keys.seal(event)

            head = self._head()
            # Chain extension from the shared helper (digest of the committed
            # event); seq stamps the event row too, so events() reads back in
            # exactly the chained order.
            entry = next_entry(head.entry_hash, head.seq + 1, committed)
            self._conn.execute(
                "INSERT INTO event (seq, kind, payload) VALUES (?, ?, ?)",
                (entry.seq, event.op, _encode(stored)),
            )
            self._conn.execute(
                """INSERT INTO audit_entry
                       (seq, kind, ref, payload_hash, prev_hash, entry_hash)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (entry.seq, entry.kind, entry.ref, entry.payload_hash,
                 entry.prev_hash, entry.entry_hash),
            )

    # --- read path ------------------------------------------------------ #

    def _raw_events(self) -> list[Event]:
        """All stored events in append order, WITHOUT decryption or skipping
        (PII fields may be ciphertext). Internal: erased_refs scans this."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT kind, payload FROM event ORDER BY seq"
            ).fetchall()
        return [_decode(r["kind"], r["payload"]) for r in rows]

    def events(self) -> list[Event]:
        return self._keys.open(self._raw_events())

    def audit_events(self) -> list[Event]:
        """`events()` for deep verification: altered content is returned as
        stored, so the check can report where it is instead of failing to read."""
        return self._keys.open(self._raw_events(), audit=True)

    def changes_since(self, position: LogPosition) -> tuple[LogPosition, list[Event]] | None:
        with self._lock:
            # One read transaction (unless a write's is open), so the chain
            # check, the head and the events come from one snapshot.
            own = not self._conn.in_transaction
            if own:
                self._conn.execute("BEGIN")
            try:
                if position.seq == 0:
                    on_chain = position.entry_hash == GENESIS
                else:
                    row = self._conn.execute(
                        "SELECT entry_hash FROM audit_entry WHERE seq = ?", (position.seq,)
                    ).fetchone()
                    on_chain = row is not None and row["entry_hash"] == position.entry_hash
                if not on_chain:
                    return None
                head = self._head()
                rows = self._conn.execute(
                    "SELECT kind, payload FROM event WHERE seq > ? ORDER BY seq", (position.seq,)
                ).fetchall()
                return head, self._keys.open([_decode(r["kind"], r["payload"]) for r in rows])
            finally:
                if own:
                    self._conn.execute("COMMIT")

    def _head(self) -> LogPosition:
        row = self._conn.execute(
            "SELECT seq, entry_hash FROM audit_entry ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return LogPosition(row["seq"], row["entry_hash"]) if row else LOG_START

    def audit_entries(self) -> list[AuditEntry]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM audit_entry ORDER BY seq").fetchall()
        return [
            AuditEntry(
                seq=r["seq"],
                kind=r["kind"],
                ref=r["ref"],
                payload_hash=r["payload_hash"],
                prev_hash=r["prev_hash"],
                entry_hash=r["entry_hash"],
            )
            for r in rows
        ]

    # --- helpers -------------------------------------------------------- #

    def close(self) -> None:
        with self._lock:
            if self._scrub_due:
                self._scrub_wal()
            self._conn.close()

    def __len__(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT count(*) AS n FROM event").fetchone()["n"]
