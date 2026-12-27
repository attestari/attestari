"""Memory — the public facade (the Python SDK surface).

Writes events to an `EventStore`; delegates reading (project/search) and
post-write maintenance to a `ProjectionBackend`. The default backend folds the
log in memory; `Memory.postgres(...)` wires the durable Postgres store together
with the materialised-projection backend (pgvector + full-text retrieval).
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import os
import threading
import uuid
from datetime import datetime, timezone
from typing import Any

from .audit import AuditReport, verify, verify_entries
from .backend import InMemoryProjectionBackend, ProjectionBackend
from .crypto import EncryptionKeyError, EnvelopeCipher, NullCipher, sign_certificate
from .embed import Embedder, HashEmbedder
from .events import (
    EntityMerged,
    EntityUnmerged,
    EpisodeIngested,
    FactAsserted,
    FactInvalidated,
    Scope,
    SubjectForgotten,
    utcnow,
)
from .extract import DeterministicExtractor, Extractor
from .predicates import PredicateRegistry, default_registry
from .projection import Edge, Projection
from .resolver import EntityResolver, LexicalEntityResolver, ResolutionResult
from .records import DeletionCertificate, Provenance
from .retrieve import SearchResult
from .store import EventStore, InMemoryEventStore


def _coerce_dt(value: datetime | str | None) -> datetime | None:
    if value is None:
        return None
    dt = datetime.fromisoformat(value) if isinstance(value, str) else value
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _check_subject_id(subject_id: object) -> None:
    # An empty id has no key of its own, so its content would be stored in the
    # clear and its erasure certified all the same.
    if not isinstance(subject_id, str) or not subject_id:
        raise ValueError(f"subject_id must be a non-empty string, got {subject_id!r}")


class ManifestChanged(Exception):
    """`forget(expected_manifest=...)` refused: the subject's records are no
    longer the ones that were previewed, so nothing was erased. `preview` is
    the current dry-run certificate, for reviewing the new blast radius."""

    def __init__(self, preview: DeletionCertificate) -> None:
        super().__init__(
            f"records for subject {preview.subject_id!r} don't match the expected "
            "manifest; nothing was erased"
        )
        self.preview = preview


class Memory:
    def __init__(
        self,
        store: EventStore | None = None,
        extractor: Extractor | None = None,
        embedder: Embedder | None = None,
        backend: ProjectionBackend | None = None,
        predicates: PredicateRegistry | None = None,
        resolver: EntityResolver | None = None,
    ) -> None:
        # NB: `store or ...` would discard a freshly-passed empty store, since
        # InMemoryEventStore defines __len__ (an empty store is falsy). Check None.
        self.store: EventStore = store if store is not None else InMemoryEventStore()
        self.extractor: Extractor = extractor or DeterministicExtractor()
        self.embedder: Embedder = embedder or HashEmbedder()
        self.backend: ProjectionBackend = backend or InMemoryProjectionBackend(
            self.store, self.embedder
        )
        self.predicates: PredicateRegistry = predicates or default_registry()
        self.resolver: EntityResolver = resolver or LexicalEntityResolver(self.embedder)
        # Used only when the store has no write_lock() of its own (see _write_lock).
        self._local_write_lock = threading.RLock()

    @classmethod
    def local(
        cls,
        path: "str | os.PathLike | None" = None,
        *,
        extractor: Extractor | None = None,
        embedder: Embedder | None = None,
        predicates: PredicateRegistry | None = None,
        resolver: EntityResolver | None = None,
        cipher: NullCipher | EnvelopeCipher | None = None,
    ) -> "Memory":
        """Durable engine with **zero infrastructure**: events in one local
        SQLite file (default `~/.attestari/attestari.db`), stdlib only — no server,
        no container. Memory survives restarts; all guarantees (audit chain,
        crypto-shred with `ATTESTARI_KEK`, deep verification) hold. One process at
        a time — for a concurrent production service use `Memory.postgres()`.

        `cipher` encrypts this ledger under a KEK of its own instead of
        `ATTESTARI_KEK`: pass `EnvelopeCipher(kek)` with the raw key bytes."""
        from .store_sqlite import SQLiteEventStore

        return cls(
            store=SQLiteEventStore(path, cipher),
            extractor=extractor,
            embedder=embedder,
            predicates=predicates,
            resolver=resolver,
        )

    @classmethod
    def postgres(
        cls,
        dsn: str | None = None,
        *,
        extractor: Extractor | None = None,
        embedder: Embedder | None = None,
        predicates: PredicateRegistry | None = None,
        resolver: EntityResolver | None = None,
        cipher: NullCipher | EnvelopeCipher | None = None,
    ) -> "Memory":
        """Durable engine: Postgres event store + materialised pgvector/full-text
        projections. Requires the `postgres` extra.

        `embedder` defaults to the keyword-level `HashEmbedder`, whatever is
        installed. For semantic search pass `default_embedder()`, and pass the
        same one in every process: they share the stored vectors.

        `cipher` encrypts this ledger under a KEK of its own instead of
        `ATTESTARI_KEK`: pass `EnvelopeCipher(kek)` with the raw key bytes.
        Together with a schema per tenant (see `attestari.initdb`), it gives
        each tenant a separate ledger and a separate key."""
        from .store_postgres import PostgresEventStore, PostgresProjectionBackend

        emb = embedder or HashEmbedder()
        store = PostgresEventStore(dsn, cipher)
        try:
            backend = PostgresProjectionBackend(store, emb)
        except BaseException:
            store.close()
            raise
        return cls(
            store=store,
            extractor=extractor,
            embedder=emb,
            backend=backend,
            predicates=predicates,
            resolver=resolver,
        )

    # --- lifecycle ------------------------------------------------------ #

    def close(self) -> None:
        """Release the store's file or connection. The engine can't be used
        afterwards. A no-op in memory. `with Memory.local() as mem:` calls it."""
        close = getattr(self.store, "close", None)
        if callable(close):
            close()

    def __enter__(self) -> "Memory":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # --- write path ----------------------------------------------------- #

    def add(
        self,
        text: str,
        *,
        subject_id: str | None = None,
        agent_id: str | None = None,
        session_id: str | None = None,
        org_id: str | None = None,
        valid_from: datetime | str | None = None,
        source_ref: str | None = None,
    ) -> list[str]:
        """Ingest a message: store the episode, extract facts, dedup, supersede
        any prior value for the same subject+predicate, append assertions.
        Dedup and supersession look only at facts recorded under the same
        `subject_id`.

        Raises `ForgottenSubjectError`, writing nothing, if `forget()` has
        erased `subject_id`. If a forget lands while this call is extracting,
        it erases the episode this call already wrote, and the facts are
        refused with the same error."""
        if subject_id is not None:
            _check_subject_id(subject_id)
        scope = Scope(subject_id=subject_id, agent_id=agent_id, session_id=session_id, org_id=org_id)
        vfrom = _coerce_dt(valid_from) or utcnow()

        # Canonical (hyphenated) UUID strings: Postgres UUID columns normalise
        # to this form on read, so ids round-trip byte-identically — required
        # for the audit digests (which commit ids) to re-derive exactly.
        episode_id = str(uuid.uuid4())
        # A store that encrypts replaces content_hash with a keyed commitment.
        self.store.append(
            EpisodeIngested(
                episode_id=episode_id,
                content_hash=hashlib.sha256(text.encode()).hexdigest(),
                payload=text,
                scope=scope,
                source_ref=source_ref,
            )
        )

        # Extraction can be slow (an LLM call), so it runs before the write
        # lock. Reading the live facts, deciding dedup and supersession, and
        # writing the result happen under it: a concurrent add() for the same
        # subject waits, then sees these facts, instead of both calls closing
        # the same old value and leaving two live ones. The facts commit
        # together, or not at all.
        extracted = list(self.extractor.extract(text, scope))
        asserted: list[str] = []
        with self._write_lock():
            # Only this data subject's facts count: what one person says never
            # closes, or stands in for, a fact learned from another, even when
            # both are about the same entity.
            live_edges = [e for e in self._project().live_edges() if e.subject_id == subject_id]
            latest = {(e.subject, e.predicate): (e.fact_id, e.object) for e in live_edges}
            live_triples = {(e.subject, e.predicate, e.object) for e in live_edges}
            seen: set[tuple[str, str, str]] = set()

            for fact in extracted:
                triple = (fact.subject, fact.predicate, fact.object)
                if triple in seen or triple in live_triples:
                    continue  # dedup: this exact fact is already known (in-message or live)
                seen.add(triple)

                key = (fact.subject, fact.predicate)
                single = self.predicates.is_single_valued(fact.predicate)
                fact_id = str(uuid.uuid4())
                if single:
                    prior = latest.get(key)
                    if prior is not None and prior[1] != fact.object:
                        # Single-valued predicate: a different value supersedes the old.
                        self.store.append(
                            FactInvalidated(
                                fact_id=prior[0],
                                reason="superseded",
                                valid_to=vfrom,
                                superseded_by=fact_id,
                            )
                        )
                # (multi-valued predicates simply coexist)
                self.store.append(
                    FactAsserted(
                        fact_id=fact_id,
                        subject=fact.subject,
                        predicate=fact.predicate,
                        object=fact.object,
                        source_episode_id=episode_id,
                        valid_from=vfrom,
                        confidence=fact.confidence,
                        char_span=fact.char_span,
                        scope=scope,
                    )
                )
                asserted.append(fact_id)
                if single:
                    latest[key] = (fact_id, fact.object)
            # Inside the lock: a materialised projection commits with the facts.
            self.backend.on_write()
        return asserted

    def merge_entities(self, canonical_id: str, alias_id: str, evidence: str = "manual") -> None:
        """Record that two surface forms are the same entity (entity resolution)."""
        with self._write_lock():
            self.store.append(
                EntityMerged(canonical_id=canonical_id, alias_id=alias_id, evidence=evidence)
            )
            self.backend.on_write()

    def unmerge_entities(self, canonical_id: str, alias_id: str) -> None:
        """Reverse a merge — split an alias back out (entity resolution is undoable)."""
        with self._write_lock():
            self.store.append(EntityUnmerged(canonical_id=canonical_id, alias_id=alias_id))
            self.backend.on_write()

    def resolve_entities(
        self, names: list[str] | None = None, *, auto: bool = True
    ) -> ResolutionResult:
        """Run entity resolution. With `names=None`, considers all entity names in
        the graph (subjects + objects). Auto-merges high-confidence pairs and
        returns the full result (including the review band for human decision)."""
        if names is None:
            proj = self._project()
            names = sorted(
                {e.subject for e in proj.edges.values()}
                | {e.object for e in proj.edges.values()}
            )
        result = self.resolver.resolve(names)
        if auto:
            for d in result.auto_merges:
                self.merge_entities(d.canonical, d.alias, evidence=f"auto:{d.score}")
        return result

    # --- read path ------------------------------------------------------ #

    def search(
        self,
        query: str,
        *,
        subject_id: str | None = None,
        as_of: datetime | str | None = None,
        limit: int = 5,
    ) -> list[SearchResult]:
        """The `limit` facts that best match `query`, best first: semantic
        similarity blended with keyword overlap.

        Searches the facts that hold now, or with `as_of` (an ISO date or a
        datetime; UTC if it names no zone) those that were true then. Without a
        `subject_id` it searches everyone's facts, so pass one whenever the
        answer is for one person. There is no relevance floor: the best match
        is returned however poor it is, so check `score` where that matters."""
        if limit < 0:
            raise ValueError(f"limit must be 0 or more, got {limit}")
        return self.backend.search(
            query, subject_id=subject_id, as_of=_coerce_dt(as_of), limit=limit
        )

    def answer(
        self,
        query: str,
        *,
        subject_id: str | None = None,
        as_of: datetime | str | None = None,
        limit: int = 1,
    ) -> str | None:
        """Convenience: the object of the top-ranked fact, or None when there
        are no facts to rank. See `search()`."""
        results = self.search(query, subject_id=subject_id, as_of=as_of, limit=limit)
        return results[0].edge.object if results else None

    def timeline(self, *, subject: str | None = None, subject_id: str | None = None) -> list[Edge]:
        """All facts (current and superseded) for an entity, oldest first."""
        edges = list(self._project().edges.values())
        if subject is not None:
            edges = [e for e in edges if e.subject == subject]
        if subject_id is not None:
            edges = [e for e in edges if e.subject_id == subject_id]
        return sorted(edges, key=lambda e: e.valid_from)

    def get_provenance(self, fact_id: str) -> Provenance | None:
        """Where did this fact come from? Source episode, span, and the exact
        snippet of raw text it was extracted from. None for an unknown fact, or
        one whose subject has been forgotten."""
        proj = self._project()
        edge = proj.edges.get(fact_id)
        if edge is None:
            return None
        episode = proj.episodes.get(edge.source_episode_id)
        snippet = None
        source_ref = None
        if episode is not None:
            source_ref = episode.source_ref
            if edge.char_span is not None:
                lo, hi = edge.char_span
                snippet = episode.payload[lo:hi]
        return Provenance(
            fact_id=fact_id,
            source_episode_id=edge.source_episode_id,
            recorded_at=edge.tx_from,
            snippet=snippet,
            source_ref=source_ref,
        )

    def conflicts(self, *, subject_id: str | None = None) -> list[dict]:
        """Surface conflicts: single-valued predicates that held >1 distinct value
        over time. Each group shows the value history and how it was resolved
        (recency). Conflicts are surfaced, not hidden. Values recorded under
        different `subject_id`s don't conflict: each data subject's facts are
        their own."""
        proj = self._project()
        groups: dict[tuple[str | None, str, str], list[Edge]] = {}
        for e in proj.edges.values():
            if subject_id is not None and e.subject_id != subject_id:
                continue
            if not self.predicates.is_single_valued(e.predicate):
                continue
            groups.setdefault((e.subject_id, e.subject, e.predicate), []).append(e)

        out: list[dict] = []
        for (scope_id, subject, predicate), edges in groups.items():
            if len({e.object for e in edges}) < 2:
                continue  # only one value over time -> no conflict
            edges.sort(key=lambda e: e.valid_from)
            out.append(
                {
                    "subject_id": scope_id,
                    "subject": subject,
                    "predicate": predicate,
                    "resolution": "recency",
                    "values": [
                        {
                            "object": e.object,
                            "valid_from": e.valid_from.isoformat(),
                            "valid_to": e.valid_to.isoformat() if e.valid_to else None,
                            "alive": e.alive,
                        }
                        for e in edges
                    ],
                }
            )
        return out

    # --- deletion ------------------------------------------------------- #

    def forget(
        self,
        subject_id: str,
        *,
        requested_by: str = "system",
        dry_run: bool = False,
        expected_manifest: str | None = None,
    ) -> DeletionCertificate:
        """Right-to-be-forgotten: destroy the subject's lineage and return a
        certificate proving it happened — HMAC-signed under a KEK-derived key
        when encryption is enabled (verify with `crypto.verify_certificate`),
        unsigned when the delete is only logical: with no KEK, or when some of
        the subject's messages were recorded before the KEK was set and so are
        still plain text in the log.

        With `dry_run=True` nothing is destroyed: the certificate that *would*
        be issued is computed and returned (same subject, counts, and manifest
        hash) so you can confirm the blast radius before committing to a one-way
        operation. The preview is left unsigned (`signature is None`), so a dry
        run can never be mistaken for — or verify as — a real deletion proof.

        Pass a preview's `manifest_hash` as `expected_manifest` to erase only if
        the subject's records are still exactly the previewed ones; otherwise
        `ManifestChanged` is raised and nothing is destroyed, so a confirmed
        erasure covers what was reviewed, no more and no less."""
        _check_subject_id(subject_id)
        # Under the write lock, a concurrent add() for this subject lands either
        # before the manifest is counted or after the tombstone, never between
        # them. A dry run only reads, so it doesn't take the lock.
        with contextlib.nullcontext() if dry_run else self._write_lock():
            before = self._project()
            episodes = [e for e in before.episodes.values() if e.scope.subject_id == subject_id]
            facts = [e for e in before.edges.values() if e.subject_id == subject_id]

            ids = sorted([e.episode_id for e in episodes] + [e.fact_id for e in facts])
            manifest_hash = hashlib.sha256("\n".join(ids).encode()).hexdigest()

            certificate = DeletionCertificate(
                certificate_id=str(uuid.uuid4()),
                subject_id=subject_id,
                requested_by=requested_by,
                episodes_deleted=len(episodes),
                facts_deleted=len(facts),
                manifest_hash=manifest_hash,
                issued_at=utcnow(),
                dry_run=dry_run,
            )
            if expected_manifest is not None and expected_manifest != manifest_hash:
                raise ManifestChanged(dataclasses.replace(certificate, dry_run=True))
            # A preview reports the blast radius and touches nothing — no signature
            # (it isn't a proof), no tombstone, no key destruction.
            if dry_run:
                return certificate

            # Sign under the store's cipher (the KEK is the deployment's root of
            # trust). NullCipher deployments get an unsigned certificate — honest,
            # since logical delete has no key to anchor a signature to. So do
            # subjects with messages from before the KEK was set: destroying
            # their key leaves that text readable in the log.
            cipher = getattr(self.store, "cipher", None)
            at_rest = getattr(self.store, "at_rest", None)
            in_clear = (
                cipher is not None
                and cipher.enabled
                and callable(at_rest)
                and at_rest({subject_id})[subject_id].clear > 0
            )
            if cipher is not None and not in_clear:
                certificate = sign_certificate(certificate, cipher)

            self.store.append(SubjectForgotten(subject_id=subject_id, requested_by=requested_by))
            self.backend.on_forget(certificate)
            self.backend.on_write()
        return certificate

    # --- audit ---------------------------------------------------------- #

    def is_forgotten(self, subject_id: str) -> bool:
        """True if a right-to-be-forgotten tombstone is on record for this
        subject — i.e. `forget()` was applied and the erasure is reflected in
        the current ledger state."""
        return subject_id in self._project().forgotten

    def verify_audit(self, *, deep: bool = False) -> AuditReport:
        """Verify the tamper-evident hash chain over the event log.

        `deep=True` also cross-checks that each stored event's content still
        matches the digest committed to the chain (every semantic field,
        including provenance spans and scope) and re-checks each readable
        episode payload and sealed fact object against its commitment —
        catching silent in-place edits, not just ledger tampering. Deep
        verification **survives sanctioned crypto-shreds**: entries whose
        events were erased with a destroyed key *and* a `SubjectForgotten`
        tombstone are skipped, while a destroyed key without a tombstone (a
        rogue shred) fails at that seq. The default (chain-only) needs no event
        content at all, and no KEK. Deep verification of an encrypted ledger
        needs the KEK, and raises `EncryptionKeyError` without it.
        """
        if deep:
            missing_fn = getattr(self.store, "key_missing", None)
            if callable(missing_fn) and missing_fn():
                raise EncryptionKeyError(
                    "this ledger is encrypted, so checking its content needs the KEK it was "
                    "created with; set ATTESTARI_KEK, or verify the chain only (without deep)"
                )
            events_fn = getattr(self.store, "audit_events", self.store.events)
            erased_fn = getattr(self.store, "erased_refs", None)
            erased = erased_fn() if callable(erased_fn) else frozenset()
            keys_fn = getattr(self.store, "commit_keys", None)
            keys = keys_fn() if callable(keys_fn) else {}
            return verify(
                events_fn(), self.store.audit_entries(), erased=erased, commit_keys=keys
            )
        return verify_entries(self.store.audit_entries())

    # --- internals ------------------------------------------------------ #

    def _write_lock(self) -> contextlib.AbstractContextManager[Any]:
        """The store's write lock: appends inside it commit together, and no
        other writer appends in between. A store without one gets a lock that
        only covers this engine's threads."""
        lock = getattr(self.store, "write_lock", None)
        return lock() if callable(lock) else self._local_write_lock

    def _project(self) -> Projection:
        return self.backend.project()
