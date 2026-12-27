# Architecture

Attestari is an **event-sourced, bi-temporal memory engine** with a **hexagonal**
(ports-and-adapters) shape. It runs in-memory with zero dependencies, or durably
on Postgres + pgvector — the same engine, the same guarantees, behind swappable
adapters.

## The one idea everything follows from

> The append-only **event log is the source of truth.** Everything you query —
> the knowledge graph, the vector index, the keyword index — is a *projection*
> you can throw away and rebuild from the log.

That single decision is why the hard features fall out of the design instead of
being bolted on:

- **Audit & provenance** — the log already records who said what, when, and from
  which source episode. There's nothing extra to maintain.
- **Time travel** — every fact carries valid-time *and* system-time, so "what was
  true on date D?" is just a filtered fold of the log (`as_of`). "What did the agent
  believe on date D?" would be the same fold over system time; it isn't exposed yet.
- **Provable deletion** — "forget subject X" is itself an event; rebuilding the
  projections without X's lineage genuinely removes it, and a signed certificate
  is emitted as proof. The raw payload is encrypted per-subject and the key is
  destroyed ("crypto-shredding"), so replicas and backups are covered too.

## Components

```
            add(message, scope)
                   │
                   ▼
   ┌───────────────────────────────┐
   │ extract.py  Extractor (port)   │   DeterministicExtractor (zero-dep)
   │  text ─▶ [ (subj, pred, obj) ] │   AnthropicExtractor (Claude structured output)
   └───────────────┬───────────────┘
                   ▼  append-only
   ┌───────────────────────────────┐
   │ store.py    EventStore (port)  │   InMemoryEventStore | PostgresEventStore
   │   EpisodeIngested              │
   │   FactAsserted / FactInvalidated
   │   EntityMerged / EntityUnmerged │
   │   SubjectForgotten             │
   └───────────────┬───────────────┘
                   ▼  fold / project (rebuildable)
   ┌───────────────────────────────┐
   │ projection.py  Projection      │   entities + edges (bi-temporal) + vectors
   │   embed.py  Embedder (port)    │   HashEmbedder | SentenceTransformerEmbedder
   └───────────────┬───────────────┘
                   ▼
   ┌───────────────────────────────┐
   │ retrieve.py  hybrid retrieval  │   semantic ⊕ keyword, + "as-of" filter
   └───────────────┬───────────────┘
                   ▼
   memory.py  Memory facade:
     add / search / answer / timeline / get_provenance / conflicts /
     forget / verify_audit / resolve_entities
```

### Ports are swappable (hexagonal)

`Extractor`, `EventStore`, `Embedder`, and `ProjectionBackend` are Python
`Protocol`s. The batteries-included defaults are dependency-free, so the engine
runs anywhere; Postgres, real embeddings, and Claude swap in behind the same
protocols without touching the core logic. The cleanest contributions add a new
adapter and change nothing else.

## The event log

Every write is an immutable, totally-ordered event ([events.py](src/attestari/events.py)):

| Event | Meaning |
|---|---|
| `EpisodeIngested` | A raw message arrived (content hash, payload, scope, source ref). |
| `FactAsserted` | A `(subject, predicate, object)` triple was learned, with valid-time, confidence, and a link back to its source episode. |
| `FactInvalidated` | A prior fact stopped being true (superseded or corrected); the row is **retained**, its `valid_to` is closed. |
| `EntityMerged` / `EntityUnmerged` | Two surface forms are (or are no longer) the same entity — reversible. |
| `SubjectForgotten` | A right-to-be-forgotten request for one subject's entire scope. |

A `Scope` (`subject_id`, `agent_id`, `session_id`, `org_id`) rides on writes so
facts can be partitioned and queried per user, agent, session, or org.

## Bi-temporal model

Each fact lives on two independent time axes:

| Axis | Field | Question it answers |
|---|---|---|
| **Valid time** | `valid_from` / `valid_to` | When was this true *in the world*? |
| **System time** | `tx_from` / `tx_to` | When did *Attestari* know it? |

A correction ("actually they moved in March") is a **new** assertion plus an
invalidation of the old one. The old fact is never edited or deleted — only its
`valid_to` is closed — so the full history is reconstructable. Querying `as_of` a
past instant restricts to the facts whose valid-time interval contains it; the
default is "now." There is no query over system time (`tx_from`/`tx_to`) yet; it
only breaks ties.

## Retrieval

Hybrid, with time built in ([retrieve.py](src/attestari/retrieve.py)):

1. **semantic** — cosine similarity over fact embeddings (pgvector on Postgres);
2. **keyword** — lexical token overlap (Postgres full-text ranking on the durable path);
3. **temporal filter** — restrict to facts valid at the requested `as_of` instant.

Graph expansion (pulling in neighbours of matched entities) is not implemented yet.

On Postgres the two scores are blended for every fact that passes the filter, and
the best are returned. That is exact, and matches the in-memory order, but it
scans the `edge` table: the time grows with the whole ledger, not with one
subject's facts, and the HNSW and trigram indexes aren't used.

The channel weights follow the embedder: with the zero-dependency hash embedder
retrieval stays keyword-led; a real embedding model (declared via the port's
`semantic` flag) flips it semantic-led. Ordering is deterministic (exact ties
prefer the earliest-established fact) and identical across the in-memory and
Postgres backends.

Every result carries its provenance, so a caller can always answer *why* a memory
was returned. `Memory.answer()` is a thin convenience over `search()` that returns
the single top object.

## Storage backends

The write side is an **`EventStore`** port with three adapters — in-memory
([store.py](src/attestari/store.py)), a single local SQLite file
([store_sqlite.py](src/attestari/store_sqlite.py), stdlib only: durable with zero
infrastructure, for single-process agents and MCP), and Postgres
([store_postgres.py](src/attestari/store_postgres.py)). All three share the same
audit-chain and key-lifecycle components, so the guarantees cannot drift
between tiers.

The read/query side sits behind a **`ProjectionBackend`** port
([backend.py](src/attestari/backend.py)) with two implementations:

- **`InMemoryProjectionBackend`** — keeps the projection in the process and
  folds in what each read finds new (used by the in-memory and SQLite tiers).
  Zero dependencies and fully deterministic; this is the reference behaviour the
  other backend is checked against.
- **`PostgresProjectionBackend`** ([store_postgres.py](src/attestari/store_postgres.py))
  — a durable **`PostgresEventStore`** plus **materialised** `entity`/`edge`
  projection tables (rebuildable from the log), with **hybrid retrieval evaluated
  in SQL**: pgvector cosine + Postgres full-text + the bi-temporal `as_of` filter.
  A write updates only the rows its events touched, in the same transaction as
  the events. `projection_state` records the audit entry the tables reflect; if
  that row is missing or its hash isn't on the chain, the tables are rebuilt.

Both keep their current projection in a `ProjectionCache`. A read asks the store
for the events appended after the cached log position (`changes_since`), and the
store checks that position against the audit chain: its entry hash commits to
every entry before it, so a match proves the cache was built from exactly the
current log's first events. A rolled-back write or a truncate fails the check,
and the cache folds the log again from the start. So each process folds the
whole log once, on its first read, and after that only what other writers (and
its own) have appended. A projection never changes once returned; folding in new
events makes a new one. One consequence: a change made to the database outside
Attestari, such as a key deleted without `forget()` or a row edited in place,
reaches a process that has already cached those events only when it next folds
from the start. The deep audit reports both.

`Memory.postgres()` wires the durable store and backend together. The whole thing
runs on **one Postgres + pgvector container — no graph database required.**

## Deletion / right-to-be-forgotten

`forget(subject_id)` ([memory.py](src/attestari/memory.py)):

1. appends a `SubjectForgotten` event;
2. drops every episode and fact in that subject's scope (their entire lineage)
   from the projections, and destroys the subject's data key when a KEK is set;
3. returns a **`DeletionCertificate`** — subject, counts, a manifest hash, the
   operator, and the timestamp.

You keep the certificate as proof it happened; the content is gone.

The subject's records stay closed afterwards. Each store refuses a new episode
or fact in a forgotten subject's scope with `ForgottenSubjectError` (409 over
REST). It checks under the same write lock `forget()` takes, so a write racing
an erasure lands before it or is refused after it. Someone who comes back is
recorded under a new `subject_id`.

**Crypto-shred** ([crypto.py](src/attestari/crypto.py)) makes that erasure provable
even against backups: each subject's PII is encrypted at rest with a per-subject
data key (wrapped under a root KEK). `forget()` destroys the data key, so the
ciphertext is permanently unrecoverable while the immutable rows and the signed
certificate remain. This resolves the usual tension between event sourcing ("never
delete") and erasure ("delete on request"). Opt in via the `ATTESTARI_KEK`
environment variable. A write reads the subject's wrapped key from the keyring
inside its own transaction, not from a per-process cache, so a key that a
rolled-back write minted, or that another worker shredded, is never reused. A
ledger that is encrypted refuses writes from a process without the KEK
(`EncryptionKeyError`), so plain text never joins it by accident. Messages
recorded before the KEK was set stay as they were.

## Tamper-evident audit chain

Every event is hash-linked ([audit.py](src/attestari/audit.py)):
`entry_hash = H(prev_hash || payload_hash)`. `verify_audit()` walks the chain and
detects any edit, insertion, or deletion. Because the chain hashes *content
digests* — not raw payloads — **the proof survives crypto-shred**: you can still
verify the history wasn't altered after a subject's content has been destroyed.

## Conflict resolution & entity resolution

- **Predicate cardinality** ([predicates.py](src/attestari/predicates.py)) —
  predicates are single-valued (`lives_in`, `works_at` — a new value supersedes
  the old) or multi-valued (`uses_tool` — values coexist). `conflicts()` surfaces
  resolved conflicts rather than hiding them. `add()` reads the live value,
  decides, and writes the result under the store's write lock (an advisory lock
  on Postgres, `BEGIN IMMEDIATE` on SQLite, a lock in memory). Concurrent writes
  for one subject therefore take turns, and the later one supersedes the earlier
  one's value. Extraction runs before the lock, so a slow LLM call doesn't hold
  it.
- **Entity resolution** ([resolver.py](src/attestari/resolver.py)) — a
  candidate → score → merge pipeline with auto-merge and human-review bands;
  every merge is reversible via `EntityUnmerged`. Reads don't consult merges yet:
  search, timeline and answer still see each surface form separately.

## Surfaces

The same engine is exposed six ways:

- **Python facade** — `from attestari import Memory` ([memory.py](src/attestari/memory.py)).
- **REST API + console** — a FastAPI app ([server.py](src/attestari/server.py)) at
  `/v1/*`, with a zero-build graph console ([console.py](src/attestari/console.py))
  served at `/`.
- **MCP server** ([mcp.py](src/attestari/mcp.py)) — `add_memory`, `search_memory`,
  `get_provenance` for any agent that speaks MCP, plus `forget_subject` when the
  operator opts in (`ATTESTARI_MCP_ALLOW_FORGET=1`): flagged destructive, and two
  calls (a preview, then a confirmation carrying its manifest hash).
- **TypeScript SDK** ([clients/ts](clients/ts)) — a thin typed client mirroring
  the `Memory` surface over the REST API.
- **LangChain** ([clients/langchain](clients/langchain)) — `AttestariRetriever`
  for chains, and `AttestariChatMessageHistory`, which learns from human turns
  and maps `clear()` to `forget()`.
- **CLI** ([cli.py](src/attestari/cli.py)) — `attestari verify [--deep] [--user ID]
  [--head HASH]` re-checks the chain, one subject's erasure, or a head hash
  recorded earlier, and `attestari evidence` writes the evidence bundle
  ([evidence.py](src/attestari/evidence.py)). Both open the ledger read-only and
  exit non-zero on failure, so they can run as scheduled controls.

Separately, `wrap()` ([wrap.py](src/attestari/wrap.py)) puts the engine in front
of a memory store you already run (Mem0, Zep, or an HTTP service): writes are
recorded in the chain, searches pass through, and `forget()` deletes downstream,
reads the subject back, and shreds Attestari's own copy.

## Scaling — an infinite log at finite cost

Event sourcing never erases, which raises the obvious question: does storage blow
up at scale? In practice, no — this is a well-trodden pattern (ledgers, Kafka,
EventStoreDB), and the events themselves are tiny.

**Sizing intuition.** A fact event is ~300 bytes, so **1B facts ≈ 300 GB** — tens
of dollars a month on SSD, a few dollars on object storage. The append-only log is
not the scaling liability; raw payloads are. A 50-page PDF dwarfs the handful of
facts extracted from it.

The append-only log plus a disposable, rebuildable projection make the standard
toolkit clean to introduce — each is additive and slots in behind the existing
ports without rearchitecting:

- **Blob externalisation** — keep raw payloads in content-addressed object storage
  (S3), and only the `content_hash` + small fact events in the hot DB. The schema
  already records `content_hash`.
- **Snapshots** — persist the projection "as of event N", so a new process
  replays only the events after it instead of folding the whole log on its first
  read. A snapshot holds decrypted content, so it would need encrypting under
  the subjects' keys to keep crypto-shred whole.
- **Incremental projection** — done: the Postgres `entity`/`edge` tables update
  per write, and each process folds only the events appended since its last
  read.
- **Partitioning / tiering** — split the log by subject/org/time; keep recent
  events on SSD and archive old ones to cheap storage.
- **Crypto-shred** already shrinks forgotten subjects to metadata only.

New to these ideas? [LEARN.md](LEARN.md) explains the whole design from scratch.
