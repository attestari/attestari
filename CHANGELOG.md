# Changelog

What changed in the `attestari` package, newest first. Releases up to 0.0.8 are
described on [GitHub](https://github.com/attestari/attestari/releases).

## Unreleased

- TypeScript client: `forget()` throws a `TypeError`, before sending anything, when
  it is given an options object. From plain JavaScript,
  `forget(id, { dryRun: true })` ignored the option and erased the subject. The
  arguments are separate: `forget(subjectId, requestedBy, dryRun, expectedManifest)`.

## 0.0.9 — 2026-12-27

### When upgrading

- **SQLite ledgers with past erasures:** 0.0.8 and earlier left a copy of the
  destroyed key in the file (see *Security*). Stop whatever uses the ledger, then
  rewrite the file once: `sqlite3 ~/.attestari/attestari.db VACUUM`. Copies and
  backups of the file made before that still hold the key.
- **Claude extraction with several `subject_id`s:** 0.0.8 and earlier could close
  one person's fact because of what another person said. Those facts stay closed.
  This lists them; to restore one, `add()` the message again:

  ```python
  from attestari.events import FactInvalidated

  facts = {e.fact_id: e for e in mem.timeline()}
  for ev in mem.store.events():
      if isinstance(ev, FactInvalidated) and ev.superseded_by:
          old, new = facts.get(ev.fact_id), facts.get(ev.superseded_by)
          if old and new and old.subject_id != new.subject_id:
              print(old.subject_id, old.subject, old.predicate, old.object)
  ```

  Facts dropped as duplicates of another person's leave no trace to list.
- **Postgres in a schema other than `public`:** stop the old workers before
  starting new ones, since they lock differently. With both running, a write can
  fail and need a retry. In `public`, a rolling restart is fine.
- **Postgres:** the schema is unchanged, so `initdb` isn't needed.

### Changed behaviour

- A fact only supersedes, or counts as a duplicate of, facts recorded under the
  same `subject_id`. `conflicts()` groups by it, and each group names it.
- An encrypted ledger opened without `ATTESTARI_KEK` refuses `add()` with
  `EncryptionKeyError` (a `ValueError`; 503 over REST) instead of storing plain
  text. So does a wrong KEK, which used to surface as `InvalidTag`.
- `verify_audit(deep=True)` on an encrypted ledger without the KEK raises
  `EncryptionKeyError`. It used to report an intact ledger as broken.
- `forget()` leaves the certificate unsigned when some of the subject's messages
  were recorded before the KEK was set, since those stay plain text in the log.
- An empty `subject_id` is refused by `add()`, `forget()` and `wrap().forget()`
  (422 over REST), and a negative `limit` by `search()`.
- `attestari verify` and `attestari evidence` read `ATTESTARI_SQLITE_PATH`, open
  the ledger read-only, and exit 2 when there is no ledger to check.
- The evidence bundle also fails when an erased subject's key is back in the
  keyring, or a certificate's signature doesn't verify.

### Security

- **SQLite: `forget()` left the destroyed key recoverable.** SQLite keeps a
  deleted row's bytes in the file and its write-ahead log, so anyone with both the
  file and the KEK could still decrypt an erased person's messages. The key is now
  overwritten and the log emptied. Postgres has a similar window until a vacuum:
  see [the threat model](docs/the-moat.md).
- **Facts crossed between data subjects.** When two people's messages produced
  facts about the same entity, as Claude extraction does for a company, one could
  close the other's fact or stand in for it, and erasing the first person then
  removed the only copy.
- `wrap().forget()` wrote the wrapped store's error text into the ledger, outside
  the erased person's scope. Such text can quote what was being deleted. The
  ledger now gets only the kind of error; the receipt still has all of it.

### Fixed

- Setting `ATTESTARI_KEK` on a ledger that began without one hid its earlier
  memories, and the next write could make every read fail. Both now work, and a
  ledger already in that state reads again.
- The CLI checked the default SQLite path whatever `ATTESTARI_SQLITE_PATH` said,
  and created an empty ledger there that verified as `ok=True`.
- Deep verification reports the entry when a ciphertext was altered. It used to
  stop with `InvalidTag`.
- The Postgres store reconnects after a database restart, a failover or an idle
  timeout. The call that finds the connection lost still fails.
- Postgres ledgers in separate schemas no longer wait for each other's writes.
- An embedder whose vectors don't fit the Postgres column is refused on opening,
  not after the first message is stored.
- `wrap()` counts Mem0's graph data (`relations`) when it reads a subject back, and
  extracts no facts from its own deletion record.
- `default_embedder()` warns when the installed model can't be loaded.
- The server extra requires `mcp>=1.2`; 1.0 and 1.1 lack the module it imports.
- Links in the README work on PyPI.

### Added

- `Memory.close()`, and `with Memory.local() as mem:`.
- `cipher=`, `predicates=` and `resolver=` on `Memory.local()` and
  `Memory.postgres()`. `cipher` gives a ledger a KEK of its own.
- `attestari verify --head HASH` checks that a head hash recorded earlier is still
  part of the history.
- `POST /v1/forget` takes `expected_manifest` and answers 409 if the records have
  changed since the preview. The TypeScript client's `forget()` takes
  `expectedManifest`.
- The evidence bundle says how each erasure was done (`method`,
  `messages_in_clear`), whether the key is gone (`key_destroyed`), and whether each
  certificate verifies (`signature_valid`).
- Type hints ship with the package (`py.typed`).
