# The moat, proven

Most memory layers ask you to *trust* that a fact came from somewhere, that a
deletion happened, that history wasn't rewritten. Attestari's differentiators are
**properties you can break on purpose and watch get caught** — not marketing
bullets. This page is written for a skeptic: every claim has a one-line command
and an honest note on where the property ends.

```bash
python examples/prove_the_moat.py     # zero setup: no DB, no API key, no model download
```

The script is **self-verifying**: each claim ends in an `assert`. If any property
were false, it would crash instead of printing ✅. Run it yourself.

---

## 1. Tamper-evident audit — you can't alter stored memory undetected

**The threat.** A malicious operator, a compromised database, or a subpoena-driven
"just change this one record" edits a stored fact after the fact. Can anyone tell?

**What we prove.** We seed memory, then *silently rewrite a live fact in the event
log* (`city: Berlin → Pyongyang`) while leaving the audit chain untouched — the
sneakiest possible tamper. Reads now return the forged value. Then:

```
deep verify catches it     ok=False, broken_at seq=6
delete a ledger entry      chain ok=False (linkage breaks)
```

**Why it holds.** Every event appends an `AuditEntry` whose
`entry_hash = H(prev_hash ‖ payload_hash)`, chaining to the one before it, where
`payload_hash` is a digest of the event's content. Message text and fact values
enter it as commitments, never raw. With encryption on, those commitments are
keyed (HMAC under a key derived from the subject's DEK and destroyed with it),
so after a shred they can't be used to confirm a guessed value. Entries written
by 0.0.6 or earlier used plain SHA-256 and can be. The event's other fields
(subject, predicate, timestamps, spans) stay readable in the log. Two
independent checks:

- `verify_audit()` walks the links — catches any reorder, insert, or delete of the
  ledger.
- `verify_audit(deep=True)` *also* re-derives each event's digest and compares it
  to the committed `payload_hash` — catches a silent content edit that leaves the
  ledger structurally intact.

To beat both, an attacker must rewrite the entire chain from the edit forward,
which changes the head hash.

**Honest boundary.** A full rewrite of the *whole* chain is internally
self-consistent. Detecting *that* requires anchoring the head hash somewhere the
operator can't rewrite (a periodic notarization / external witness). The head
changes with every write, so don't compare it with the latest one: `attestari
verify --head <recorded hash>` checks that the recorded one is still an entry of
the chain, which a rewrite of anything before it makes impossible. Publishing it
is a deployment step, not automatic. Also: `deep=True` checks content that is
*present*. It skips what a recorded erasure (below) destroyed, and those entries
are attested by the chain alone. On an encrypted ledger it needs the KEK.

---

## 2. Provable deletion — crypto-shred, and the content is unrecoverable

**The threat.** GDPR Art. 17 / the EU AI Act require erasing a user's data on
request. But an append-only audit log physically *keeps every row forever*. Those
two requirements look contradictory — most "delete" features just hide the row.

**What we prove.** Using the **same `EnvelopeCipher` the Postgres store uses**, we
encrypt a subject's PII under a per-subject data key (DEK), wrapped under a root
key (KEK). `forget()` destroys the wrapped DEK. The ciphertext row remains — and:

```
before forget: recoverable   True
after forget: recovery       FAILS (InvalidTag) — content unrecoverable
audit proof after forget     ok=True (proof survives erasure)
```

**Why it holds.** Without the DEK, the retained row is AES-256-GCM ciphertext —
indistinguishable from noise; recovery is infeasible. Yet the audit chain hashes
*content digests, not raw content*, so shredding the content does **not** break the
chain: `verify_audit()` still returns ok. You get erasure **and** a durable proof
it happened, including a **signed** `DeletionCertificate` (subject, requester,
counts, manifest hash, timestamp). The signature is HMAC-SHA256 over the
certificate's canonical payload under a key *derived* from the KEK
(domain-separated from content encryption); `attestari.crypto.verify_certificate`
recomputes it, so a forged certificate — or a real one with any altered field —
fails verification. It is symmetric by design: the KEK is already the
deployment's root of trust, so hold it in a KMS and the signature is as strong
as the shred. With no KEK configured (logical-delete mode) the certificate is
issued **unsigned** (`signature = None`) — there is no root key to anchor it
to, and we don't pretend otherwise.

**Honest boundary.** This is *crypto-shred*, so its guarantee is "the key is
destroyed and the cipher is sound," not "the bytes were physically overwritten on
every replica." For the **event log** — the source of truth — that's exactly what
makes it work across backups and replicas you don't control: every copy of the
log is ciphertext, so destroying the key kills them all at once, no scrubbing
required. The exceptions are where the keys and the readable copies are:

- **The key store.** A database backup taken *before* the shred also contains
  the subject's wrapped DEK, and restoring it while the KEK still lives would
  bring the key — and therefore the data — back. So key storage needs its own
  policy: **exclude the `keyring` table from ordinary backups**, and back it up
  separately with a short retention (without any copy of it, a restored log can't
  be read). Rotating the KEK and destroying the old version would bound
  resurrection too, but Attestari has no command to re-wrap the keys yet, and a
  ledger can't be read under a different KEK.
- **What the database keeps of a deleted key.** On Postgres, the wrapped DEK that
  `forget()` deletes stays in the table's dead rows until a vacuum, and in the
  write-ahead log (and any archive of it) until that is recycled. It is useless
  without the KEK. Run `VACUUM keyring` after an erasure if that window matters,
  and give WAL archives the same retention as the keyring's backups. SQLite
  overwrites the key and empties its log as part of `forget()`; a file with
  erasures made by 0.0.8 or earlier needs one `VACUUM`.
- **The projection tables** (`edge`, `entity` on the Postgres tier). Retrieval
  needs plaintext — you can't full-text-search ciphertext — so the *derived*
  read model holds fact text (and its embeddings) in the clear. `forget()`
  deletes the subject's rows in the same transaction, so the live database is
  clean; but a backup taken before the shred contains those plaintext rows. Projections are
  **rebuildable state** — `rebuild()` regenerates them from the event log — so
  the policy is simple: **exclude `edge` and `entity` from backups** entirely
  (there is nothing in them a restore needs), which puts them in the same
  policy bucket as the keyring.

This is a property of every crypto-shred system that also has to be searchable,
not an Attestari quirk — we'd rather you read it here than discover it in an audit.

One more boundary concerns running processes rather than storage. Each process
keeps its current projection, decrypted, in memory between requests. The process
that runs `forget()` drops the subject from it at once; any other worker drops
them on its next read, before it answers anything. So no read returns erased
content after the forget commits, but an idle worker can hold it in memory until
it next reads or restarts. Crypto-shred's guarantee covers storage and backups,
not the memory of a live process.

Crypto-shred requires encryption enabled — pass an `EnvelopeCipher` (as the
demo does) or set `ATTESTARI_KEK`; this works with **either** the in-memory or
the Postgres store, so the demo proves it end-to-end with no database. With no
cipher (the zero-dependency default), `forget()` is a logical delete plus
certificate — the content is dropped from all reads but not cryptographically
shredded. The same goes for anyone with messages recorded before the KEK was
set: those stay plain text in the log, the certificate is unsigned, and the
evidence bundle calls the erasure *logical*.

---

## 3. Bi-temporal time-travel — correct without erasing; query the past

**The threat.** A user moves cities, changes employer, corrects a typo. Naive
memory overwrites the old value and the history is gone — you can't answer "what
did the system believe on date D?" for an audit or a dispute.

**What we prove.**

```
today  -> where do they live       Berlin
as_of 2022 -> where did they        Toronto
timeline retains history            ['Toronto', 'Berlin']
```

**Why it holds.** Facts carry **valid-time** (`valid_from`/`valid_to`, true-in-world)
separate from **system-time** (`recorded_at`, when Attestari learned it). A correction
*supersedes* rather than deletes: the old fact's window is closed, the new one
opens, and both remain in the timeline. `search(..., as_of=D)` filters to what was
valid at instant D.

**Honest boundary.** Time-travel answers reflect what was *recorded*; it is not a
prediction of unrecorded past state. `as_of` slices valid time only: "what did the
system believe at time T?" (a query over `recorded_at`) isn't exposed yet, though
system time is stored on every fact. Extraction quality bounds what facts exist to
travel over (see the LOCOMO retrieval eval for that signal).

---

## Why this is the wedge

| Property | Attestari | supermemory / Mem0 / Zep |
|---|---|---|
| Provable deletion + certificate (GDPR Art. 17) | ✅ crypto-shred | ✗ (auto-expiry ≠ proof) |
| Tamper-evident audit (edit/insert/delete caught) | ✅ hash chain + content check | ✗ |
| Bi-temporal "what was true on date D?" | ✅ | partial (Zep temporal graph) |
| Runs on plain Postgres, no graph DB, vendor-neutral | ✅ | ✗ |

The retrieval-accuracy race (LOCOMO/LongMemEval) is crowded and well-funded.
*Auditable, provably deletable* memory on neutral infrastructure is the axis the
leaders don't compete on — and the one a bank, hospital, or insurer under the EU
AI Act actually has to buy. This page is the proof you can hand them.
