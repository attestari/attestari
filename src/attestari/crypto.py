"""Envelope encryption for crypto-shred deletion.

The deletion story rests on a simple idea: encrypt each subject's PII at rest
with a per-subject **data encryption key (DEK)**, wrap that DEK under a root
**key encryption key (KEK)**, and store only the wrapped DEK. To *forget* a
subject you destroy their wrapped DEK — after which every ciphertext belonging to
them is unrecoverable, even though the (immutable) event rows physically remain.
The audit skeleton survives; the content does not.

Encryption is **opt-in**: with no `ATTESTARI_KEK` configured we return a `NullCipher`
(passthrough), so the default and zero-dependency paths are byte-for-byte
unchanged. Requires the `crypto` extra (`cryptography`) when enabled.

The DEK lifecycle (create → wrap → unwrap → shred) lives in one place — the
`KeyManager` — behind a `Keyring` port for where the wrapped DEKs rest (a dict
in memory, the `keyring` table in Postgres). Both event-store adapters delegate
to it, so "how we seal, encrypt, and shred" cannot drift between the two.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import os
import secrets
import warnings
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol

from .events import EpisodeIngested, Event, FactAsserted, SubjectForgotten
from .records import DeletionCertificate

_NONCE = 12  # AES-GCM nonce length

# Domain separation for the certificate-signing key derived from the KEK, so a
# signature can never be confused with (or replayed as) any other KEK use.
_CERT_SIGNING_INFO = b"attestari/certificate-signing/v1"
CERT_ALGORITHM = "hmac-sha256-kek-v1"

# Domain separation for the per-subject commitment key derived from a DEK. A
# keyed commitment ("k1:" + HMAC-SHA256) dies with the DEK: once the subject is
# shredded, a retained commitment can't be tested against a guessed value, which
# an unkeyed sha256 of a city or an employer can.
_COMMIT_INFO = b"attestari/commit/v1"
COMMIT_PREFIX = "k1:"


class EncryptionKeyError(ValueError):
    """`ATTESTARI_KEK` is missing, malformed, or not the key this ledger was
    encrypted under. Raised before anything is written."""


_KEY_MISSING = (
    "this ledger is encrypted and ATTESTARI_KEK is not set, so its content can't be "
    "read or added to; set the KEK it was created with"
)


def stored_in_clear(content_hash: str, payload: str) -> bool:
    """Is an episode's payload, exactly as stored, the plain text its hash
    commits to? True for a message recorded without a KEK. Needs no key."""
    if content_hash.startswith(COMMIT_PREFIX):
        return False
    return hashlib.sha256(payload.encode()).hexdigest() == content_hash


def _sealed(event: Event) -> bool:
    """Is this event's content, as stored, ciphertext with a keyed commitment?"""
    if isinstance(event, EpisodeIngested):
        return event.content_hash.startswith(COMMIT_PREFIX)
    return isinstance(event, FactAsserted) and event.object_hash is not None


@dataclass(frozen=True, slots=True)
class AtRest:
    """How a subject's messages sit in the log, read as stored (no KEK needed):
    how many are ciphertext, how many are plain text, and whether the data key
    that opens the ciphertext is still in the keyring."""

    sealed: int
    clear: int
    key: bool


def commitment_key(dek: bytes) -> bytes:
    """The subject's commitment key: derived from, and destroyed with, its DEK."""
    return hmac.new(dek, _COMMIT_INFO, hashlib.sha256).digest()


def keyed_commitment(key: bytes, text: str) -> str:
    """`k1:` + HMAC-SHA256 of `text` under a subject's commitment key."""
    return COMMIT_PREFIX + hmac.new(key, text.encode(), hashlib.sha256).hexdigest()


class NullCipher:
    """No-op cipher: storage stays plaintext (default when ATTESTARI_KEK is unset)."""

    enabled = False

    def new_dek(self) -> bytes:
        return b""

    def wrap(self, dek: bytes) -> bytes:
        return b""

    def unwrap(self, wrapped: bytes) -> bytes:
        return b""

    def encrypt(self, dek: bytes, text: str) -> str:
        return text

    def decrypt(self, dek: bytes, token: str) -> str:
        return token

    def sign(self, data: bytes) -> bytes:
        return b""  # no key material -> nothing to sign with

    def verify_signature(self, data: bytes, signature: bytes) -> bool:
        return False  # an unsigned deployment can never verify a signature


class EnvelopeCipher:
    """AES-256-GCM envelope encryption. DEKs encrypt content; the KEK wraps DEKs."""

    enabled = True

    def __init__(self, kek: bytes) -> None:
        if len(kek) not in (16, 24, 32):
            raise ValueError("KEK must be 16, 24, or 32 bytes (got %d)" % len(kek))
        self._kek = kek

    def new_dek(self) -> bytes:
        return secrets.token_bytes(32)

    def wrap(self, dek: bytes) -> bytes:
        return self._seal(self._kek, dek)

    def unwrap(self, wrapped: bytes) -> bytes:
        aead = self._aesgcm(self._kek)
        from cryptography.exceptions import InvalidTag

        try:
            return aead.decrypt(wrapped[:_NONCE], wrapped[_NONCE:], None)
        except InvalidTag as exc:
            raise EncryptionKeyError(
                "a data key in this ledger doesn't open with the current ATTESTARI_KEK: "
                "either the KEK is not the one the ledger was encrypted under, or the "
                "keyring was altered"
            ) from exc

    def encrypt(self, dek: bytes, text: str) -> str:
        return base64.b64encode(self._seal(dek, text.encode())).decode()

    def decrypt(self, dek: bytes, token: str) -> str:
        return self._open(dek, base64.b64decode(token)).decode()

    # --- signing (deletion certificates) ---

    def sign(self, data: bytes) -> bytes:
        """HMAC-SHA256 over `data` under a key *derived* from the KEK (domain-
        separated, so certificate signatures and content encryption can never
        cross). Symmetric by design: whoever holds the KEK can both issue and
        verify — the KEK already is the deployment's root of trust. Keep it in
        a KMS and the signature is as strong as the shred itself."""
        signing_key = hmac.new(self._kek, _CERT_SIGNING_INFO, hashlib.sha256).digest()
        return hmac.new(signing_key, data, hashlib.sha256).digest()

    def verify_signature(self, data: bytes, signature: bytes) -> bool:
        return hmac.compare_digest(self.sign(data), signature)

    # --- internals ---

    def _aesgcm(self, key: bytes):
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # lazy
        except ImportError as exc:
            raise ImportError(
                'ATTESTARI_KEK is set, but encryption needs the crypto extra: '
                'pip install "attestari[crypto]"'
            ) from exc

        return AESGCM(key)

    def _seal(self, key: bytes, plaintext: bytes) -> bytes:
        nonce = secrets.token_bytes(_NONCE)
        return nonce + self._aesgcm(key).encrypt(nonce, plaintext, None)

    def _open(self, key: bytes, blob: bytes) -> bytes:
        return self._aesgcm(key).decrypt(blob[:_NONCE], blob[_NONCE:], None)


class Keyring(Protocol):
    """Where wrapped DEKs live at rest.

    Adapters: a dict for the in-memory store, the `keyring` table for Postgres.
    """

    def get(self, subject_id: str) -> bytes | None: ...

    def put(self, subject_id: str, wrapped_dek: bytes) -> None: ...

    def delete(self, subject_id: str) -> None: ...

    def all(self) -> dict[str, bytes]: ...


class InMemoryKeyring:
    """Keyring adapter backed by a plain dict (the zero-dependency path)."""

    def __init__(self) -> None:
        self._wrapped: dict[str, bytes] = {}

    def get(self, subject_id: str) -> bytes | None:
        return self._wrapped.get(subject_id)

    def put(self, subject_id: str, wrapped_dek: bytes) -> None:
        self._wrapped[subject_id] = wrapped_dek

    def delete(self, subject_id: str) -> None:
        self._wrapped.pop(subject_id, None)

    def all(self) -> dict[str, bytes]:
        return dict(self._wrapped)

    def __contains__(self, subject_id: str) -> bool:
        return subject_id in self._wrapped


class KeyManager:
    """Per-subject key lifecycle: create/unwrap DEKs, the decrypt map for reads,
    and crypto-shred. This is the single definition of the deletion guarantee —
    the store adapters differ only in where bytes land, never in key semantics.
    """

    def __init__(self, cipher: NullCipher | EnvelopeCipher, keyring: Keyring) -> None:
        self.cipher = cipher
        self.keyring = keyring
        self._unwrapped: dict[bytes, bytes] = {}  # wrapped DEK -> DEK (per-process memo)
        self._kek_checked = False  # see _check_kek

    def dek_for(self, subject_id: str) -> bytes:
        """Get (or create + persist) the subject's data key, unwrapped.

        The keyring is read on every call, and writes call this inside the
        store's write transaction. A cache by subject could outlive the
        keyring row: a key minted by a write that then rolled back, or one
        another worker shredded, and the subject's next writes would be sealed
        under a key nothing stores. Only the unwrap is memoised, keyed by the
        wrapped bytes, which no other key shares."""
        wrapped = self.keyring.get(subject_id)
        if wrapped is None:
            self._check_kek()
            dek = self.cipher.new_dek()
            wrapped = self.cipher.wrap(dek)
            self.keyring.put(subject_id, wrapped)
            self._unwrapped[wrapped] = dek
        return self._unwrap(wrapped)

    def _check_kek(self) -> None:
        """Before minting a subject's first key, open one the ledger already
        holds. A key minted under the wrong KEK would be stored next to the
        others, and every read would fail under either KEK."""
        if not self._kek_checked:
            held = next(iter(self.keyring.all().values()), None)
            if held is not None:
                self._unwrap(held)
                self._kek_checked = True

    def _unwrap(self, wrapped: bytes) -> bytes:
        dek = self._unwrapped.get(wrapped)
        if dek is None:
            dek = self._unwrapped[wrapped] = self.cipher.unwrap(wrapped)
        return dek

    def live_deks(self) -> dict[str, bytes]:
        """All subjects whose DEK is intact (used to decrypt on read)."""
        if not self.cipher.enabled:
            return {}
        return {sid: self._unwrap(w) for sid, w in self.keyring.all().items()}

    def deks_for(self, subject_ids: set[str]) -> dict[str, bytes]:
        """The intact DEKs of these subjects, for reading. Never mints one."""
        if not self.cipher.enabled or not subject_ids:
            return {}
        if len(subject_ids) > 32:  # one query beats one per subject
            wrapped = {s: w for s, w in self.keyring.all().items() if s in subject_ids}
        else:
            wrapped = {s: w for s in subject_ids if (w := self.keyring.get(s)) is not None}
        return {s: self._unwrap(w) for s, w in wrapped.items()}

    def key_missing(self) -> bool:
        """Is this ledger encrypted, and opened without its KEK?"""
        return not self.cipher.enabled and bool(self.keyring.all())

    def warn_if_key_missing(self) -> None:
        if self.key_missing():
            warnings.warn(_KEY_MISSING, RuntimeWarning, stacklevel=4)

    def at_rest(self, subject_ids: set[str], stored: Iterable[Event]) -> dict[str, AtRest]:
        """`AtRest` for each of `subject_ids`, from the log's events as stored."""
        sealed = dict.fromkeys(subject_ids, 0)
        clear = dict.fromkeys(subject_ids, 0)
        for ev in stored:
            if isinstance(ev, EpisodeIngested) and ev.scope.subject_id in sealed:
                counts = clear if stored_in_clear(ev.content_hash, ev.payload) else sealed
                counts[ev.scope.subject_id] += 1
        keys = self.keyring.all()
        return {s: AtRest(sealed=sealed[s], clear=clear[s], key=s in keys) for s in subject_ids}

    def open(self, events: list[Event], *, audit: bool = False) -> list[Event]:
        """`events` as a reader sees them: episode payloads and fact objects
        decrypted, and those whose subject's key is gone (erased) left out.

        Messages recorded before the KEK was set are plain text in the log.
        They, and the facts extracted from them, are read as they are.

        Content that was altered no longer decrypts, which raises. With
        `audit=True` it is returned as stored instead, so that verification can
        report where it is. Without a KEK, `audit=True` also leaves out sealed
        content, as it is left out when the KEK is set and its key is gone."""
        if not self.cipher.enabled:
            return [ev for ev in events if not (audit and _sealed(ev))]
        clear = {
            ev.episode_id
            for ev in events
            if isinstance(ev, EpisodeIngested) and stored_in_clear(ev.content_hash, ev.payload)
        }
        deks = self.deks_for(
            {
                ev.scope.subject_id
                for ev in events
                if isinstance(ev, (EpisodeIngested, FactAsserted)) and ev.scope.subject_id
            }
        )
        out: list[Event] = []
        for ev in events:
            if isinstance(ev, EpisodeIngested) and ev.episode_id in clear:
                out.append(ev)
            elif (
                isinstance(ev, FactAsserted)
                and ev.object_hash is None
                and ev.source_episode_id in clear
            ):
                out.append(ev)
            elif isinstance(ev, EpisodeIngested) and ev.scope.subject_id:
                dek = deks.get(ev.scope.subject_id)
                if dek is None:
                    continue  # DEK destroyed -> subject erased: episode is unreadable
                out.append(dataclasses.replace(ev, payload=self._decrypt(dek, ev.payload, audit)))
            elif isinstance(ev, FactAsserted) and ev.scope.subject_id:
                dek = deks.get(ev.scope.subject_id)
                if dek is None:
                    continue  # source subject erased -> the fact is erased too
                out.append(dataclasses.replace(ev, object=self._decrypt(dek, ev.object, audit)))
            else:
                out.append(ev)
        return out

    def _decrypt(self, dek: bytes, token: str, audit: bool) -> str:
        try:
            return self.cipher.decrypt(dek, token)
        except Exception as exc:
            if audit:
                return token  # it won't match its commitment: see audit.verify
            exc.add_note(
                "stored content doesn't decrypt under its subject's key, so it was "
                "altered after it was written; `attestari verify --deep` reports where"
            )
            raise

    def shred(self, subject_id: str) -> None:
        """Destroy the subject's DEK — their ciphertext becomes unrecoverable."""
        wrapped = self.keyring.get(subject_id)
        self.keyring.delete(subject_id)
        if wrapped is not None:
            self._unwrapped.pop(wrapped, None)

    def encrypt_for(self, subject_id: str, text: str) -> str:
        """Encrypt `text` under the subject's DEK (creating the DEK if new)."""
        return self.cipher.encrypt(self.dek_for(subject_id), text)

    def commit(self, subject_id: str, text: str) -> str:
        """Keyed commitment to `text` under the subject's commitment key."""
        return keyed_commitment(commitment_key(self.dek_for(subject_id)), text)

    def commit_keys(self) -> dict[str, bytes]:
        """Commitment keys of every subject whose DEK is intact (deep verify)."""
        return {sid: commitment_key(dek) for sid, dek in self.live_deks().items()}

    def seal(self, event: Event) -> tuple[Event, Event]:
        """`(committed, stored)` for an event about to be appended.

        With encryption on and a subject in scope, the episode payload or fact
        object gets a keyed commitment (`content_hash` / `object_hash`) and the
        stored copy carries its ciphertext. The audit chain digests `committed`
        and the store persists `stored`. Anything else, and every event in an
        unencrypted deployment, passes through unchanged.

        Without the KEK, an encrypted ledger refuses new content: it would be
        stored as plain text beside the ciphertext.
        """
        if not self.cipher.enabled:
            if isinstance(event, (EpisodeIngested, FactAsserted)) and self.key_missing():
                raise EncryptionKeyError(f"{_KEY_MISSING}. Nothing was written")
            return event, event
        if isinstance(event, EpisodeIngested) and event.scope.subject_id:
            dek = self.dek_for(event.scope.subject_id)
            content_hash = keyed_commitment(commitment_key(dek), event.payload)
            committed = dataclasses.replace(event, content_hash=content_hash)
            stored = dataclasses.replace(committed, payload=self.cipher.encrypt(dek, event.payload))
            return committed, stored
        if isinstance(event, FactAsserted) and event.scope.subject_id:
            dek = self.dek_for(event.scope.subject_id)
            object_hash = keyed_commitment(commitment_key(dek), event.object)
            committed = dataclasses.replace(event, object_hash=object_hash)
            stored = dataclasses.replace(committed, object=self.cipher.encrypt(dek, event.object))
            return committed, stored
        return event, event

    def erased_refs(self, stored: list[Event]) -> set[str]:
        """Ids of episodes/facts whose content was **sanctioned-erased**: the
        subject's DEK is destroyed AND a `SubjectForgotten` tombstone is on the
        log. Deep audit verification skips exactly these entries; a destroyed
        key with no tombstone is deliberately NOT included, so a rogue key
        deletion fails verification instead of hiding."""
        tombstoned = {ev.subject_id for ev in stored if isinstance(ev, SubjectForgotten)}
        gone = tombstoned - set(self.keyring.all())
        out: set[str] = set()
        for ev in stored:
            if not self.cipher.enabled and not _sealed(ev):
                continue  # a logical delete: the content is still there to check
            if isinstance(ev, EpisodeIngested) and ev.scope.subject_id in gone:
                out.add(ev.episode_id)
            elif isinstance(ev, FactAsserted) and ev.scope.subject_id in gone:
                out.add(ev.fact_id)
        return out

    def reset_cache(self) -> None:
        """Drop the unwrapped-DEK memo (e.g. after a test truncate)."""
        self._unwrapped.clear()


def certificate_payload(cert: DeletionCertificate) -> bytes:
    """The canonical byte string a certificate's signature commits to.

    Version-prefixed and pipe-joined; the timestamp is committed as epoch
    microseconds (identical however the datetime is stored or rendered), the
    same convention the audit chain uses. Signature/algorithm themselves are
    excluded — they carry the commitment, they are not part of it.
    """
    issued_us = str(int(round(cert.issued_at.timestamp() * 1_000_000)))
    return "|".join(
        [
            "attestari-cert-v1",
            cert.certificate_id,
            cert.subject_id,
            cert.requested_by,
            str(cert.episodes_deleted),
            str(cert.facts_deleted),
            cert.manifest_hash,
            issued_us,
        ]
    ).encode()


def sign_certificate(
    cert: DeletionCertificate, cipher: NullCipher | EnvelopeCipher
) -> DeletionCertificate:
    """Return the certificate with `signature` + `algorithm` filled in.

    With encryption enabled the signature is HMAC-SHA256 over the canonical
    payload, under a key derived from the KEK — forging or altering a
    certificate requires the root key. With a NullCipher (no `ATTESTARI_KEK`)
    the certificate is returned unsigned (`signature=None`): a logical-delete
    deployment has no root of trust to sign with, and we don't pretend.
    """
    if not cipher.enabled:
        return cert
    sig = base64.b64encode(cipher.sign(certificate_payload(cert))).decode()
    return dataclasses.replace(cert, signature=sig, algorithm=CERT_ALGORITHM)


def verify_certificate(cert: DeletionCertificate, kek_b64: str) -> bool:
    """Auditor-facing check: does this certificate's signature verify under the
    deployment KEK (base64, as in `ATTESTARI_KEK`)? Recomputes the canonical
    payload from the certificate's own fields, so any altered field — counts,
    subject, manifest hash, timestamp — fails verification."""
    if not cert.signature or cert.algorithm != CERT_ALGORITHM:
        return False
    cipher = _cipher_from_b64(kek_b64)
    return cipher.verify_signature(certificate_payload(cert), base64.b64decode(cert.signature))


def cipher_from_env() -> NullCipher | EnvelopeCipher:
    """EnvelopeCipher if ATTESTARI_KEK (base64) is set, else a NullCipher."""
    kek_b64 = os.environ.get("ATTESTARI_KEK")
    if not kek_b64:
        return NullCipher()
    return _cipher_from_b64(kek_b64)


def _cipher_from_b64(kek_b64: str) -> EnvelopeCipher:
    try:
        return EnvelopeCipher(base64.b64decode(kek_b64))
    except ValueError as exc:  # not base64, or the wrong length
        raise EncryptionKeyError(
            "the KEK must be base64 of a 16, 24 or 32-byte key; make one with "
            '`python -c "from attestari import generate_kek; print(generate_kek())"`'
        ) from exc


def generate_kek() -> str:
    """A fresh base64 256-bit KEK (for `export ATTESTARI_KEK=...`)."""
    return base64.b64encode(secrets.token_bytes(32)).decode()
