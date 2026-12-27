"""Evidence bundle: a regulator-facing snapshot of the ledger's verifiable state.

`build_evidence()` re-derives everything from the live ledger at generation
time — it does not trust any previously exported artifact. The bundle contains
the audit-chain verification result (head hash included), an erasure register
(every `subject_forgotten` on record, each re-checked against the current
projection, the keyring and the log as stored), and the deletion certificates
where the storage tier persists them, with their signatures re-checked when the
KEK is available. `render_markdown()` turns the same bundle into a transcript a
DPO or auditor can read — including the commands to reproduce every claim
independently, which is the point: this is evidence because it can be
re-derived, not because we exported it.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from typing import Any

from . import __version__
from ._erasure import ErasureCheck, check_erasures
from .crypto import CERT_ALGORITHM, certificate_payload
from .events import SubjectForgotten
from .records import DeletionCertificate


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _signature_valid(memory, cert: DeletionCertificate) -> bool | None:
    """Does the certificate's signature hold? None when there is nothing to
    check: it was issued unsigned, or this process has no KEK."""
    cipher = getattr(memory.store, "cipher", None)
    if cert.signature is None or cipher is None or not cipher.enabled:
        return None
    if cert.algorithm != CERT_ALGORITHM:
        return False
    try:
        signature = base64.b64decode(cert.signature)
    except ValueError:
        return False
    return cipher.verify_signature(certificate_payload(cert), signature)


def build_evidence(memory, *, deep: bool = False) -> dict[str, Any]:
    """Assemble the bundle as a JSON-serialisable dict.

    `ok` is the auditor's one-glance answer: the chain holds, every recorded
    erasure is complete (no live facts remain for a forgotten subject, and
    their data key is gone), and no certificate's signature fails. Anything
    less is reported, not smoothed over. An erasure that was only logical
    passes, and says so in its `method`.
    """
    report = memory.verify_audit(deep=deep)

    # The erasure register: every forget on record, re-checked now. A repeated
    # forget of the same subject collapses to one row (latest request wins).
    forgets: dict[str, SubjectForgotten] = {}
    for event in memory.store.events():
        if isinstance(event, SubjectForgotten):
            forgets[event.subject_id] = event
    checks = check_erasures(memory, forgets)
    erasures: list[dict[str, Any]] = []
    for event in sorted(forgets.values(), key=lambda ev: ev.recorded_at):
        check = checks[event.subject_id]
        erasures.append(
            {
                "subject_id": event.subject_id,
                "requested_by": event.requested_by,
                "recorded_at": _iso(event.recorded_at),
                "erased": check.complete,
                "live_facts": check.live_facts,
                "method": check.method,
                "key_destroyed": check.key_destroyed,
                "messages_in_clear": check.messages_in_clear,
            }
        )

    # Signed certificates, where the tier persists them (Postgres). SQLite and
    # in-memory tiers hand the certificate to the caller at forget() time and
    # keep none — `certificates: null` reports that honestly rather than
    # implying an empty history.
    certificates: list[dict[str, Any]] | None = None
    read_certs = getattr(memory.backend, "certificates", None)
    if callable(read_certs):
        certificates = []
        for cert in read_certs():
            certificates.append(
                {
                    "certificate_id": cert.certificate_id,
                    "subject_id": cert.subject_id,
                    "requested_by": cert.requested_by,
                    "episodes_deleted": cert.episodes_deleted,
                    "facts_deleted": cert.facts_deleted,
                    "manifest_hash": cert.manifest_hash,
                    "issued_at": _iso(cert.issued_at),
                    "signature": cert.signature,
                    "algorithm": cert.algorithm,
                    "signature_valid": _signature_valid(memory, cert),
                }
            )

    return {
        "attestari_version": __version__,
        "generated_at": _iso(datetime.now(timezone.utc)),
        "store": type(memory.store).__name__,
        "verification": {
            "mode": "deep" if deep else "chain",
            "ok": report.ok,
            "entries": report.entries,
            "head": report.head,
            "broken_at": report.broken_at,
        },
        "erasures": erasures,
        "certificates": certificates,
        "ok": report.ok
        and all(row["erased"] for row in erasures)
        and all(cert["signature_valid"] is not False for cert in certificates or ()),
    }


def render_markdown(bundle: dict[str, Any]) -> str:
    """The human transcript of the same bundle, reproduction commands included."""
    v = bundle["verification"]
    chain_result = "intact" if v["ok"] else f"BROKEN at seq {v['broken_at']}"
    lines = [
        "# Attestari evidence bundle",
        "",
        f"Generated {bundle['generated_at']} by attestari {bundle['attestari_version']} "
        f"({bundle['store']}). Overall: **{'PASS' if bundle['ok'] else 'FAIL'}**.",
        "",
        "Every claim below was re-derived from the live ledger when this bundle was",
        "generated, and can be re-derived again by anyone with read access — see",
        "*Reproduce this yourself* at the end. Machine-readable copy: `evidence.json`.",
        "",
        "## 1. Audit-chain verification",
        "",
        f"- Mode: **{v['mode']}**"
        + ("" if v["mode"] == "deep" else " (link check; rerun with `--deep` to re-hash content)"),
        f"- Result: **{chain_result}**",
        f"- Entries: {v['entries']}",
        f"- Head hash: `{v['head']}`",
        "",
        "The head hash commits to the entire event history. Record it externally",
        "(ticket, email, timestamping service). It changes with every write, so later",
        "check that it is still part of the history: `attestari verify --head <hash>`",
        "fails if anything before it was rewritten.",
        "",
        "## 2. Erasure register",
        "",
    ]
    if bundle["erasures"]:
        lines += [
            "| Subject | Requested by | Recorded (UTC) | Status |",
            "|---|---|---|---|",
        ]
        for row in bundle["erasures"]:
            status = ErasureCheck(
                row["live_facts"], row["method"], row["key_destroyed"], row["messages_in_clear"]
            ).describe()
            if not row["erased"]:
                status = f"**{status}**"
            lines.append(
                f"| `{row['subject_id']}` | {row['requested_by']} | {row['recorded_at']} | {status} |"
            )
        if any(row["method"] == "logical" for row in bundle["erasures"]):
            lines += [
                "",
                "A *logical* erasure drops the subject from every read, but messages recorded",
                "while no KEK was set are still readable by anyone with access to the storage",
                "or a backup of it. It is not cryptographic erasure, and its certificate is",
                "unsigned.",
            ]
    else:
        lines.append("No erasure requests on record.")
    lines += ["", "## 3. Deletion certificates", ""]
    if bundle["certificates"] is None:
        lines.append(
            "This storage tier does not persist certificates (they are returned to the "
            "caller at `forget()` time). The erasure register above is re-verified "
            "against the current ledger, which is the stronger claim."
        )
    elif not bundle["certificates"]:
        lines.append("No certificates persisted.")
    else:
        lines += [
            "| Certificate | Subject | Episodes | Facts | Issued (UTC) | Signed |",
            "|---|---|---|---|---|---|",
        ]
        for cert in bundle["certificates"]:
            if not cert["signature"]:
                signed = "unsigned"
            elif cert["signature_valid"] is None:
                signed = f"{cert['algorithm']}, not checked (needs the KEK)"
            elif cert["signature_valid"]:
                signed = f"{cert['algorithm']}, valid"
            else:
                signed = "**INVALID — altered, or signed under another KEK**"
            lines.append(
                f"| `{cert['certificate_id'][:8]}…` | `{cert['subject_id']}` "
                f"| {cert['episodes_deleted']} | {cert['facts_deleted']} "
                f"| {cert['issued_at']} | {signed} |"
            )
    lines += [
        "",
        "## Reproduce this yourself",
        "",
        "```bash",
        'pip install "attestari[crypto,postgres]"',
        "attestari verify                 # re-check the chain",
        "attestari verify --head <hash>   # is a head recorded earlier still part of it?",
        "attestari verify --user <id>     # re-check one subject's erasure",
        "attestari verify --deep          # also re-hash every stored message and fact",
        "attestari evidence --deep        # regenerate this bundle",
        "```",
        "",
        "Point `ATTESTARI_DATABASE_URL` at the deployment's Postgres, or",
        "`ATTESTARI_SQLITE_PATH` at its SQLite file. The ledger is opened read-only, and",
        "read access is enough for the chain, a recorded head and an erasure. `--deep` and",
        "certificate signatures also need the deployment's `ATTESTARI_KEK` when the ledger",
        "is encrypted, because the content is checked against keyed hashes.",
        "",
    ]
    return "\n".join(lines)
