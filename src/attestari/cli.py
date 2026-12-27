"""`attestari` command-line entry point.

- `attestari verify`: re-check the tamper-evident audit chain (and, with
  ``--user``, a subject's erasure) against the current ledger, exiting non-zero
  on any mismatch so it drops straight into CI and audit scripts. With
  ``--head``, also check that a head hash recorded earlier is still part of
  this history: the way to notice a rewrite of the whole chain.
- `attestari evidence`: write a regulator-facing evidence bundle
  (``evidence.json`` + ``EVIDENCE.md``) re-derived from the live ledger — the
  audit head hash, the erasure register re-checked now, and persisted deletion
  certificates where the tier keeps them. See ``auditor/`` for who this is for.

The ledger is found the way the server and the MCP server find theirs:
``ATTESTARI_DATABASE_URL`` for Postgres, else the SQLite file at
``ATTESTARI_SQLITE_PATH`` (default ``~/.attestari/attestari.db``). It is opened
read-only. Exit codes: 0 everything holds, 1 a check failed, 2 the check could
not be made (no ledger there, or a KEK is needed).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import warnings
from pathlib import Path

from ._erasure import check_erasures
from .audit import GENESIS
from .crypto import EncryptionKeyError
from .store_sqlite import DEFAULT_PATH, SQLiteEventStore

_MIN_HEAD = 12  # hex digits; enough that a prefix names one entry


def _open_memory():
    from .memory import Memory

    # Without the KEK the chain and erasures can still be checked, so the
    # store's warning about it would only be noise here: --deep says it outright.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        if dsn := os.environ.get("ATTESTARI_DATABASE_URL"):
            from .embed import HashEmbedder
            from .store_postgres import PostgresEventStore, PostgresProjectionBackend

            store = PostgresEventStore(dsn, read_only=True)
            embedder = HashEmbedder()
            backend = PostgresProjectionBackend(store, embedder)
            return Memory(store=store, embedder=embedder, backend=backend)
        path = os.environ.get("ATTESTARI_SQLITE_PATH") or DEFAULT_PATH
        return Memory(store=SQLiteEventStore(path, read_only=True))


def _check_head(mem, recorded: str) -> bool:
    """Is a head hash someone wrote down earlier still an entry of this chain?"""
    wanted = recorded.strip().rstrip("…").lower()
    if len(wanted) < _MIN_HEAD:
        print(f"recorded head -> too short to check; give at least {_MIN_HEAD} characters")
        return False
    if GENESIS.startswith(wanted):
        print("recorded head -> recorded while the ledger was empty, so it says nothing about it")
        return True
    for entry in mem.store.audit_entries():
        if entry.entry_hash.startswith(wanted):
            print(f"recorded head -> still on the chain, at seq {entry.seq}")
            return True
    print("recorded head -> NOT on the chain: the history before it was rewritten, or this is "
          "another ledger")
    return False


def _cmd_verify(mem, *, user: str | None, deep: bool, head: str | None = None) -> int:
    """Print the verification result; return 0 if everything holds, 1 otherwise."""
    report = mem.verify_audit(deep=deep)
    label = "audit deep" if deep else "audit chain"
    if report.ok:
        print(f"{label} -> ok=True, {report.entries} entries, head {report.head}")
    else:
        print(f"{label} -> ok=False — BROKEN at seq {report.broken_at} ({report.entries} entries)")
    ok = report.ok
    if head is not None:
        ok = _check_head(mem, head) and ok

    # A subject's erasure claim is only trustworthy on an intact chain, so we
    # always report the chain first, then the per-subject check on top of it.
    if user is not None:
        if mem.is_forgotten(user):
            check = check_erasures(mem, [user])[user]
            print(f"subject {user!r} -> {check.describe()} (forget on record)")
            ok = ok and check.complete
        else:
            print(f"subject {user!r} -> NOT erased — no forget on record for this subject")
            ok = False

    return 0 if ok else 1


def _cmd_evidence(mem, *, out: str, deep: bool) -> int:
    """Write the evidence bundle; return 0 only if everything in it holds."""
    from .evidence import build_evidence, render_markdown

    bundle = build_evidence(mem, deep=deep)
    directory = Path(out)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "evidence.json").write_text(json.dumps(bundle, indent=2) + "\n")
    (directory / "EVIDENCE.md").write_text(render_markdown(bundle))

    v = bundle["verification"]
    erased = sum(1 for row in bundle["erasures"] if row["erased"])
    print(f"wrote {directory / 'evidence.json'} and {directory / 'EVIDENCE.md'}")
    print(f"  chain -> ok={v['ok']}, {v['entries']} entries, head {v['head']}")
    print(f"  erasures -> {erased}/{len(bundle['erasures'])} complete")
    if not bundle["ok"]:
        print("  RESULT: FAIL — see EVIDENCE.md for the failing check(s)")
    logical = sum(1 for row in bundle["erasures"] if row["method"] == "logical")
    if logical:
        print(f"  note -> {logical} erasure(s) are logical only: no KEK was set when the "
              "messages were recorded")
    return 0 if bundle["ok"] else 1


def main(argv: list[str] | None = None, *, memory=None) -> int:
    parser = argparse.ArgumentParser(prog="attestari", description="Attestari command-line tools.")
    sub = parser.add_subparsers(dest="command")
    v = sub.add_parser(
        "verify",
        help="Re-check the audit chain (and optionally a subject's erasure) against the current ledger.",
    )
    v.add_argument(
        "--user", metavar="SUBJECT_ID", help="Also verify this subject's data is provably erased."
    )
    v.add_argument(
        "--deep",
        action="store_true",
        help="Deep check: re-hash stored content, not just the chain links. Needs ATTESTARI_KEK "
        "if the ledger is encrypted.",
    )
    v.add_argument(
        "--head",
        metavar="HASH",
        help="Also check that this head hash, recorded earlier, is still part of the history.",
    )

    e = sub.add_parser(
        "evidence",
        help="Write an evidence bundle (evidence.json + EVIDENCE.md) for an auditor or DPO.",
    )
    e.add_argument(
        "--out",
        metavar="DIR",
        default=".",
        help="Directory to write the bundle into (created if missing; default: current).",
    )
    e.add_argument(
        "--deep",
        action="store_true",
        help="Deep check: re-hash stored content, not just the chain links. Needs ATTESTARI_KEK "
        "if the ledger is encrypted.",
    )

    args = parser.parse_args(argv)
    if args.command not in ("verify", "evidence"):
        parser.print_help()
        return 2

    try:
        mem = memory if memory is not None else _open_memory()
        if args.command == "evidence":
            return _cmd_evidence(mem, out=args.out, deep=args.deep)
        return _cmd_verify(mem, user=args.user, deep=args.deep, head=args.head)
    except FileNotFoundError as exc:
        print(
            f"attestari: {exc}. Set ATTESTARI_SQLITE_PATH to the ledger's file, or "
            "ATTESTARI_DATABASE_URL for Postgres.",
            file=sys.stderr,
        )
    except (EncryptionKeyError, ImportError) as exc:
        print(f"attestari: {exc}", file=sys.stderr)
    return 2


if __name__ == "__main__":  # pragma: no cover - entrypoint
    raise SystemExit(main())
