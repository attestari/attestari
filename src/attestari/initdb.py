"""Apply the Attestari schema to a Postgres database — no repo clone needed.

The schema ships inside the package (`attestari/db/schema.sql`), so a pip-only
install can stand up the durable tier against *any* Postgres (managed, local,
or the bundled docker-compose one):

    python -m attestari.initdb postgresql://user:pass@host:5432/dbname
    # or, with ATTESTARI_DATABASE_URL already set:
    python -m attestari.initdb

To keep several ledgers apart in one database (one per tenant, say), give each
a schema of its own and name it first in the DSN's search_path, with `public`
after it. The extensions belong in `public`, where every schema can use them:

    psql "$DSN" -c 'CREATE EXTENSION IF NOT EXISTS vector' \
                -c 'CREATE EXTENSION IF NOT EXISTS pg_trgm' -c 'CREATE SCHEMA tenant_a'
    python -m attestari.initdb "$DSN?options=-csearch_path%3Dtenant_a,public"

Use the same DSN, search_path included, with `Memory.postgres()`.

Idempotent: the schema uses CREATE ... IF NOT EXISTS plus lightweight ALTER
migrations, so re-running against an existing database is safe. Requires the
`postgres` extra (psycopg) and a server with the pgvector extension available
(e.g. the pgvector/pgvector image).
"""

from __future__ import annotations

import importlib.resources
import os
import re
import sys


def schema_sql() -> str:
    """The packaged Postgres schema (single source of truth: attestari/db/schema.sql)."""
    return importlib.resources.files("attestari").joinpath("db/schema.sql").read_text()


def _redact(dsn: str) -> str:
    return re.sub(r"://([^:/@]+):[^@]*@", r"://\1:***@", dsn)


def init_db(dsn: str) -> None:
    """Apply the schema to `dsn`. Raises on connection/DDL errors."""
    try:
        import psycopg  # the `postgres` extra; imported lazily
    except ImportError as exc:
        raise ImportError(
            'initdb needs the postgres extra: pip install "attestari[postgres]"'
        ) from exc

    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(schema_sql())


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    dsn = args[0] if args else os.environ.get("ATTESTARI_DATABASE_URL")
    if not dsn:
        print(
            "usage: python -m attestari.initdb [DSN]\n"
            "       (or set ATTESTARI_DATABASE_URL)",
            file=sys.stderr,
        )
        return 2
    init_db(dsn)
    print(f"attestari schema applied to {_redact(dsn)}")
    return 0


if __name__ == "__main__":  # pragma: no cover - entrypoint
    raise SystemExit(main())
