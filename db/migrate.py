"""Apply SQL migrations in order, then set the app role's password.
Run from the project root:   python -m db.migrate"""
from __future__ import annotations

from pathlib import Path

from psycopg2 import sql as pgsql

from core.config import APP_DB_ROLE, load_settings
from core.db import connect_owner

MIGRATIONS = Path(__file__).resolve().parent / "migrations"


def main() -> None:
    s = load_settings()
    conn = connect_owner(s)
    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"
            )
            cur.execute("SELECT version FROM schema_migrations")
            applied = {r[0] for r in cur.fetchall()}

        for path in sorted(MIGRATIONS.glob("*.sql")):
            if path.stem in applied:
                print(f"skip     {path.name} (already applied)")
                continue
            with conn, conn.cursor() as cur:
                cur.execute(path.read_text(encoding="utf-8"))
                cur.execute("INSERT INTO schema_migrations (version) VALUES (%s)", (path.stem,))
            print(f"applied  {path.name}")

        # Role exists after migration 001; (re)set LOGIN + password from .env every run.
        with conn, conn.cursor() as cur:
            cur.execute(
                pgsql.SQL("ALTER ROLE {} WITH LOGIN PASSWORD {}").format(
                    pgsql.Identifier(APP_DB_ROLE), pgsql.Literal(s.app_db_password)
                )
            )
        print(f"ready    role {APP_DB_ROLE} can log in")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
