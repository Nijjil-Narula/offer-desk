"""Database connections. Each public function in core manages its own transaction
(`with conn:` commits on success, rolls back on error), so pass in a connection that has
no half-finished work on it."""
from __future__ import annotations

import psycopg2
import psycopg2.extras

from .config import Settings

psycopg2.extras.register_uuid()


def connect_owner(s: Settings):
    if s.owner_db is None:
        raise RuntimeError("owner database credentials are not configured (POSTGRES_USER / POSTGRES_PASSWORD)")
    return psycopg2.connect(**s.owner_db)


def connect_app(s: Settings):
    return psycopg2.connect(**s.app_db)
