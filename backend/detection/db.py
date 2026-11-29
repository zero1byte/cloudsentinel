"""Shared PostgreSQL connection pool (psycopg 3).

autocommit=True: single statements commit immediately; multi-statement units
use `with conn.transaction():` explicitly.
"""
from __future__ import annotations

import logging
from typing import Optional

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from .config import Settings

log = logging.getLogger("detection.db")
_pool: Optional[ConnectionPool] = None


def init_pool(settings: Optional[Settings] = None) -> ConnectionPool:
    global _pool
    if _pool is None:
        s = settings or Settings.from_env()
        _pool = ConnectionPool(
            s.database_url, min_size=1, max_size=10,
            kwargs={"autocommit": True, "row_factory": dict_row},
            open=False,
        )
        _pool.open(wait=True, timeout=15)
        log.info("database pool ready")
    return _pool


def get_pool() -> ConnectionPool:
    return init_pool()


def close_pool() -> None:
    global _pool
    if _pool is not None:
        _pool.close()
        _pool = None
