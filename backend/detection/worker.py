"""Detection + correlation worker.

    python -m detection.worker                 # loop forever
    python -m detection.worker --once          # single cycle (good for testing)
    python -m detection.worker --from-now      # ignore historical events on first run
    python -m detection.worker --lookback-minutes 1440   # re-scan a day of event time
Run from the `backend/` directory.
"""
from __future__ import annotations

import argparse
import dataclasses
import logging
import os
import signal
import time

import psycopg

from .config import Settings
from .correlation import Correlator
from .db import close_pool, init_pool
from .engine import DetectionEngine

log = logging.getLogger("detection.worker")


def setup_logging() -> None:
    logging.basicConfig(
        level=getattr(logging, os.getenv("LOG_LEVEL", "INFO").upper(), logging.INFO),
        format="%(asctime)s %(levelname)-7s %(name)s:%(lineno)d  %(message)s", datefmt="%H:%M:%S")
    for noisy in ("psycopg.pool", "urllib3", "botocore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--from-now", action="store_true")
    ap.add_argument("--lookback-minutes", type=int)
    args = ap.parse_args()

    setup_logging()
    settings = Settings.from_env()
    if args.from_now:
        settings = dataclasses.replace(settings, start_from="now")
    if args.lookback_minutes:
        settings = dataclasses.replace(settings, lookback_minutes=args.lookback_minutes)

    pool = init_pool(settings)
    engine, correlator = DetectionEngine(pool, settings), Correlator(pool, settings)

    stop = {"flag": False}
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.update(flag=True))

    log.info("worker started (interval=%ss, lookback=%smin)", settings.detect_interval_s, settings.lookback_minutes)
    while not stop["flag"]:
        try:
            engine.run_once()
            correlator.run_once()
        except psycopg.OperationalError:
            log.exception("database problem; retrying in 5s")
            time.sleep(5)
        except Exception:
            log.exception("cycle failed; continuing")
        if args.once:
            break
        for _ in range(settings.detect_interval_s):
            if stop["flag"]:
                break
            time.sleep(1)
    close_pool()
    log.info("worker stopped")


if __name__ == "__main__":
    main()
