"""Propose only verified, public regression metadata. Never publish databases."""
import argparse
import datetime as dt
import json
from pathlib import Path

import feed_lock as lock


def due(pins, now):
    # Check both clocks even when a previous pin has already expired.
    deadlines = {"trivy": lock.timestamp(pins["trivy"]["expires"]),
                 "grype": lock.timestamp(pins["grype"]["updated"]) + dt.timedelta(days=5)}
    return {key for key, end in deadlines.items() if end <= now + dt.timedelta(hours=12)}


def candidate(pins, prior, now):
    lock.validate(pins, now, prior)
    lock.require(pins != prior and not due(pins, now))
    return json.dumps(pins, separators=(",", ":"), ensure_ascii=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    prior = lock.decode(lock.LOCK.read_bytes())
    now = dt.datetime.now(dt.UTC)
    renew = due(prior, now)
    if not renew:
        lock.validate(prior, now)
        return
    updated = lock.propose(args.directory, prior, renew)
    print(candidate(updated, prior, dt.datetime.now(dt.UTC)))


if __name__ == "__main__":
    main()
