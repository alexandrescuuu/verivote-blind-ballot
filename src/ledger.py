import hashlib
import json
import sqlite3
import time
from pathlib import Path
import random
import secrets


class ElectionLedger:
    """SQLite persistence for voter registry, nullifiers, and SHA-256 hash-chained votes."""

    def __init__(self, db_path: str = "election.db"):
        self.db_path = Path(db_path)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS voters (
                    voter_id TEXT PRIMARY KEY,
                    secret_pin_hash TEXT NOT NULL,
                    ballot_issued INTEGER NOT NULL DEFAULT 0
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS ballots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    nullifier TEXT UNIQUE NOT NULL,
                    candidate TEXT NOT NULL,
                    timestamp REAL NOT NULL,
                    prev_hash TEXT NOT NULL,
                    block_hash TEXT NOT NULL
                )
            """)

    def register_voter(self, voter_id: str, pin: str) -> bool:
        pin_hash = hashlib.sha256(pin.encode("utf-8")).hexdigest()
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO voters (voter_id, secret_pin_hash, ballot_issued) VALUES (?, ?, 0)",
                    (voter_id, pin_hash),
                )
            return True
        except sqlite3.IntegrityError:
            return False

    def authorize_and_mark_voter(self, voter_id: str, pin: str) -> str:
        pin_hash = hashlib.sha256(pin.encode("utf-8")).hexdigest()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT secret_pin_hash, ballot_issued FROM voters WHERE voter_id = ?",
                (voter_id,),
            ).fetchone()

            if not row or row["secret_pin_hash"] != pin_hash:
                return "INVALID_CREDENTIALS"
            if row["ballot_issued"] == 1:
                return "ALREADY_ISSUED"

            conn.execute("UPDATE voters SET ballot_issued = 1 WHERE voter_id = ?", (voter_id,))
            return "OK"

    def cast_anonymous_vote(self, token_hex: str, candidate: str) -> dict:
        nullifier = hashlib.sha256(token_hex.encode("utf-8")).hexdigest()
        now = time.time()

        with self._connect() as conn:
            existing = conn.execute("SELECT 1 FROM ballots WHERE nullifier = ?", (nullifier,)).fetchone()
            if existing:
                raise ValueError("Duplicate ballot detected (nullifier already spent).")

            last = conn.execute("SELECT block_hash FROM ballots ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = last["block_hash"] if last else "0" * 64

            payload = json.dumps(
                {"nullifier": nullifier, "candidate": candidate, "timestamp": now, "prev_hash": prev_hash},
                sort_keys=True,
            ).encode("utf-8")
            block_hash = hashlib.sha256(payload).hexdigest()

            conn.execute(
                "INSERT INTO ballots (nullifier, candidate, timestamp, prev_hash, block_hash) VALUES (?, ?, ?, ?, ?)",
                (nullifier, candidate, now, prev_hash, block_hash),
            )

        return {"nullifier": nullifier, "candidate": candidate, "block_hash": block_hash}

    def tally_and_audit(self) -> dict:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM ballots ORDER BY id ASC").fetchall()

        counts: dict[str, int] = {}
        expected_prev = "0" * 64
        chain_valid = True

        for r in rows:
            counts[r["candidate"]] = counts.get(r["candidate"], 0) + 1
            if r["prev_hash"] != expected_prev:
                chain_valid = False
            payload = json.dumps(
                {
                    "nullifier": r["nullifier"],
                    "candidate": r["candidate"],
                    "timestamp": r["timestamp"],
                    "prev_hash": r["prev_hash"],
                },
                sort_keys=True,
            ).encode("utf-8")
            if hashlib.sha256(payload).hexdigest() != r["block_hash"]:
                chain_valid = False
            expected_prev = r["block_hash"]

        return {
            "total_votes": len(rows),
            "chain_integrity_valid": chain_valid,
            "results": counts,
        }

    def seed_large_election(self, total_voters: int = 5000, turnout_rate: float = 0.85, seed: int = 42) -> dict:
        """Populates the database with thousands of registered voters and hash-chained ballots."""
        rng = random.Random(seed)
        candidates = ["Alice_Popescu", "Bogdan_Ionescu", "Elena_Dumitrescu"]
        weights = [0.44, 0.34, 0.22]

        voters_batch = []
        for i in range(1, total_voters + 1):
            voter_id = f"RO-{100000 + i}"
            pin_hash = hashlib.sha256(f"pin-{i}".encode("utf-8")).hexdigest()
            voted = 1 if rng.random() < turnout_rate else 0
            voters_batch.append((voter_id, pin_hash, voted))

        with self._connect() as conn:
            conn.executemany(
                "INSERT OR IGNORE INTO voters (voter_id, secret_pin_hash, ballot_issued) VALUES (?, ?, ?)",
                voters_batch,
            )

            last = conn.execute("SELECT block_hash FROM ballots ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = last["block_hash"] if last else "0" * 64

            ballots_batch = []
            cast_count = sum(v[2] for v in voters_batch)
            base_time = time.time() - cast_count

            for idx in range(cast_count):
                token_hex = secrets.token_hex(32)
                nullifier = hashlib.sha256(token_hex.encode("utf-8")).hexdigest()
                candidate = rng.choices(candidates, weights=weights, k=1)[0]
                ts = round(base_time + idx, 3)

                payload = json.dumps(
                    {"nullifier": nullifier, "candidate": candidate, "timestamp": ts, "prev_hash": prev_hash},
                    sort_keys=True,
                ).encode("utf-8")
                block_hash = hashlib.sha256(payload).hexdigest()
                ballots_batch.append((nullifier, candidate, ts, prev_hash, block_hash))
                prev_hash = block_hash

            conn.executemany(
                "INSERT INTO ballots (nullifier, candidate, timestamp, prev_hash, block_hash) VALUES (?, ?, ?, ?, ?)",
                ballots_batch,
            )

        return {
            "registered_voters": total_voters,
            "ballots_cast": cast_count,
            "turnout_pct": round((cast_count / total_voters) * 100, 2),
        }
