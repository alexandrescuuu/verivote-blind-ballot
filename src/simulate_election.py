import time
from src.ledger import ElectionLedger

def main():
    ledger = ElectionLedger("election.db")
    print("Seeding 5,000 registered voters and cryptographic ballots...")
    t0 = time.perf_counter()
    summary = ledger.seed_large_election(total_voters=5000, turnout_rate=0.86)
    elapsed = round(time.perf_counter() - t0, 3)

    audit = ledger.tally_and_audit()
    print(f"Done in {elapsed}s | Registered: {summary['registered_voters']} | Cast: {summary['ballots_cast']} ({summary['turnout_pct']}%)")
    print(f"SHA-256 Chain Integrity Valid: {audit['chain_integrity_valid']}")
    print(f"Results: {audit['results']}")

if __name__ == "__main__":
    main()
