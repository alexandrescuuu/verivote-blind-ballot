# VeriVote Blind Ballot

![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/Framework-FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![Cryptography](https://img.shields.io/badge/Security-Cryptography-red?style=for-the-badge&logo=letsencrypt&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-Pytest-brightgreen?style=for-the-badge&logo=pytest&logoColor=white)

A cryptographically anonymous online voting system built with `FastAPI` and `SQLite`. Solves the core e-voting paradox — verifying voter eligibility without linking ballots to voter identities — using **RSA Blind Signatures (RFC 9474)**, nullifier double-vote prevention, and a **SHA-256 hash-chained audit ledger**.

---

## Key Features

- **Unlinkable Voter Anonymity (RSA Blind Signatures):** Voters locally blind a random ballot token (`m' = m * r^e mod N`) before requesting an authority signature. After unblinding (`s = s' * r^-1 mod N`), the vote is cast anonymously without exposing who requested the token.
- **One-Voter-One-Vote Enforcement:** Voter registry tracks issuance flags to block multiple ballot requests, while SHA-256 token nullifiers prevent ballot replay.
- **Tamper-Evident Audit Ledger:** Every cast vote is appended to a sequential SHA-256 hash chain (`prev_hash` -> `block_hash`) verifiable at `/results`.

---

## Cryptographic Voting Flow

    Voter Client                              Election Authority (FastAPI)
         │                                                 │
         │── 1. Authenticate + Blind Token (m * r^e) ─────►│ (Checks ID, marks issued,
         │◄─ 2. Blinded RSA Signature (s') ────────────────│  signs blinded token)
         │                                                 │
    [Unblind: s = s' * r^-1 mod N]                         │
         │                                                 │
         │── 3. Anonymous Vote (token, s, candidate) ─────►│ (Verifies RSA sig, checks
         │◄─ 4. Hash-Chained Ballot Receipt ───────────────│  nullifier, appends block)




