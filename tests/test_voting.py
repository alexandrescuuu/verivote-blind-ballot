from fastapi.testclient import TestClient
from src.api import create_app
from src.crypto_ballot import VoterClientCrypto

def test_blind_signature_voting_flow(tmp_path):
    client = TestClient(create_app(db_path=str(tmp_path / "test_election.db")))

    # 1. Fetch Election Authority RSA public key
    pub = client.get("/authority/public-key").json()
    n = int(pub["n_hex"], 16)
    e = int(pub["e"])

    # 2. Register eligible voter & blind ballot token locally
    assert client.post("/voters/register", json={"voter_id": "RO-1001", "pin": "9876"}).status_code == 200
    token_hex, blinded_int, r = VoterClientCrypto.prepare_blinded_ballot(n, e)

    # 3. Request blind signature (Authority never sees token_hex)
    sign_resp = client.post("/ballots/issue-blind-signature", json={
        "voter_id": "RO-1001",
        "pin": "9876",
        "blinded_message_hex": hex(blinded_int)[2:],
    })
    assert sign_resp.status_code == 200

    # 4. Unblind signature and cast unlinkable anonymous vote
    unblinded_sig = VoterClientCrypto.unblind_signature(int(sign_resp.json()["blinded_signature_hex"], 16), r, n)
    vote_resp = client.post("/ballots/cast", json={
        "token_hex": token_hex,
        "signature_hex": hex(unblinded_sig)[2:],
        "candidate": "Alice_Popescu",
    })
    assert vote_resp.status_code == 200

    # 5. Double-voting must be rejected
    dup_resp = client.post("/ballots/cast", json={
        "token_hex": token_hex,
        "signature_hex": hex(unblinded_sig)[2:],
        "candidate": "Bogdan_Ionescu",
    })
    assert dup_resp.status_code == 409

    # 6. Verify hash-chained audit ledger integrity
    results = client.get("/results").json()
    assert results["total_votes"] == 1
    assert results["chain_integrity_valid"] is True
    assert results["results"]["Alice_Popescu"] == 1
