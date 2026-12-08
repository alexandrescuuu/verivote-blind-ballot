from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from src.crypto_ballot import ElectionAuthorityKeys
from src.ledger import ElectionLedger

CANDIDATES = {"Alice_Popescu", "Bogdan_Ionescu", "Elena_Dumitrescu"}

class RegisterReq(BaseModel):
    voter_id: str
    pin: str

class BlindSignReq(BaseModel):
    voter_id: str
    pin: str
    blinded_message_hex: str

class CastVoteReq(BaseModel):
    token_hex: str
    signature_hex: str
    candidate: str

def create_app(db_path: str = "election.db") -> FastAPI:
    app = FastAPI(title="VeriVote Blind Ballot API", version="1.0.0")
    authority = ElectionAuthorityKeys(key_size=2048)
    ledger = ElectionLedger(db_path=db_path)

    @app.get("/authority/public-key")
    def get_public_key():
        return {"n_hex": hex(authority.n)[2:], "e": authority.e}

    @app.post("/voters/register")
    def register_voter(req: RegisterReq):
        if not ledger.register_voter(req.voter_id, req.pin):
            raise HTTPException(status_code=409, detail="Voter ID already registered")
        return {"status": "registered", "voter_id": req.voter_id}

    @app.post("/ballots/issue-blind-signature")
    def issue_blind_signature(req: BlindSignReq):
        status = ledger.authorize_and_mark_voter(req.voter_id, req.pin)
        if status == "INVALID_CREDENTIALS":
            raise HTTPException(status_code=401, detail="Invalid voter credentials")
        if status == "ALREADY_ISSUED":
            raise HTTPException(status_code=403, detail="Ballot already issued to this voter")

        blinded_int = int(req.blinded_message_hex, 16)
        signed_int = authority.sign_blinded_message(blinded_int)
        return {"blinded_signature_hex": hex(signed_int)[2:]}

    @app.post("/ballots/cast")
    def cast_vote(req: CastVoteReq):
        if req.candidate not in CANDIDATES:
            raise HTTPException(status_code=400, detail=f"Invalid candidate. Choose from {sorted(CANDIDATES)}")

        sig_int = int(req.signature_hex, 16)
        if not authority.verify_unblinded_token(req.token_hex, sig_int):
            raise HTTPException(status_code=401, detail="Invalid cryptographic ballot signature")

        try:
            receipt = ledger.cast_anonymous_vote(req.token_hex, req.candidate)
            return {"status": "accepted", **receipt}
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get("/results")
    def get_results():
        return ledger.tally_and_audit()

    return app

app = create_app()
