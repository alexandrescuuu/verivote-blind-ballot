import hashlib
import math
import secrets
from cryptography.hazmat.primitives.asymmetric import rsa

class ElectionAuthorityKeys:
    """RSA Blind Signature authority keys for unlinkable ballot issuance."""

    def __init__(self, key_size: int = 2048):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
        pub_numbers = private_key.public_key().public_numbers()
        priv_numbers = private_key.private_numbers()

        self.n: int = pub_numbers.n
        self.e: int = pub_numbers.e
        self._d: int = priv_numbers.d

    def sign_blinded_message(self, blinded_int: int) -> int:
        if not (1 < blinded_int < self.n):
            raise ValueError("Blinded message out of RSA modulus range.")
        return pow(blinded_int, self._d, self.n)

    def verify_unblinded_token(self, token_hex: str, signature_int: int) -> bool:
        msg_int = self.hash_token_to_int(token_hex, self.n)
        recovered = pow(signature_int, self.e, self.n)
        return secrets.compare_digest(str(msg_int), str(recovered))

    @staticmethod
    def hash_token_to_int(token_hex: str, n: int) -> int:
        digest = hashlib.sha256(token_hex.encode("utf-8")).digest()
        return int.from_bytes(digest, "big") % n

class VoterClientCrypto:
    """Client-side blinding and unblinding operations."""

    @staticmethod
    def prepare_blinded_ballot(n: int, e: int) -> tuple[str, int, int]:
        token_hex = secrets.token_hex(32)
        msg_int = ElectionAuthorityKeys.hash_token_to_int(token_hex, n)

        while True:
            r = secrets.randbelow(n - 2) + 2
            if math.gcd(r, n) == 1:
                break

        blinded_int = (msg_int * pow(r, e, n)) % n
        return token_hex, blinded_int, r

    @staticmethod
    def unblind_signature(blinded_sig_int: int, r: int, n: int) -> int:
        r_inv = pow(r, -1, n)
        return (blinded_sig_int * r_inv) % n
