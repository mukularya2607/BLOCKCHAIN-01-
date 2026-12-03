"""Quick self-test: simulates the browser (P-256 key, r||s signature) against the API."""
import hashlib, time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import app as A

c = A.app.test_client()
A.DIFFICULTY = 3

def wallet():
    k = ec.generate_private_key(ec.SECP256R1())
    pub = k.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint).hex()
    return k, pub, A.address_of(pub)

def sign(k, pub, sender, to, amt):
    ts = int(time.time() * 1000)
    tx = {"sender": sender, "pubkey": pub, "recipient": to, "amount": amt, "timestamp": ts}
    r, s = decode_dss_signature(k.sign(A.tx_message(tx).encode(), ec.ECDSA(hashes.SHA256())))
    tx["signature"] = (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()
    return tx

ka, pa, aa = wallet(); kb, pb, ab = wallet()
for a in (aa, ab): assert c.post("/api/register", json={"address": a}).status_code == 200
assert c.post("/api/buy", json={"address": aa, "amount": 10}).status_code == 200
assert c.get(f"/api/balance/{aa}").json["spendable"] == 0            # still pending
assert c.post("/api/mine", json={"address": aa}).status_code == 200
b = c.get(f"/api/balance/{aa}").json; assert b["confirmed"] == 60, b  # 10 bought + 50 reward
tx = sign(ka, pa, aa, ab, 5); assert c.post("/api/transaction", json=tx).status_code == 200
assert c.post("/api/transaction", json=tx).status_code == 400        # replay rejected
bad = sign(ka, pa, aa, ab, 5); bad["amount"] = 50
assert c.post("/api/transaction", json=bad).status_code == 400       # forged amount rejected
assert c.post("/api/transaction", json=sign(ka, pa, aa, ab, 9999)).status_code == 400  # overspend
assert c.post("/api/mine", json={"address": ab}).status_code == 200
assert c.get(f"/api/balance/{ab}").json["confirmed"] == 55
assert c.post("/api/sell", json=sign(kb, pb, ab, A.EXCHANGE, 5)).status_code == 200
assert c.get("/api/validate").json["valid"] is True
c.post("/api/tamper"); v = c.get("/api/validate").json; assert v["valid"] is False, v
print("all checks passed:", v["message"])
