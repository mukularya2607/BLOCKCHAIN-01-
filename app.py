"""
EduChain - a tiny blockchain wallet + trading demo (for learning only, NOT real money).

What it shows
  * Wallets: keys are created in the BROWSER (WebCrypto, ECDSA P-256). The private key
    never leaves the browser; the server only sees public keys and signatures.
  * Transactions: signed in the browser, verified here, held in a pending pool.
  * Mining: proof-of-work puts pending transactions into a block (reward: 50 EDU).
  * Trading: buy/sell EDU against virtual USD at a simulated, randomly moving price.
  * Tamper-evidence: edit a block and watch validation fail.

Run:  pip install -r requirements.txt   then   python app.py   then open http://localhost:5000
"""
import hashlib
import itertools
import json
import re
import threading
import time
import random

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (decode_dss_signature,
                                                             encode_dss_signature)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from flask import Flask, jsonify, request

DIFFICULTY = 4          # hash must start with this many zeros (higher = slower mining)
REWARD = 50             # EDU paid to the miner of each block
START_USD = 10_000      # virtual cash every new wallet starts with
EXCHANGE_SUPPLY = 1_000_000

LOCK = threading.RLock()
app = Flask(__name__, static_folder="static", static_url_path="")


# ---------------------------------------------------------------- helpers
def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def address_of(pub_hex: str) -> str:
    """Wallet address = first 40 hex chars of SHA-256(public key bytes)."""
    return hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()[:40]


def tx_message(tx: dict) -> str:
    return f"{tx['sender']}|{tx['recipient']}|{tx['amount']}|{tx['timestamp']}"


def verify_tx(tx: dict):
    """Return None if the transaction is valid, otherwise an error string."""
    try:
        for k in ("sender", "pubkey", "recipient", "amount", "timestamp", "signature"):
            if k not in tx:
                return f"missing field: {k}"
        if type(tx["amount"]) is not int or tx["amount"] <= 0:
            return "amount must be a whole number greater than 0"
        if type(tx["timestamp"]) is not int:
            return "bad timestamp"
        if not re.fullmatch(r"[0-9a-f]{40}", str(tx["recipient"])):
            return "recipient must be a 40-character wallet address"
        if address_of(tx["pubkey"]) != tx["sender"]:
            return "public key does not match the sender address"
        if tx["sender"] == tx["recipient"]:
            return "you cannot send coins to yourself"
        pub = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), bytes.fromhex(tx["pubkey"]))
        raw = bytes.fromhex(tx["signature"])
        if len(raw) != 64:
            return "bad signature length"
        der = encode_dss_signature(int.from_bytes(raw[:32], "big"),
                                   int.from_bytes(raw[32:], "big"))
        pub.verify(der, tx_message(tx).encode(), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return "invalid signature"
    except Exception:
        return "malformed transaction"
    return None


# The exchange has its own key pair and holds the initial supply of coins.
EX_KEY = ec.generate_private_key(ec.SECP256R1())
EX_PUB_HEX = EX_KEY.public_key().public_bytes(
    Encoding.X962, PublicFormat.UncompressedPoint).hex()
EXCHANGE = address_of(EX_PUB_HEX)
_counter = itertools.count()


def exchange_sign(tx: dict) -> str:
    der = EX_KEY.sign(tx_message(tx).encode(), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()


# ---------------------------------------------------------------- blockchain
def hash_block(b: dict) -> str:
    body = {k: b[k] for k in ("index", "timestamp", "transactions", "previous_hash", "nonce")}
    return sha(json.dumps(body, sort_keys=True))


class Blockchain:
    def __init__(self):
        self.chain, self.pending, self.seen = [], [], set()
        genesis_tx = {"sender": "SYSTEM", "recipient": EXCHANGE,
                      "amount": EXCHANGE_SUPPLY, "timestamp": int(time.time() * 1000)}
        self._add_block([genesis_tx], "0" * 64)

    def _add_block(self, txs, prev_hash):
        block = {"index": len(self.chain), "timestamp": time.time(),
                 "transactions": txs, "previous_hash": prev_hash, "nonce": 0}
        while True:                                   # proof of work
            h = hash_block(block)
            if h.startswith("0" * DIFFICULTY):
                break
            block["nonce"] += 1
        block["hash"] = h
        self.chain.append(block)
        return block

    def confirmed(self, addr):
        bal = 0
        for b in self.chain:
            for t in b["transactions"]:
                if t["recipient"] == addr:
                    bal += t["amount"]
                if t["sender"] == addr:
                    bal -= t["amount"]
        return bal

    def pending_out(self, addr):
        return sum(t["amount"] for t in self.pending if t["sender"] == addr)

    def pending_in(self, addr):
        return sum(t["amount"] for t in self.pending if t["recipient"] == addr)

    def add_tx(self, tx):
        err = verify_tx(tx)
        if err:
            return err
        tid = sha(tx_message(tx) + tx["signature"])
        if tid in self.seen:
            return "duplicate transaction"
        if tx["amount"] > self.confirmed(tx["sender"]) - self.pending_out(tx["sender"]):
            return "insufficient balance (coins must be confirmed in a mined block first)"
        self.seen.add(tid)
        self.pending.append({k: tx[k] for k in
                             ("sender", "pubkey", "recipient", "amount", "timestamp", "signature")})
        return None

    def mine(self, miner):
        reward = {"sender": "SYSTEM", "recipient": miner, "amount": REWARD,
                  "timestamp": int(time.time() * 1000)}
        block = self._add_block(self.pending + [reward], self.chain[-1]["hash"])
        self.pending = []
        return block

    def validate(self):
        for i, b in enumerate(self.chain):
            if hash_block(b) != b["hash"]:
                return False, f"Block {i}: contents no longer match its hash (data was altered)."
            if not b["hash"].startswith("0" * DIFFICULTY):
                return False, f"Block {i}: proof of work is missing."
            if i > 0 and b["previous_hash"] != self.chain[i - 1]["hash"]:
                return False, f"Block {i}: link to block {i - 1} is broken."
            for t in b["transactions"]:
                if t["sender"] != "SYSTEM" and verify_tx(t):
                    return False, f"Block {i}: a transaction signature is invalid."
        return True, "Chain is valid: every block links to the one before it."


STATE = {}
MARKET = {"price": 100.0, "history": [100.0] * 40}


def reset_state():
    STATE["bc"] = Blockchain()
    STATE["usd"] = {}


reset_state()


def ticker():
    while True:
        time.sleep(3)
        with LOCK:
            p = MARKET["price"] * (1 + random.uniform(-0.02, 0.02))
            MARKET["price"] = max(10.0, round(p, 2))
            MARKET["history"] = (MARKET["history"] + [MARKET["price"]])[-60:]


threading.Thread(target=ticker, daemon=True).start()


# ---------------------------------------------------------------- API
def fail(msg, code=400):
    return jsonify({"error": msg}), code


def valid_addr(a):
    return isinstance(a, str) and re.fullmatch(r"[0-9a-f]{40}", a) is not None


@app.get("/")
def index():
    return app.send_static_file("index.html")


@app.get("/api/info")
def info():
    return jsonify({"exchange": EXCHANGE, "difficulty": DIFFICULTY, "reward": REWARD})


@app.post("/api/register")
def register():
    addr = (request.get_json(silent=True) or {}).get("address")
    if not valid_addr(addr):
        return fail("bad address")
    with LOCK:
        STATE["usd"].setdefault(addr, float(START_USD))
    return jsonify({"ok": True})


@app.get("/api/balance/<addr>")
def balance(addr):
    if not valid_addr(addr):
        return fail("bad address")
    with LOCK:
        bc = STATE["bc"]
        c, pin, pout = bc.confirmed(addr), bc.pending_in(addr), bc.pending_out(addr)
        return jsonify({"confirmed": c, "pending_in": pin, "pending_out": pout,
                        "spendable": c - pout, "usd": round(STATE["usd"].get(addr, 0.0), 2)})


@app.get("/api/market")
def market():
    with LOCK:
        return jsonify(MARKET)


@app.get("/api/chain")
def chain():
    with LOCK:
        bc = STATE["bc"]
        return jsonify({"chain": bc.chain, "pending": bc.pending})


@app.post("/api/transaction")
def transaction():
    tx = request.get_json(silent=True) or {}
    with LOCK:
        err = STATE["bc"].add_tx(tx)
    return fail(err) if err else jsonify({"ok": True})


@app.post("/api/buy")
def buy():
    data = request.get_json(silent=True) or {}
    addr, amount = data.get("address"), data.get("amount")
    if not valid_addr(addr) or type(amount) is not int or amount <= 0:
        return fail("enter a whole number of coins greater than 0")
    with LOCK:
        cost = round(MARKET["price"] * amount, 2)
        if STATE["usd"].get(addr, 0) < cost:
            return fail(f"not enough USD: this costs ${cost:,.2f}")
        tx = {"sender": EXCHANGE, "pubkey": EX_PUB_HEX, "recipient": addr, "amount": amount,
              "timestamp": int(time.time() * 1000) + next(_counter)}
        tx["signature"] = exchange_sign(tx)
        err = STATE["bc"].add_tx(tx)
        if err:
            return fail(err)
        STATE["usd"][addr] -= cost
    return jsonify({"ok": True, "cost": cost})


@app.post("/api/sell")
def sell():
    tx = request.get_json(silent=True) or {}
    with LOCK:
        if tx.get("recipient") != EXCHANGE:
            return fail("a sale must be sent to the exchange address")
        err = STATE["bc"].add_tx(tx)
        if err:
            return fail(err)
        proceeds = round(MARKET["price"] * tx["amount"], 2)
        STATE["usd"][tx["sender"]] = STATE["usd"].get(tx["sender"], 0.0) + proceeds
    return jsonify({"ok": True, "proceeds": proceeds})


@app.post("/api/mine")
def mine():
    miner = (request.get_json(silent=True) or {}).get("address")
    if not valid_addr(miner):
        return fail("bad address")
    with LOCK:
        block = STATE["bc"].mine(miner)
    return jsonify({"ok": True, "index": block["index"], "nonce": block["nonce"]})


@app.get("/api/validate")
def validate():
    with LOCK:
        ok, msg = STATE["bc"].validate()
    return jsonify({"valid": ok, "message": msg})


@app.post("/api/tamper")
def tamper():
    """Demo only: secretly change an amount inside an old block."""
    with LOCK:
        chain_ = STATE["bc"].chain
        b = chain_[1] if len(chain_) > 1 else chain_[0]
        b["transactions"][0]["amount"] += 1000
    return jsonify({"ok": True, "block": b["index"]})


@app.post("/api/reset")
def reset():
    with LOCK:
        reset_state()
    return jsonify({"ok": True})


if __name__ == "__main__":
    print("EduChain running at http://localhost:5000  (learning demo, not real money)")
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
