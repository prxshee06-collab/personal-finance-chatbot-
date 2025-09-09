import requests, os
from security import (
    generate_keypair, export_private_key_b64, export_public_key_b64,
    load_private_key_b64, message_to_sign, sign, new_nonce, now_ts
)

SERVER = "http://127.0.0.1:5000"
KEY_FILE = "client_key.txt"

# 🔑 Load or generate keys
if os.path.exists(KEY_FILE):
    with open(KEY_FILE, "r") as f:
        priv_b64 = f.read().strip()
    priv = load_private_key_b64(priv_b64)
    pub_b64 = export_public_key_b64(priv.public_key())
else:
    priv, pub = generate_keypair()
    priv_b64 = export_private_key_b64(priv)
    pub_b64 = export_public_key_b64(pub)
    with open(KEY_FILE, "w") as f:
        f.write(priv_b64)

# 1. Register client
client_id = "client-001"
print("== Register client ==")
resp = requests.post(f"{SERVER}/register", json={
    "client_id": client_id,
    "public_key_b64": pub_b64
})
print(resp.json())

# 2. Get nonce
resp = requests.get(f"{SERVER}/nonce/{client_id}")
print("== Raw nonce response ==", resp.status_code, resp.text)
nonce_data = resp.json()
nonce = nonce_data["nonce"]
print("== Nonce ==", nonce)

# 3. Build transaction
tx = {"amount": 100, "to": "alice"}
ts = now_ts()
idem_key = new_nonce()

# 4. Build message and sign
msg = message_to_sign(tx, nonce, ts, idem_key)
sig = sign(priv, msg)

# 5. Send transaction
print("== Send transaction ==")
resp = requests.post(f"{SERVER}/transaction", json={
    "client_id": client_id,
    "tx_body": tx,
    "nonce": nonce,
    "ts": ts,
    "idempotency_key": idem_key,
    "signature": sig
})
print(resp.json())
