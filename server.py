from flask import Flask, request, jsonify
import os, base64

app = Flask(__name__)

# In-memory storage
clients = {}
nonces = {}
transactions = {}

@app.route("/register", methods=["POST"])
def register():
    data = request.json
    client_id = data["client_id"]
    pub_key = data["public_key_b64"]
    clients[client_id] = pub_key
    return jsonify({"client_id": client_id, "status": "registered"})

@app.route("/nonce/<client_id>", methods=["GET"])
def get_nonce(client_id):
    if client_id not in clients:
        return jsonify({"error": "Unknown client"}), 400
    nonce = base64.b64encode(os.urandom(16)).decode("utf-8")
    nonces[client_id] = nonce
    return jsonify({"nonce": nonce})

@app.route("/transaction", methods=["POST"])
def transaction():
    data = request.json
    client_id = data["client_id"]

    if client_id not in clients:
        return jsonify({"error": "Unknown client"}), 400

    # basic nonce check
    if data["nonce"] != nonces.get(client_id):
        return jsonify({"error": "Invalid nonce"}), 400

    tx_id = data["idempotency_key"]
    if tx_id in transactions:
        return jsonify({"status": "duplicate", "tx_id": tx_id})

    transactions[tx_id] = data["tx_body"]

    return jsonify({"status": "accepted", "tx_id": tx_id})

if __name__ == "__main__":
    app.run(debug=True)
