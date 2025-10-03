# services/gateway.py
from flask import Flask, request, jsonify
from services.key_manager import KeyManager
from services.monitor import SecurityMonitor
from services.transaction_services import TransactionProcessor

app = Flask(__name__)

key_manager = KeyManager()
monitor = SecurityMonitor()
processor = TransactionProcessor()

@app.route("/transaction", methods=["POST"])
def handle_transaction():
    try:
        encrypted_payload = request.json.get("data")
        decrypted_data = key_manager.decrypt_payload(encrypted_payload)

        txn_id = decrypted_data.get("txn_id")
        amount = decrypted_data.get("amount")
        user_id = decrypted_data.get("user_id")

        # Run transaction processor
        result = processor.process_transaction(decrypted_data)

        # Log & Monitor
        if result.get("risk_score", 0) > 0.8:
            monitor.log_alert("HIGH_RISK", f"Suspicious txn {txn_id} from user {user_id}")

        return jsonify({"status": "success", "result": result})
    except Exception as e:
        monitor.log_alert("GATEWAY_ERROR", str(e))
        return jsonify({"status": "error", "message": str(e)}), 400

if __name__ == "__main__":
    app.run(port=5000, debug=True)
