from flask import Flask, jsonify
import json
import os

app = Flask(__name__)

STATUS_FILE = "live_stats.json"

@app.route("/")
def home():
    return """
    <h2>SDN Intelligent Firewall Mobile Status</h2>
    <p>Use <a href="/status">/status</a> to see live JSON status.</p>
    """

@app.route("/status", methods=["GET"])
def get_status():
    if os.path.exists(STATUS_FILE):
        try:
            with open(STATUS_FILE, "r") as f:
                data = json.load(f)
            return jsonify(data)
        except Exception as e:
            return jsonify({
                "status": "ERROR",
                "message": str(e)
            }), 500

    return jsonify({
        "top_talker": "-",
        "packets_per_sec": 0,
        "bytes_per_sec": 0,
        "last_attack": "None",
        "last_warning": "None",
        "attack_log": [],
        "blocked_hosts": [],
        "suspicious_hosts": [],
        "trust_scores": {}
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
