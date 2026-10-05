"""
Basic Flask web UI for ScamFlow.

Run with:
    python scamFlow/scamFlow_backend/flask_server.py
Then open http://127.0.0.1:5000 in a browser.
"""
import os
import sys
from datetime import datetime

from flask import Flask, jsonify, render_template, request

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, REPO_ROOT)

from scamflow import build_report, write_report  # noqa: E402

# instance of flask application
app = Flask(__name__)


# home route — serves the analyzer page
@app.route("/")
def index():
    return render_template("home.html")


@app.route("/api/analyze", methods=["POST"])
def analyze():
    raw_email = None
    base_name = None

    if "file" in request.files and request.files["file"].filename:
        uploaded = request.files["file"]
        raw_email = uploaded.read().decode("utf-8", errors="replace")
        base_name = os.path.splitext(os.path.basename(uploaded.filename))[0]
    else:
        payload = request.get_json(silent=True) or {}
        raw_email = payload.get("raw_email", "")
        base_name = f"pasted_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

    if not raw_email or not raw_email.strip():
        return jsonify({"error": "No email content provided."}), 400

    report = build_report(raw_email)
    out_path = write_report(report, base_name, "json")
    report["_saved_to"] = os.path.relpath(out_path, REPO_ROOT)
    return jsonify(report)


if __name__ == '__main__':
    app.run(debug=True, port=5000)
