"""
Flask API for ScamFlow. The Angular frontend (scamFlow/frontend) talks to it under /api.

Run with:
    python scamFlow/scamFlow_backend/flask_server.py
or run the whole stack with `docker compose up --build`.
"""
import os
import sys
from datetime import datetime

from flask import Flask, jsonify, request
from werkzeug.utils import secure_filename

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, REPO_ROOT)

from scamflow import build_report, write_report  # noqa: E402
from scamFlow.core.analytics import charts, graph, loader  # noqa: E402

# instance of flask application
app = Flask(__name__)
# Keep the pipeline's own key order (From, Reply-To, Subject, ...) instead of sorting A-Z.
app.json.sort_keys = False


@app.route("/api/analyze", methods=["POST"])
def analyze():
    raw_email = None
    base_name = None

    if "file" in request.files and request.files["file"].filename:
        uploaded = request.files["file"]
        raw_email = uploaded.read().decode("utf-8", errors="replace")
        base_name = secure_filename(os.path.splitext(os.path.basename(uploaded.filename))[0]) or "upload"
    else:
        payload = request.get_json(silent=True) or {}
        raw_email = payload.get("raw_email", "")
        base_name = f"pasted_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

    if not raw_email or not raw_email.strip():
        return jsonify({"error": "No email content provided."}), 400

    report = build_report(raw_email)
    out_path = write_report(report, base_name, "json")
    report["_saved_to"] = os.path.relpath(out_path, REPO_ROOT)
    report["_id"] = base_name
    return jsonify(report)


@app.route("/api/analyses")
def list_analyses():
    return jsonify(loader.list_summaries())


@app.route("/api/analyses/<report_id>")
def get_analysis(report_id):
    found = loader.get_detail(report_id)
    if found is None:
        return jsonify({"error": "Analysis not found."}), 404
    return jsonify(found)


@app.route("/api/charts")
def get_charts():
    return jsonify(charts.overview(loader.list_summaries()))


@app.route("/api/graph")
def get_graph():
    return jsonify(graph.build_graph([report for _, _, report in loader.load_reports()]))


if __name__ == '__main__':
    app.run(debug=True, port=5000)
