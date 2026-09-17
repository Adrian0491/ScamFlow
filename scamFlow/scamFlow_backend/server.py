"""
ScamFlow Streamlit dashboard.

Run with:
    streamlit run scamFlow/scamFlow_backend/server.py
"""
import glob
import json
import os
import sys
from datetime import datetime

import streamlit as st

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, REPO_ROOT)

from scamflow import build_report, write_report  # noqa: E402

JSON_OUTPUT_DIR = os.path.join(REPO_ROOT, "scamFlow", "JSON_Output")

st.set_page_config(page_title="ScamFlow Dashboard", layout="wide")
st.title("ScamFlow — Scam Email Analysis Dashboard")

tab_analyze, tab_history, tab_campaigns = st.tabs(["Analyze", "Report History", "Campaigns"])

with tab_analyze:
    st.subheader("Analyze a suspicious email")
    uploaded = st.file_uploader("Upload a .eml/.log file", type=["eml", "log", "txt"])
    pasted = st.text_area("...or paste raw email/header text", height=200)
    output_format = st.radio("Report format", ["json", "csv"], horizontal=True)

    if st.button("Analyze", type="primary"):
        raw_email, base_name = None, None
        if uploaded is not None:
            raw_email = uploaded.read().decode("utf-8", errors="replace")
            base_name = os.path.splitext(uploaded.name)[0]
        elif pasted.strip():
            raw_email = pasted
            base_name = f"pasted_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        else:
            st.warning("Upload a file or paste email content first.")

        if raw_email:
            with st.spinner("Parsing and enriching..."):
                report = build_report(raw_email)
                out_path = write_report(report, base_name, output_format)
            st.success(f"Report saved to {os.path.relpath(out_path, REPO_ROOT)}")

            parsed = report.get("parsed", {})
            col1, col2 = st.columns(2)
            with col1:
                st.markdown("#### Headers")
                st.json(parsed)
            with col2:
                st.markdown("#### Links found")
                links = parsed.get("Links", [])
                st.write(links if links else "No links found.")

                flagged = (report.get("safe_browsing") or {}).get("Flagged")
                if flagged:
                    st.error(f"{len(flagged)} link(s) flagged by Safe Browsing")
                    st.json(flagged)

            sections = [
                ("DNS", "dns"),
                ("Reverse DNS", "reverse_dns"),
                ("IP Enrichment", "ip_enrichment"),
                ("Abuse Check", "abuse_check"),
                ("Geolocation", "geolocation"),
                ("WHOIS", "whois"),
                ("Safe Browsing", "safe_browsing"),
                ("Campaign Frequency", "campaign"),
            ]
            for label, key in sections:
                if key in report:
                    with st.expander(label, expanded=(key == "campaign")):
                        st.json(report[key])

with tab_history:
    st.subheader("Past reports")
    report_files = sorted(glob.glob(os.path.join(JSON_OUTPUT_DIR, "*_report.json")), reverse=True)
    if not report_files:
        st.info("No reports generated yet — analyze an email in the Analyze tab first.")
    for path in report_files:
        with st.expander(os.path.basename(path)):
            with open(path, "r", encoding="utf-8") as f:
                st.json(json.load(f))

with tab_campaigns:
    st.subheader("Recurring sender domains")
    tracker_path = os.path.join(JSON_OUTPUT_DIR, "campaign_tracker.json")
    if not os.path.isfile(tracker_path):
        st.info("No campaign data yet — analyze an email in the Analyze tab first.")
    else:
        with open(tracker_path, "r", encoding="utf-8") as f:
            campaigns = json.load(f)
        rows = [
            {"Domain": domain, **stats}
            for domain, stats in sorted(campaigns.items(), key=lambda kv: kv[1]["count"], reverse=True)
        ]
        st.dataframe(rows, use_container_width=True)
