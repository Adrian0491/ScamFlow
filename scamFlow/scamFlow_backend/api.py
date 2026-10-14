"""
FastAPI service for ScamFlow. The Angular frontend (scamFlow/frontend) talks to it under /api.

Run with:
    python -m uvicorn scamFlow.scamFlow_backend.api:app --port 5000
or run the whole stack with `docker compose up --build`. Interactive docs: /docs
"""
import os
import re
import sys
from datetime import datetime
from typing import Dict, List

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException as StarletteHTTPException

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, REPO_ROOT)

from scamflow import build_report, write_report  # noqa: E402
from scamFlow.core.analytics import charts, graph, loader  # noqa: E402
from scamFlow.scamFlow_backend.schemas import (  # noqa: E402
    AnalysisDetail,
    AnalysisSummary,
    ChartsOverview,
    GraphData,
)

app = FastAPI(title="ScamFlow API")


# The frontend reads {"error": "..."}, so keep that body shape for every error response.
@app.exception_handler(StarletteHTTPException)
async def http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
    return JSONResponse({"error": exc.detail}, status_code=exc.status_code)


@app.exception_handler(RequestValidationError)
async def validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
    return JSONResponse({"error": "Invalid request."}, status_code=422)


def _safe_name(filename: str) -> str:
    """Reduce an uploaded file name to a safe report id (letters, digits, '.', '_' and '-')."""
    stem = os.path.splitext(os.path.basename(filename.replace("\\", "/")))[0]
    return re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._") or "upload"


def _run_pipeline(raw_email: str, base_name: str) -> Dict:
    report = build_report(raw_email)
    out_path = write_report(report, base_name, "json")
    report["_saved_to"] = os.path.relpath(out_path, REPO_ROOT)
    report["_id"] = base_name
    return report


@app.post("/api/analyze")
async def analyze(request: Request) -> Dict:
    raw_email = ""
    base_name = f"pasted_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

    if request.headers.get("content-type", "").startswith("multipart/form-data"):
        upload = (await request.form()).get("file")
        if isinstance(upload, UploadFile) and upload.filename:
            raw_email = (await upload.read()).decode("utf-8", errors="replace")
            base_name = _safe_name(upload.filename)
    else:
        try:
            payload = await request.json()
        except ValueError:
            payload = None
        if isinstance(payload, dict) and isinstance(payload.get("raw_email"), str):
            raw_email = payload["raw_email"]

    if not raw_email.strip():
        raise HTTPException(status_code=400, detail="No email content provided.")

    # The lookups block on DNS/WHOIS/HTTP, so keep them off the event loop.
    return await run_in_threadpool(_run_pipeline, raw_email, base_name)


@app.get("/api/analyses", response_model=List[AnalysisSummary])
def list_analyses() -> List[Dict]:
    return loader.list_summaries()


@app.get("/api/analyses/{report_id}", response_model=AnalysisDetail, response_model_exclude_unset=True)
def get_analysis(report_id: str) -> Dict:
    found = loader.get_detail(report_id)
    if found is None:
        raise HTTPException(status_code=404, detail="Analysis not found.")
    return found


@app.get("/api/charts", response_model=ChartsOverview)
def get_charts() -> Dict:
    return charts.overview(loader.list_summaries())


@app.get("/api/graph", response_model=GraphData)
def get_graph() -> Dict:
    return graph.build_graph([report for _, _, report in loader.load_reports()])
