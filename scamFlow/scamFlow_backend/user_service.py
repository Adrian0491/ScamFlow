from datetime import datetime
from typing import Literal
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

AuthResult = Literal["pass", "fail", "softfail", "none"]
Verdict = Literal["scam", "suspicious", "clean"]
ReportStatus = Literal["pending", "sent", "acknowledged"]

class AuthChecks(BaseModel):
    spf: AuthResult
    dkim: AuthResult
    dmarc: AuthResult

class DomainIntel(BaseModel):
    domain: str
    registrar: str | None
    created: datetime | None
    age_days: int | None
    nameservers: list[str]
    mx: list[str]
    abuse_contact: str | None

class AnalysisSummary(BaseModel):
    id: str
    received_at: datetime
    sender: str
    subject: str
    verdict: Verdict
    score: int  # 0-100
    report_status: ReportStatus

class AnalysisDetail(AnalysisSummary):
    auth: AuthChecks
    domains: list[DomainIntel]
    urls: list[str]

app = FastAPI()

@app.get("/api/analyses", response_model=list[AnalysisSummary])
def list_analyses():
    pass# plug in wherever ScamFlow saves results

@app.get("/api/analyses/{analysis_id}", response_model=AnalysisDetail)
def get_analysis(analysis_id: str):
    analysis = []
    if not analysis:
        raise HTTPException(404, "Analysis not found")
    return analysis