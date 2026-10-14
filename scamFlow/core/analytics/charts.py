from typing import Dict, List

import pandas as pd

COLUMNS = ["analyzed_at", "sender_domain", "spf"]


def summaries_frame(summaries: List[Dict]) -> pd.DataFrame:
    frame = pd.DataFrame(summaries, columns=COLUMNS)
    frame["analyzed_at"] = pd.to_datetime(frame["analyzed_at"], errors="coerce", utc=True)
    return frame


def _ranked_counts(series: pd.Series) -> pd.Series:
    """Counts, highest first, with ties broken alphabetically so output is deterministic."""
    return series.dropna().value_counts().sort_index().sort_values(ascending=False, kind="stable")


def emails_per_domain(frame: pd.DataFrame, limit: int = 10) -> Dict[str, list]:
    counts = _ranked_counts(frame["sender_domain"]).head(limit)
    return {"labels": [str(label) for label in counts.index], "values": [int(v) for v in counts.values]}


def spf_results(frame: pd.DataFrame) -> List[Dict]:
    counts = _ranked_counts(frame["spf"])
    return [{"name": str(name), "value": int(value)} for name, value in counts.items()]


def timeline(frame: pd.DataFrame) -> Dict[str, list]:
    stamps = frame["analyzed_at"].dropna()
    if stamps.empty:
        return {"labels": [], "values": []}
    per_day = stamps.dt.floor("D").value_counts().sort_index()
    days = pd.date_range(per_day.index.min(), per_day.index.max(), freq="D")
    per_day = per_day.reindex(days, fill_value=0)
    return {"labels": [day.strftime("%Y-%m-%d") for day in per_day.index], "values": [int(v) for v in per_day.values]}


def overview(summaries: List[Dict]) -> Dict:
    frame = summaries_frame(summaries)
    return {
        "emails_per_domain": emails_per_domain(frame),
        "spf_results": spf_results(frame),
        "timeline": timeline(frame),
    }
