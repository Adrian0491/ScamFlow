import json
import os

from datetime import datetime
from typing import Dict, Optional

TRACKER_PATH = "scamFlow/JSON_Output/campaign_tracker.json"
MAX_TRACKED_SUBJECTS = 10


class CampaignTracker:
    """
    Tracks how often emails from the same sending domain have been seen,
    to help spot recurring scam campaigns rather than one-off messages.
    """
    def __init__(self, tracker_path: str = TRACKER_PATH):
        self.tracker_path = tracker_path

    def _load(self) -> Dict[str, Dict]:
        if os.path.isfile(self.tracker_path):
            try:
                with open(self.tracker_path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except (json.JSONDecodeError, OSError):
                return {}
        return {}

    def _save(self, data: Dict[str, Dict]) -> None:
        os.makedirs(os.path.dirname(self.tracker_path), exist_ok=True)
        with open(self.tracker_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4, ensure_ascii=False)

    def record(self, domain: Optional[str], subject: Optional[str] = None) -> Dict[str, Optional[str]]:
        """Record one more sighting of `domain` and return its running frequency stats."""
        if not domain:
            return {"Error": "No domain provided"}

        data = self._load()
        now = datetime.now().isoformat()
        entry = data.get(domain, {"count": 0, "first_seen": now, "last_seen": now, "subjects": []})

        entry["count"] += 1
        entry["last_seen"] = now
        if subject and subject not in entry["subjects"]:
            entry["subjects"] = (entry["subjects"] + [subject])[-MAX_TRACKED_SUBJECTS:]

        data[domain] = entry
        self._save(data)
        return {"Domain": domain, **entry}
