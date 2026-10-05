import json

from scamFlow.scamFlow_parser.campaign_tracker import CampaignTracker, MAX_TRACKED_SUBJECTS


def test_first_record_creates_entry(tmp_path):
    tracker = CampaignTracker(str(tmp_path / "tracker.json"))

    result = tracker.record("scam.example", "Hello")

    assert result["Domain"] == "scam.example"
    assert result["count"] == 1
    assert result["subjects"] == ["Hello"]


def test_repeat_record_increments_count_and_keeps_first_seen(tmp_path):
    tracker = CampaignTracker(str(tmp_path / "tracker.json"))

    first = tracker.record("scam.example", "A")
    second = tracker.record("scam.example", "B")

    assert second["count"] == 2
    assert second["first_seen"] == first["first_seen"]
    assert second["subjects"] == ["A", "B"]


def test_duplicate_subject_not_added_twice(tmp_path):
    tracker = CampaignTracker(str(tmp_path / "tracker.json"))

    tracker.record("scam.example", "Same")
    result = tracker.record("scam.example", "Same")

    assert result["count"] == 2
    assert result["subjects"] == ["Same"]


def test_subjects_capped_at_max(tmp_path):
    tracker = CampaignTracker(str(tmp_path / "tracker.json"))

    for i in range(MAX_TRACKED_SUBJECTS + 5):
        result = tracker.record("scam.example", f"subject {i}")

    assert len(result["subjects"]) == MAX_TRACKED_SUBJECTS
    assert result["subjects"][-1] == f"subject {MAX_TRACKED_SUBJECTS + 4}"


def test_missing_domain_returns_error(tmp_path):
    tracker = CampaignTracker(str(tmp_path / "tracker.json"))

    assert tracker.record(None) == {"Error": "No domain provided"}


def test_state_persists_to_file(tmp_path):
    path = tmp_path / "tracker.json"
    CampaignTracker(str(path)).record("scam.example", "A")

    with open(path, "r", encoding="utf-8") as f:
        saved = json.load(f)

    assert saved["scam.example"]["count"] == 1


def test_corrupt_tracker_file_is_treated_as_empty(tmp_path):
    path = tmp_path / "tracker.json"
    path.write_text("{not valid json", encoding="utf-8")

    result = CampaignTracker(str(path)).record("scam.example")

    assert result["count"] == 1
