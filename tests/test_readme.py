import json
import re
from pathlib import Path

from nightwatch_api.findings import SCORES
from nightwatch_api.main import MAX_ASSETS, MAX_HISTORY

README = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")


def test_scoring_table_matches_the_code():
    rows = re.findall(r"^\| `([a-z-]+?)(?:-<header>)?` \|[^|]*\| (\d+)", README, flags=re.MULTILINE)

    assert {finding: int(score) for finding, score in rows} == SCORES


def test_documented_limits_match_the_code():
    assert f"at most {MAX_ASSETS:,} assets" in README
    assert f"most recent {MAX_HISTORY:,} observations" in README


def test_documented_observation_keeps_its_score(client):
    observation = json.loads(re.search(r"-d '(\{.*?\})'", README, flags=re.DOTALL).group(1))

    record = client.post("/api/assets", json=observation).json()

    assert record["risk"]["score"] == 40
    assert record["risk"]["classification"] == "medium"
