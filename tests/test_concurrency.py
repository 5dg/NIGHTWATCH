import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from fastapi.testclient import TestClient

from nightwatch_api.main import app

WRITERS = 8
ROUNDS = 25


@pytest.fixture
def frequent_thread_switches():
    interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    yield
    sys.setswitchinterval(interval)


def test_concurrent_submissions_and_reads_stay_consistent(frequent_thread_switches):
    barrier = Barrier(WRITERS + 1)

    def write(writer):
        client = TestClient(app)
        records = []
        for round_number in range(ROUNDS):
            barrier.wait(timeout=30)
            response = client.post(
                "/api/assets",
                json={
                    "scope_domain": "example.com",
                    "asset": f"host-{round_number}.example.com",
                    "asset_type": "web_service",
                    "authorized_scope": True,
                    "source": f"writer-{writer}",
                },
            )
            assert response.status_code == 201
            records.append(response.json())
        return records

    def read():
        client = TestClient(app)
        for _ in range(ROUNDS):
            barrier.wait(timeout=30)
            inventory = client.get("/api/assets").json()
            current = {item["asset"]: item["id"] for item in inventory["assets"]}
            newest = {item["asset"]: item["id"] for item in reversed(inventory["items"])}
            assert inventory["total"] == len(inventory["items"])
            assert inventory["summary"]["assets_observed"] == len(inventory["assets"])
            assert current == newest

    with ThreadPoolExecutor(WRITERS + 1) as pool:
        reader = pool.submit(read)
        written = list(pool.map(write, range(WRITERS)))
        reader.result()

    for observations in zip(*written, strict=True):
        assert sum(item["change"]["is_new_asset"] for item in observations) == 1
        assert len({item["change"]["previous_observation_id"] for item in observations}) == WRITERS

    inventory = TestClient(app).get("/api/assets").json()
    assert inventory["total"] == WRITERS * ROUNDS
    assert inventory["summary"]["assets_observed"] == ROUNDS
