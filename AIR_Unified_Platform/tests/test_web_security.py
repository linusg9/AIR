"""The dashboard has no login, so it must only answer its own page on this
machine."""

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import app as air  # noqa: E402

HERE = "http://127.0.0.1:5000"


@pytest.fixture
def client():
    return air.app.test_client()


@pytest.mark.parametrize("base", [HERE, "http://localhost:5000"])
def test_local_page_is_served(client, base):
    assert client.get("/api/health", base_url=base).status_code == 200


@pytest.mark.parametrize("base", ["http://evil.example:5000", "http://192.168.1.20:5000"])
def test_other_host_names_are_refused(client, base):
    assert client.get("/api/health", base_url=base).status_code == 403


def test_other_machines_are_refused(client):
    res = client.get("/api/health", base_url=HERE, environ_overrides={"REMOTE_ADDR": "192.168.1.9"})
    assert res.status_code == 403


@pytest.mark.parametrize("headers", [{"Origin": "https://evil.example"}, {"Origin": "null"},
                                     {"Sec-Fetch-Site": "cross-site"}])
def test_other_sites_are_refused(client, headers):
    res = client.post("/api/scan/stop", base_url=HERE, headers=headers)
    assert res.status_code == 403


def test_own_page_may_change_things(client):
    res = client.post("/api/scan/stop", base_url=HERE, headers={"Origin": HERE})
    assert res.status_code == 200


def test_no_cors_headers(client):
    assert "Access-Control-Allow-Origin" not in client.get("/api/health", base_url=HERE).headers
