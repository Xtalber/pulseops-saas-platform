"""Tenant isolation & auth tests for PulseOps SaaS Platform."""
from fastapi.testclient import TestClient
from src.api import app
from src.auth import hash_password, verify_password

client = TestClient(app)


def test_password_hashing():
    h = hash_password("StrongP@ss99")
    assert verify_password("StrongP@ss99", h)


def test_tenant_isolation():
    t1 = client.post("/api/v1/auth/demo-token?tenant_id=acme&username=alice").json()["access_token"]
    t2 = client.post("/api/v1/auth/demo-token?tenant_id=beta&username=bob").json()["access_token"]
    client.post("/api/v1/incidents", json={"title": "DB latency spike", "severity": "SEV1"}, headers={"Authorization": f"Bearer {t1}"})
    r2 = client.get("/api/v1/incidents", headers={"Authorization": f"Bearer {t2}"}).json()
    assert len(r2["incidents"]) == 0
