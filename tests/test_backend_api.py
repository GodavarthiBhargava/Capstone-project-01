"""Comprehensive test suite for the Day 4 FastAPI backend and PostgreSQL integration."""

import pytest
from fastapi.testclient import TestClient
from backend.app.main import app
from backend.app.database import check_db_connection


@pytest.fixture(scope="module")
def client():
    """Create a TestClient instance for testing API endpoints."""
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(scope="module")
def total_findings(client):
    """Live finding count.

    The database is populated by real scans launched from the UI, so this
    suite asserts API contracts and invariants rather than fixed totals.
    """
    return client.get("/api/summary").json()["total"]


# 1. Database connection verification
def test_database_connection():
    """Verify that PostgreSQL is connected and operational."""
    assert check_db_connection() is True


# 2. GET /api/health
def test_api_health(client, total_findings):
    """Verify backend health endpoint reports 'ok' and database 'connected'."""
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["database"] == "connected"
    assert data["total_findings"] == total_findings


# 3. GET /api/findings pagination
def test_api_findings_pagination(client, total_findings):
    """Verify findings listing with pagination."""
    import math

    response = client.get("/api/findings?page=1&page_size=20")
    assert response.status_code == 200
    data = response.json()
    assert "items" in data
    assert "total" in data
    assert data["total"] == total_findings
    assert len(data["items"]) == min(20, total_findings)
    assert data["page"] == 1
    assert data["page_size"] == 20
    assert data["total_pages"] == math.ceil(total_findings / 20)


# 4. GET /api/findings default sort by ai_risk_score desc
def test_api_findings_default_sort(client):
    """Verify default sorting is by AI Risk Score descending."""
    response = client.get("/api/findings?page=1&page_size=10")
    assert response.status_code == 200
    items = response.json()["items"]
    scores = [item["ai_risk_score"] for item in items]
    assert scores == sorted(scores, reverse=True)


# 5. GET /api/findings with priority filter
def test_api_findings_priority_filter(client):
    """Verify filtering by priority."""
    for priority in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        response = client.get(f"/api/findings?priority={priority}")
        assert response.status_code == 200
        items = response.json()["items"]
        for item in items:
            assert item["priority"].upper() == priority


# 6. GET /api/findings with severity filter
def test_api_findings_severity_filter(client):
    """Verify filtering by severity."""
    response = client.get("/api/findings?severity=CRITICAL")
    assert response.status_code == 200
    items = response.json()["items"]
    for item in items:
        assert item["severity"].upper() == "CRITICAL"


# 7. GET /api/findings with scanner filter
def test_api_findings_scanner_filter(client, total_findings):
    """Verify filtering by scanner narrows the result set correctly."""
    response = client.get("/api/findings?scanner=semgrep")
    assert response.status_code == 200
    data = response.json()
    assert 0 < data["total"] <= total_findings
    for item in data["items"]:
        assert item["scanner"].lower() == "semgrep"


# 8. GET /api/findings search
def test_api_findings_search(client):
    """Verify search across finding IDs, titles, packages, and descriptions."""
    # Derive the term from a real record so the test does not depend on any
    # particular repository having been scanned.
    seed = client.get("/api/findings?page=1&page_size=1").json()["items"][0]
    term = (seed.get("package_name") or seed["title"].split()[0]).lower()

    response = client.get("/api/findings", params={"search": term})
    assert response.status_code == 200
    data = response.json()
    assert data["total"] > 0
    for item in data["items"]:
        searchable_text = f"{item['title']} {item['description']} {item['package_name']} {item['finding_id']}".lower()
        assert term in searchable_text


# 9. GET /api/findings invalid sort parameter
def test_api_findings_invalid_sort(client):
    """Verify invalid sort_by or sort_order returns 400."""
    response = client.get("/api/findings?sort_by=non_existent_column")
    assert response.status_code == 400
    assert "Invalid sort_by field" in response.json()["detail"]

    response = client.get("/api/findings?sort_order=sideways")
    assert response.status_code == 400
    assert "Invalid sort_order parameter" in response.json()["detail"]


# 10. GET /api/findings/{id}
def test_api_findings_get_by_id(client):
    """Verify retrieving a single finding by finding_id."""
    # First get a real finding_id
    list_resp = client.get("/api/findings?page=1&page_size=1")
    finding_id = list_resp.json()["items"][0]["finding_id"]

    detail_resp = client.get(f"/api/findings/{finding_id}")
    assert detail_resp.status_code == 200
    finding = detail_resp.json()
    assert finding["finding_id"] == finding_id
    assert "ai_risk_score" in finding
    assert "risk_features" in finding
    assert "cvss" in finding


# 11. GET /api/findings/{id} not found
def test_api_findings_not_found(client):
    """Verify non-existent finding ID returns 404."""
    response = client.get("/api/findings/NON_EXISTENT_ID_999999")
    assert response.status_code == 404
    assert "not found" in response.json()["detail"].lower()


# 12. GET /api/findings/top
def test_api_findings_top(client):
    """Verify top findings endpoint returns sorted list."""
    response = client.get("/api/findings/top?limit=5")
    assert response.status_code == 200
    items = response.json()
    assert len(items) == 5
    scores = [item["ai_risk_score"] for item in items]
    assert scores == sorted(scores, reverse=True)


# 13. GET /api/summary and category balance
def test_api_summary_metrics(client, total_findings):
    """Verify the priority buckets exactly partition the total finding count."""
    response = client.get("/api/summary")
    assert response.status_code == 200
    data = response.json()

    assert data["total"] == total_findings
    for bucket in ("critical", "high", "medium", "low"):
        assert data[bucket] >= 0

    # Invariant: Critical + High + Medium + Low == Total
    sum_priorities = data["critical"] + data["high"] + data["medium"] + data["low"]
    assert sum_priorities == data["total"]

    assert data["average_ai_risk_score"] > 0
    assert data["average_cvss"] > 0
    assert "scanners_count" in data
    assert sum(data["scanners_count"].values()) == total_findings


# 14. GET /api/statistics/priority
def test_api_statistics_priority(client, total_findings):
    """Verify priority distribution endpoint."""
    response = client.get("/api/statistics/priority")
    assert response.status_code == 200
    items = response.json()
    assert len(items) == 4
    names = [item["name"] for item in items]
    assert names == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    total_val = sum(item["value"] for item in items)
    assert total_val == total_findings


# 15. GET /api/statistics/scanners
def test_api_statistics_scanners(client, total_findings):
    """Verify scanner statistics cover every finding exactly once."""
    response = client.get("/api/statistics/scanners")
    assert response.status_code == 200
    items = response.json()
    scanners = {item["name"]: item["value"] for item in items}
    assert scanners, "expected at least one scanner to be represented"
    assert set(scanners).issubset({"semgrep", "trivy", "npm-audit", "trufflehog"})
    assert sum(scanners.values()) == total_findings
