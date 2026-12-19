from app.api.deps import get_reports_dir
from app.main import app


def test_generate_report_endpoint_returns_report(client, tmp_path):
    app.dependency_overrides[get_reports_dir] = lambda: tmp_path

    response = client.post(
        "/api/reports/generate",
        json={"scenario_id": "safe-cutover"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["security_status"] == "safe"
    assert body["report"]["planner"] is not None
    assert body["report"]["transition"] is not None

    listing = client.get("/api/reports")
    assert listing.status_code == 200
    assert listing.json()["reports"][0]["title"] == "Safe cutover with the role path removed"

    detail = client.get(f"/api/reports/{body['id']}")
    assert detail.status_code == 200
    assert detail.json()["id"] == body["id"]


def test_static_scenario_report_has_no_planner(client, tmp_path):
    app.dependency_overrides[get_reports_dir] = lambda: tmp_path

    response = client.post(
        "/api/reports/generate",
        json={"scenario_id": "compromised-employee", "include_planner": True},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["report"]["planner"] is None
    assert body["report"]["transition"] is None


def test_generate_unknown_scenario_returns_404(client, tmp_path):
    app.dependency_overrides[get_reports_dir] = lambda: tmp_path

    response = client.post(
        "/api/reports/generate",
        json={"scenario_id": "does-not-exist"},
    )

    assert response.status_code == 404