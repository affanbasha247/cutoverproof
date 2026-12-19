from app.main import app


def test_transition_endpoint_returns_real_stages(client):
    response = client.post(
        "/api/transitions/simulate",
        json={"scenario_id": "safe-cutover"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "SAFE"
    assert body["stages"]
    assert body["metrics"]["legitimate_failures"] == 0


def test_planner_endpoint_returns_a_recommended_sequence(client):
    response = client.post(
        "/api/planner/run",
        json={"scenario_id": "safe-cutover"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "SAFE"
    assert body["recommended"]["simulation"]["stages"]


def test_planner_endpoint_rejects_static_scenarios(client):
    response = client.post(
        "/api/planner/run",
        json={"scenario_id": "compromised-employee"},
    )

    assert response.status_code == 422
    assert "deployment plan" in response.json()["detail"]["message"]


def test_scenario_list_reports_planner_readiness(client):
    response = client.get("/api/scenarios")

    assert response.status_code == 200
    scenarios = {item["id"]: item for item in response.json()["scenarios"]}
    assert scenarios["safe-cutover"]["has_deployment_plan"] is True
    assert scenarios["compromised-employee"]["has_deployment_plan"] is False


def test_transition_endpoint_rejects_incomplete_action_lists(client):
    response = client.post(
        "/api/transitions/simulate",
        json={"scenario_id": "safe-cutover", "action_ids": ["quarantine-alice"]},
    )

    assert response.status_code == 422