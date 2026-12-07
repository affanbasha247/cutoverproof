from pathlib import Path

from app.policy.loader import load_scenario

SCENARIOS = Path(__file__).resolve().parents[2] / "data" / "scenarios"


def test_scenarios_endpoint_lists_local_fixtures(client):
    response = client.get("/api/scenarios")

    assert response.status_code == 200
    ids = {item["id"] for item in response.json()["scenarios"]}
    assert {"compromised-employee", "safe-cutover"} <= ids


def test_full_analysis_returns_surviving_path_and_sat_result(client):
    response = client.post(
        "/api/analysis/run",
        json={"scenario_id": "compromised-employee"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["cutover_status"] == "UNSAFE"
    assert body["simulation"]["after"]["allowed_paths"] == 1
    assert body["verification"]["after"]["status"] == "SAT"
    assert body["diff"]["removed"]


def test_safe_scenario_verification_is_unsat(client):
    response = client.post(
        "/api/verification/run",
        json={"scenario_id": "safe-cutover"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["after"]["status"] == "UNSAT"
    assert body["cutover_status"] == "SAFE"


def test_attack_path_endpoint_returns_evidence_edges(client):
    response = client.post(
        "/api/analysis/attack-paths/simulate",
        json={"scenario_id": "compromised-employee"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["after"]["paths"]
    path = body["after"]["paths"][0]
    assert path["edges"]
    actions = {edge["action"] for edge in path["edges"]}
    assert "sts:AssumeRole" in actions
    assert "s3:GetObject" in actions
    assert "kms:Decrypt" in actions
    assert all(edge["evidence"] for edge in path["edges"])


def test_diff_endpoint_accepts_a_scenario_id(client):
    response = client.post(
        "/api/analysis/permissions/diff",
        json={"scenario_id": "compromised-employee"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["summary"]["removed"] >= 2
    assert body["surviving"]


def test_evaluate_endpoint_uses_the_supplied_configuration(client):
    scenario = load_scenario(SCENARIOS / "compromised-employee.json")
    response = client.post(
        "/api/analysis/permissions/evaluate",
        json={
            "config": scenario.after.model_dump(),
            "principal": scenario.compromised_principal,
            "action": "s3:GetObject",
            "resource": scenario.protected_resource.arn,
            "context": scenario.context,
        },
    )

    assert response.status_code == 200
    assert response.json()["decision"] == "DENY"


def test_policy_validation_returns_readable_errors(client):
    response = client.post(
        "/api/analysis/policies/validate",
        json={
            "document": {"Version": "2012-10-17", "Statement": []},
            "policy_type": "identity",
            "source": "managed",
            "name": "bad-policy",
        },
    )

    assert response.status_code == 422
    detail = response.json()["detail"]
    assert detail["errors"]
    assert "Statement" in " ".join(detail["errors"])


def test_verification_get_recomputes_and_returns_json(client):
    response = client.get("/api/verification/compromised-employee")

    assert response.status_code == 200
    body = response.json()
    assert body["scenario_id"] == "compromised-employee"
    assert body["after"]["status"] == "SAT"


def test_old_simulation_route_is_a_compatibility_alias(client):
    response = client.post(
        "/api/simulation/run",
        json={"scenario_id": "compromised-employee"},
    )

    assert response.status_code == 200
    assert response.json()["cutover_status"] == "UNSAFE"
