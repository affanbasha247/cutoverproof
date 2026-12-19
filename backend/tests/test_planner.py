from pathlib import Path

from app.deployment.planner import plan_scenario
from app.policy.loader import load_scenario
from app.policy.models import LegitimateAccess

SCENARIOS = Path(__file__).resolve().parents[2] / "data" / "scenarios"


def test_planner_finds_a_safe_sequence_for_safe_cutover():
    scenario = load_scenario(SCENARIOS / "safe-cutover.json")

    result = plan_scenario(scenario)

    assert result.status == "SAFE"
    assert result.recommended is not None
    assert result.recommended.status == "SAFE"
    assert result.recommended.metrics.legitimate_failures == 0
    assert {item.strategy for item in result.baselines} >= {
        "Authored / deny-first order",
        "Reverse order",
    }


def test_planner_does_not_recommend_a_sequence_for_session_exposure():
    scenario = load_scenario(SCENARIOS / "session-grant-survivor.json")

    result = plan_scenario(scenario)

    assert result.status == "UNSAFE"
    assert result.recommended is None
    assert result.candidates


def test_legitimate_access_is_a_hard_constraint():
    scenario = load_scenario(SCENARIOS / "safe-cutover.json")
    plan = scenario.deployment.model_copy(
        update={
            "legitimate_access": [
                LegitimateAccess(
                    name="Alice application access",
                    principal=scenario.compromised_principal,
                    protected_resource=scenario.protected_resource,
                )
            ]
        }
    )
    scenario = scenario.model_copy(update={"deployment": plan})

    result = plan_scenario(scenario)

    assert result.status != "SAFE"
    assert result.recommended is None


def test_planner_is_deterministic():
    scenario = load_scenario(SCENARIOS / "safe-cutover.json")

    first = plan_scenario(scenario)
    second = plan_scenario(scenario)

    def stable(result):
        payload = result.model_dump()
        for candidate in payload["candidates"] + payload["baselines"]:
            candidate["metrics"].pop("verification_ms", None)
        if payload["recommended"]:
            payload["recommended"]["metrics"].pop("verification_ms", None)
            if payload["recommended"]["simulation"]:
                payload["recommended"]["simulation"]["metrics"].pop("verification_ms", None)
        return payload

    assert stable(first) == stable(second)