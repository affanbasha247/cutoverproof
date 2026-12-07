from pathlib import Path

from app.policy.loader import load_scenario, parse_policy_document
from app.simulator.attack import simulate_scenario
from app.verification.z3_engine import verify_scenario

SCENARIOS = Path(__file__).resolve().parents[2] / "data" / "scenarios"


def test_compromised_scenario_is_sat_after_cutover():
    scenario = load_scenario(SCENARIOS / "compromised-employee.json")
    simulation = simulate_scenario(scenario)

    result = verify_scenario(simulation.before, simulation.after)

    assert result.before.status == "SAT"
    assert result.after.status == "SAT"
    assert result.cutover_status == "UNSAFE"
    assert result.after.counterexample_paths
    assert result.detected_attack_paths
    assert result.after.solver_version.startswith("4.")


def test_safe_scenario_is_unsat_after_cutover():
    scenario = load_scenario(SCENARIOS / "safe-cutover.json")
    simulation = simulate_scenario(scenario)

    result = verify_scenario(simulation.before, simulation.after)

    assert result.before.status == "SAT"
    assert result.after.status == "UNSAT"
    assert result.cutover_status == "SAFE"
    assert result.after.counterexample_paths == []


def test_unsupported_trust_condition_is_unknown_not_safe():
    scenario = load_scenario(SCENARIOS / "compromised-employee.json")
    role = scenario.after.roles[0]
    trust = parse_policy_document(
        {
            "Version": "2012-10-17",
            "Statement": {
                "Sid": "ConditionalTrust",
                "Effect": "Allow",
                "Principal": {"AWS": scenario.compromised_principal},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {"aws:PrincipalTag/team": "security"}
                },
            },
        },
        name="ConditionalTrust",
        policy_type="trust",
        source="trust",
        attachment=role.arn,
    )
    scenario.after.roles[0] = role.model_copy(update={"trust_policy": trust})
    simulation = simulate_scenario(scenario)

    result = verify_scenario(simulation.before, simulation.after)

    assert result.after.status == "UNKNOWN"
    assert result.cutover_status == "UNKNOWN"
    assert result.after.counterexample_paths == []
