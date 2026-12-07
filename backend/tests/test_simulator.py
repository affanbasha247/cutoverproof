from pathlib import Path

from app.policy.loader import load_config, load_scenario, parse_policy_document
from app.policy.models import ProtectedResource
from app.simulator.attack import simulate_config, simulate_scenario

SCENARIOS = Path(__file__).resolve().parents[2] / "data" / "scenarios"
ALICE = "arn:aws:iam::111122223333:user/alice"


def test_compromised_scenario_has_direct_and_role_paths_before_and_role_path_after():
    scenario = load_scenario(SCENARIOS / "compromised-employee.json")

    simulation = simulate_scenario(scenario)

    assert simulation.before.status == "UNSAFE"
    assert simulation.before.allowed_paths == 2
    assert simulation.after.status == "UNSAFE"
    assert simulation.after.allowed_paths == 1
    assert simulation.after.paths[0].principal.endswith(":role/DataReader")
    assert simulation.cutover_status == "UNSAFE"


def test_safe_scenario_has_no_post_cutover_path():
    scenario = load_scenario(SCENARIOS / "safe-cutover.json")

    simulation = simulate_scenario(scenario)

    assert simulation.before.status == "UNSAFE"
    assert simulation.after.status == "SAFE"
    assert simulation.after.allowed_paths == 0
    assert simulation.cutover_status == "SAFE"


def test_unknown_trust_condition_produces_an_unknown_path():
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

    assert simulation.after.status == "UNKNOWN"
    assert simulation.after.allowed_paths == 0
    assert simulation.after.unknown_paths >= 1


def test_role_cycles_do_not_loop_forever():
    config = load_config(
        {
            "account_id": "111122223333",
            "users": [{"name": "alice", "attached_policies": ["AssumeA"]}],
            "roles": [
                {
                    "name": "RoleA",
                    "trust_policy": {
                        "Version": "2012-10-17",
                        "Statement": {
                            "Effect": "Allow",
                            "Principal": {
                                "AWS": [
                                    ALICE,
                                    "arn:aws:iam::111122223333:role/RoleB",
                                ]
                            },
                            "Action": "sts:AssumeRole",
                        },
                    },
                    "attached_policies": ["AssumeB"],
                },
                {
                    "name": "RoleB",
                    "trust_policy": {
                        "Version": "2012-10-17",
                        "Statement": {
                            "Effect": "Allow",
                            "Principal": {
                                "AWS": "arn:aws:iam::111122223333:role/RoleA"
                            },
                            "Action": "sts:AssumeRole",
                        },
                    },
                    "attached_policies": ["AssumeA"],
                },
            ],
            "policies": [
                {
                    "name": "AssumeA",
                    "document": {
                        "Version": "2012-10-17",
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "sts:AssumeRole",
                            "Resource": "arn:aws:iam::111122223333:role/RoleA",
                        },
                    },
                },
                {
                    "name": "AssumeB",
                    "document": {
                        "Version": "2012-10-17",
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "sts:AssumeRole",
                            "Resource": "arn:aws:iam::111122223333:role/RoleB",
                        },
                    },
                },
            ],
        }
    )

    result = simulate_config(
        "cycle",
        config,
        ALICE,
        ProtectedResource(
            name="report",
            arn="arn:aws:s3:::sensitive/report.csv",
            required_actions=["s3:GetObject"],
        ),
        {},
    )

    assert result.status == "SAFE"
    assert result.paths == []


def test_simulation_is_deterministic():
    scenario = load_scenario(SCENARIOS / "compromised-employee.json")

    first = simulate_scenario(scenario)
    second = simulate_scenario(scenario)

    assert first.model_dump() == second.model_dump()
