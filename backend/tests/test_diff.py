from pathlib import Path

from app.policy.diff import diff_configs
from app.policy.loader import load_config, load_scenario
from app.policy.models import ProtectedResource

SCENARIOS = Path(__file__).resolve().parents[2] / "data" / "scenarios"
ALICE = "arn:aws:iam::111122223333:user/alice"


def _config(policy_statements, attached=True):
    policy = (
        {
            "name": "TestPolicy",
            "document": {
                "Version": "2012-10-17",
                "Statement": policy_statements,
            },
        }
        if policy_statements is not None
        else None
    )
    return load_config(
        {
            "account_id": "111122223333",
            "users": [
                {
                    "name": "alice",
                    "attached_policies": ["TestPolicy"] if attached and policy else [],
                }
            ],
            "policies": [policy] if policy else [],
        }
    )


def test_scenario_diff_identifies_removed_direct_access_and_survivors():
    scenario = load_scenario(SCENARIOS / "compromised-employee.json")

    diff = diff_configs(
        scenario.before,
        scenario.after,
        compromised_principal=scenario.compromised_principal,
        protected_resource=scenario.protected_resource,
    )

    assert diff.summary["removed"] >= 2
    assert diff.summary["surviving"] > 0
    assert any(entry.action == "sts:AssumeRole" for entry in diff.surviving)
    assert any(change.kind == "surviving_direct_access" for change in diff.dangerous_changes)


def test_diff_reports_added_and_removed_permissions():
    before = _config(None)
    after = _config(
        [
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::sensitive/report.csv",
            }
        ]
    )

    diff = diff_configs(before, after)

    assert diff.summary["added"] == 1
    assert diff.added[0].action == "s3:GetObject"


def test_effect_change_is_reported_as_modified():
    before = _config(
        [
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::sensitive/report.csv",
            }
        ]
    )
    after = _config(
        [
            {
                "Effect": "Deny",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::sensitive/report.csv",
            }
        ]
    )

    diff = diff_configs(before, after)

    assert len(diff.modified) == 1
    assert "effect changed" in diff.modified[0].reason


def test_removed_deny_is_flagged_as_dangerous():
    before = _config(
        [
            {
                "Effect": "Deny",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::sensitive/report.csv",
            }
        ]
    )
    after = _config(None)

    diff = diff_configs(
        before,
        after,
        compromised_principal=ALICE,
        protected_resource=ProtectedResource(
            name="report",
            arn="arn:aws:s3:::sensitive/report.csv",
            required_actions=["s3:GetObject"],
        ),
    )

    assert any(change.kind == "removed_deny" for change in diff.dangerous_changes)


def test_not_action_is_reported_as_unsupported_instead_of_expanded():
    config = _config(
        [
            {
                "Effect": "Allow",
                "NotAction": "s3:DeleteObject",
                "Resource": "*",
            }
        ]
    )

    diff = diff_configs(config, config)

    assert diff.unsupported_statements
