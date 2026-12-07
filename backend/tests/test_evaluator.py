from pathlib import Path

from app.policy.evaluator import evaluate_assume, evaluate_permission, evaluate_trust
from app.policy.loader import load_config, load_scenario

SCENARIOS = Path(__file__).resolve().parents[2] / "data" / "scenarios"


def _base_config(*, attached=("AllowedRead",), extra_policies=None, bucket_policy=None):
    policies = [
        {
            "name": "AllowedRead",
            "document": {
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::sensitive/report.csv",
                },
            },
        }
    ]
    policies.extend(extra_policies or [])
    return load_config(
        {
            "account_id": "111122223333",
            "users": [
                {
                    "name": "alice",
                    "attached_policies": list(attached),
                }
            ],
            "policies": policies,
            "s3_buckets": [
                {
                    "name": "sensitive",
                    "policy": bucket_policy,
                }
            ],
        }
    )


def test_direct_identity_allow_is_reported_with_evidence():
    scenario = load_scenario(SCENARIOS / "compromised-employee.json")

    decision = evaluate_permission(
        scenario.before,
        scenario.compromised_principal,
        "s3:GetObject",
        scenario.protected_resource.arn,
        scenario.context,
    )

    assert decision.decision == "ALLOW"
    assert decision.evidence
    assert decision.evidence[0].policy_type == "identity"


def test_explicit_deny_overrides_an_allow():
    config = _base_config(
        extra_policies=[
            {
                "name": "ExplicitDeny",
                "document": {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Deny",
                        "Action": "s3:GetObject",
                        "Resource": "*",
                    },
                },
            }
        ],
        attached=("AllowedRead", "ExplicitDeny"),
    )

    decision = evaluate_permission(
        config,
        "arn:aws:iam::111122223333:user/alice",
        "s3:GetObject",
        "arn:aws:s3:::sensitive/report.csv",
    )

    assert decision.decision == "DENY"
    assert decision.explicit_deny is True


def test_resource_policy_can_allow_a_principal_without_an_identity_allow():
    config = _base_config(
        attached=(),
        bucket_policy={
            "Version": "2012-10-17",
            "Statement": {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::111122223333:user/alice"},
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::sensitive/report.csv",
            },
        },
    )

    decision = evaluate_permission(
        config,
        "arn:aws:iam::111122223333:user/alice",
        "s3:GetObject",
        "arn:aws:s3:::sensitive/report.csv",
    )

    assert decision.decision == "ALLOW"
    assert any(item.policy_type == "resource" for item in decision.evidence)


def test_missing_condition_context_is_unknown_not_allow():
    config = _base_config(
        extra_policies=[
            {
                "name": "ConditionalRead",
                "document": {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": "*",
                        "Condition": {
                            "StringEquals": {"aws:PrincipalTag/team": "security"}
                        },
                    },
                },
            }
        ],
        attached=("ConditionalRead",),
    )

    decision = evaluate_permission(
        config,
        "arn:aws:iam::111122223333:user/alice",
        "s3:GetObject",
        "arn:aws:s3:::sensitive/report.csv",
    )

    assert decision.decision == "UNKNOWN"
    assert decision.unsupported


def test_supported_condition_can_allow():
    config = _base_config(
        extra_policies=[
            {
                "name": "AccountCondition",
                "document": {
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": "*",
                        "Condition": {
                            "StringEquals": {
                                "aws:PrincipalAccount": "111122223333"
                            }
                        },
                    },
                },
            }
        ],
        attached=("AccountCondition",),
    )

    decision = evaluate_permission(
        config,
        "arn:aws:iam::111122223333:user/alice",
        "s3:GetObject",
        "arn:aws:s3:::sensitive/report.csv",
    )

    assert decision.decision == "ALLOW"


def test_role_trust_and_assume_permissions_are_both_required():
    scenario = load_scenario(SCENARIOS / "compromised-employee.json")
    role = scenario.after.roles[0]

    trust = evaluate_trust(
        scenario.after,
        scenario.compromised_principal,
        role,
        scenario.context,
    )
    assume = evaluate_assume(
        scenario.after,
        scenario.compromised_principal,
        role,
        scenario.context,
    )

    assert trust.decision == "ALLOW"
    assert assume.decision == "ALLOW"
    assert any("trust" in item.policy_type for item in assume.evidence)


def test_kms_grant_is_visible_in_evidence():
    scenario = load_scenario(SCENARIOS / "compromised-employee.json")
    decision = evaluate_permission(
        scenario.after,
        "arn:aws:iam::111122223333:role/DataReader",
        "kms:Decrypt",
        scenario.protected_resource.kms_key_arn,
        scenario.context,
    )

    assert decision.decision == "ALLOW"
    assert any(item.policy_type == "kms_grant" for item in decision.evidence)


def test_unmodeled_principal_is_unknown():
    scenario = load_scenario(SCENARIOS / "compromised-employee.json")
    decision = evaluate_permission(
        scenario.after,
        "arn:aws:iam::111122223333:user/not-modeled",
        "s3:GetObject",
        scenario.protected_resource.arn,
        scenario.context,
    )

    assert decision.decision == "UNKNOWN"
