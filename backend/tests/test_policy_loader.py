import json
from pathlib import Path

import pytest

from app.policy.loader import (
    PolicyValidationError,
    load_config,
    load_scenario,
    parse_policy_document,
)

SCENARIOS = Path(__file__).resolve().parents[2] / "data" / "scenarios"


def test_loads_and_normalizes_the_compromised_employee_scenario():
    scenario = load_scenario(SCENARIOS / "compromised-employee.json")

    assert scenario.id == "compromised-employee"
    assert scenario.before.account_id == "111122223333"
    assert len(scenario.before.users) == 1
    assert scenario.before.users[0].arn.endswith(":user/alice")
    assert scenario.before.roles[0].trust_policy.policy_type == "trust"
    assert scenario.before.policies[0].document.raw["Statement"]
    assert scenario.before.s3_buckets[0].policy is not None
    assert scenario.before.kms_keys[0].grants[0].operations == ["Decrypt"]


def test_rejects_a_policy_without_statements():
    with pytest.raises(PolicyValidationError) as exc:
        parse_policy_document(
            {"Version": "2012-10-17"},
            name="empty",
            policy_type="identity",
            source="managed",
        )

    assert "Statement" in " ".join(exc.value.errors)


def test_rejects_an_invalid_effect():
    with pytest.raises(PolicyValidationError) as exc:
        parse_policy_document(
            {
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Maybe",
                    "Action": "s3:GetObject",
                    "Resource": "*",
                },
            },
            name="bad-effect",
            policy_type="identity",
            source="managed",
        )

    assert any("Effect" in error for error in exc.value.errors)


def test_rejects_principal_in_an_identity_policy():
    with pytest.raises(PolicyValidationError) as exc:
        parse_policy_document(
            {
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "*",
                },
            },
            name="bad-identity",
            policy_type="identity",
            source="managed",
        )

    assert any("Principal" in error for error in exc.value.errors)


def test_rejects_missing_managed_policy_attachment():
    raw = {
        "account_id": "111122223333",
        "users": [
            {
                "name": "alice",
                "attached_policies": ["MissingPolicy"],
            }
        ],
    }

    with pytest.raises(PolicyValidationError) as exc:
        load_config(raw)

    assert any("MissingPolicy" in error for error in exc.value.errors)


def test_marks_unsupported_conditions_without_dropping_the_statement():
    document = parse_policy_document(
        {
            "Version": "2012-10-17",
            "Statement": {
                "Sid": "ConditionalRead",
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "*",
                "Condition": {
                    "StringEquals": {"aws:PrincipalTag/team": "security"}
                },
            },
        },
        name="conditional",
        policy_type="identity",
        source="managed",
    )

    statement = document.statements[0]
    assert statement.conditions[0].supported is False
    assert "unsupported condition key" in statement.unsupported_reasons[0]


def test_invalid_json_has_a_readable_error(tmp_path):
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")

    with pytest.raises(PolicyValidationError) as exc:
        load_scenario(path)

    assert "invalid JSON" in " ".join(exc.value.errors)


def test_trust_policy_requires_a_principal():
    with pytest.raises(PolicyValidationError) as exc:
        parse_policy_document(
            {
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                },
            },
            name="bad-trust",
            policy_type="trust",
            source="trust",
        )

    assert any("Principal" in error for error in exc.value.errors)
