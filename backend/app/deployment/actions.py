"""Typed deployment actions and effective-configuration comparison.

Actions are deliberately small, explicit state transitions. The planner never
executes AWS APIs or Terraform; it applies these operations to canonical local
IAM configuration objects.
"""

import copy
from typing import Any, Dict, List, Optional, Set

from app.policy.loader import parse_policy_document
from app.policy.models import (
    DeploymentAction,
    DeploymentPlan,
    IAMConfig,
    IAMRole,
    IAMUser,
    KMSGrant,
    PolicyDocument,
    Scenario,
)

ACTION_PROPAGATION_CATEGORY = {
    "detach_managed_policy": "identity",
    "attach_managed_policy": "identity",
    "remove_inline_policy": "identity",
    "add_inline_policy": "identity",
    "replace_identity_policies": "identity",
    "replace_trust_policy": "trust",
    "replace_bucket_policy": "bucket",
    "replace_key_policy": "kms_key",
    "delete_kms_grant": "kms_grant",
    "add_kms_grant": "kms_grant",
}


class DeploymentError(ValueError):
    """A deployment action could not be applied to the current configuration."""


def _clean_raw(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _clean_raw(item)
            for key, item in value.items()
            if key != "raw"
        }
    if isinstance(value, list):
        return [_clean_raw(item) for item in value]
    return value


def _clean_document(document: PolicyDocument) -> Dict[str, Any]:
    return _clean_raw(document.model_dump())


def _find_identity(config: IAMConfig, principal: str) -> Optional[object]:
    for user in config.users:
        if user.arn == principal:
            return user
    for role in config.roles:
        if role.arn == principal:
            return role
    return None


def _find_user(config: IAMConfig, principal: str) -> Optional[IAMUser]:
    for user in config.users:
        if user.arn == principal:
            return user
    return None


def _find_role(config: IAMConfig, role_arn: str) -> Optional[IAMRole]:
    for role in config.roles:
        if role.arn == role_arn:
            return role
    return None


def _find_bucket(config: IAMConfig, bucket_arn: str):
    for bucket in config.s3_buckets:
        if bucket.arn == bucket_arn or bucket.name == bucket_arn:
            return bucket
    return None


def _find_key(config: IAMConfig, key_arn: str):
    for key in config.kms_keys:
        if key.arn == key_arn:
            return key
    return None


def _require_managed_policy(config: IAMConfig, policy_name: Optional[str]) -> None:
    if not policy_name:
        raise DeploymentError("A managed policy name is required.")
    if not any(policy.name == policy_name for policy in config.policies):
        raise DeploymentError(f"Managed policy {policy_name!r} is not modeled.")


def _replace_identity_policies(
    config: IAMConfig, action: DeploymentAction
) -> None:
    identity = _find_identity(config, action.principal or "")
    if identity is None:
        raise DeploymentError(
            f"Principal {action.principal!r} is not modeled for {action.id}."
        )
    for policy_name in action.policy_names:
        _require_managed_policy(config, policy_name)
    identity.attached_policy_names = list(action.policy_names)


def apply_action(config: IAMConfig, action: DeploymentAction) -> IAMConfig:
    """Apply one action to a deep copy of a configuration."""
    current = config.model_copy(deep=True)

    if action.kind == "replace_identity_policies":
        _replace_identity_policies(current, action)
        return current

    if action.kind in {"detach_managed_policy", "attach_managed_policy"}:
        _require_managed_policy(current, action.policy_name)
        identity = _find_identity(current, action.principal or "")
        if identity is None:
            raise DeploymentError(
                f"Principal {action.principal!r} is not modeled for {action.id}."
            )
        if action.kind == "detach_managed_policy":
            if action.policy_name not in identity.attached_policy_names:
                raise DeploymentError(
                    f"{action.policy_name!r} is not attached to {action.principal}."
                )
            identity.attached_policy_names = [
                name
                for name in identity.attached_policy_names
                if name != action.policy_name
            ]
        elif action.policy_name not in identity.attached_policy_names:
            identity.attached_policy_names.append(action.policy_name)
        return current

    if action.kind == "remove_inline_policy":
        identity = _find_identity(current, action.principal or "")
        if identity is None:
            raise DeploymentError(
                f"Principal {action.principal!r} is not modeled for {action.id}."
            )
        remaining = [
            document
            for document in identity.inline_policies
            if document.name != action.policy_name
        ]
        if len(remaining) == len(identity.inline_policies):
            raise DeploymentError(
                f"Inline policy {action.policy_name!r} is not attached to {action.principal}."
            )
        identity.inline_policies = remaining
        return current

    if action.kind == "add_inline_policy":
        identity = _find_identity(current, action.principal or "")
        if identity is None:
            raise DeploymentError(
                f"Principal {action.principal!r} is not modeled for {action.id}."
            )
        if action.document is None:
            raise DeploymentError(f"{action.id} requires a policy document.")
        document = parse_policy_document(
            action.document,
            name=action.policy_name or f"{action.id}-inline",
            policy_type="identity",
            source="inline",
            attachment=identity.arn,
        )
        identity.inline_policies.append(document)
        return current

    if action.kind == "replace_trust_policy":
        role = _find_role(current, action.role_arn or "")
        if role is None:
            raise DeploymentError(f"Role {action.role_arn!r} is not modeled.")
        if action.document is None:
            raise DeploymentError(f"{action.id} requires a trust policy document.")
        role.trust_policy = parse_policy_document(
            action.document,
            name=action.policy_name or f"{role.name}-trust",
            policy_type="trust",
            source="trust",
            attachment=role.arn,
        )
        return current

    if action.kind == "replace_bucket_policy":
        bucket = _find_bucket(current, action.bucket_arn or "")
        if bucket is None:
            raise DeploymentError(f"S3 bucket {action.bucket_arn!r} is not modeled.")
        if action.document is None:
            bucket.policy = None
        else:
            bucket.policy = parse_policy_document(
                action.document,
                name=action.policy_name or f"{bucket.name}-bucket-policy",
                policy_type="resource",
                source="bucket",
                attachment=bucket.arn,
            )
        return current

    if action.kind == "replace_key_policy":
        key = _find_key(current, action.key_arn or "")
        if key is None:
            raise DeploymentError(f"KMS key {action.key_arn!r} is not modeled.")
        if action.document is None:
            key.key_policy = None
        else:
            key.key_policy = parse_policy_document(
                action.document,
                name=action.policy_name or f"{action.key_arn}-key-policy",
                policy_type="kms_key",
                source="kms_key",
                attachment=key.arn,
            )
        return current

    if action.kind == "delete_kms_grant":
        key = _find_key(current, action.key_arn or "")
        if key is None:
            raise DeploymentError(f"KMS key {action.key_arn!r} is not modeled.")
        remaining = [grant for grant in key.grants if grant.grant_id != action.grant_id]
        if len(remaining) == len(key.grants):
            raise DeploymentError(
                f"Grant {action.grant_id!r} is not present on {action.key_arn}."
            )
        key.grants = remaining
        return current

    if action.kind == "add_kms_grant":
        key = _find_key(current, action.key_arn or "")
        if key is None:
            raise DeploymentError(f"KMS key {action.key_arn!r} is not modeled.")
        if action.grant is None:
            raise DeploymentError(f"{action.id} requires a grant object.")
        grant = KMSGrant.model_validate(action.grant)
        if any(existing.grant_id == grant.grant_id for existing in key.grants):
            raise DeploymentError(f"Grant {grant.grant_id!r} already exists.")
        key.grants.append(grant)
        return current

    raise DeploymentError(f"Unsupported deployment action kind: {action.kind}")


def effective_configuration(config: IAMConfig) -> Dict[str, Any]:
    """Return the access-relevant configuration, ignoring unused policy documents."""
    referenced = {
        name
        for user in config.users
        for name in user.attached_policy_names
    }
    referenced.update(
        name for role in config.roles for name in role.attached_policy_names
    )
    return {
        "account_id": config.account_id,
        "users": sorted(
            [
                {
                    "arn": user.arn,
                    "attached_policy_names": sorted(user.attached_policy_names),
                    "inline_policies": [_clean_document(p) for p in user.inline_policies],
                }
                for user in config.users
            ],
            key=lambda item: item["arn"],
        ),
        "roles": sorted(
            [
                {
                    "arn": role.arn,
                    "trust_policy": _clean_document(role.trust_policy),
                    "attached_policy_names": sorted(role.attached_policy_names),
                    "inline_policies": [_clean_document(p) for p in role.inline_policies],
                }
                for role in config.roles
            ],
            key=lambda item: item["arn"],
        ),
        "referenced_policies": sorted(
            [
                {
                    "name": policy.name,
                    "document": _clean_document(policy.document),
                }
                for policy in config.policies
                if policy.name in referenced
            ],
            key=lambda item: item["name"],
        ),
        "s3_buckets": sorted(
            [
                {
                    "arn": bucket.arn,
                    "policy": _clean_document(bucket.policy) if bucket.policy else None,
                }
                for bucket in config.s3_buckets
            ],
            key=lambda item: item["arn"],
        ),
        "kms_keys": sorted(
            [
                {
                    "arn": key.arn,
                    "key_policy": _clean_document(key.key_policy)
                    if key.key_policy
                    else None,
                    "grants": sorted(
                        [grant.model_dump() for grant in key.grants],
                        key=lambda item: item["grant_id"],
                    ),
                }
                for key in config.kms_keys
            ],
            key=lambda item: item["arn"],
        ),
    }


def _different_sections(before: Dict[str, Any], after: Dict[str, Any]) -> List[str]:
    return sorted(key for key in after if before.get(key) != after.get(key))


def validate_deployment_plan(scenario: Scenario) -> None:
    """Validate action application, sessions, failure profiles, and legitimacy."""
    plan: DeploymentPlan = scenario.deployment  # type: ignore[assignment]
    if not plan.actions:
        raise ValueError("deployment.actions must not be empty")

    action_ids: Set[str] = set()
    for action in plan.actions:
        if action.id in action_ids:
            raise ValueError(f"duplicate deployment action id: {action.id}")
        action_ids.add(action.id)

    current = scenario.before.model_copy(deep=True)
    try:
        for action in plan.actions:
            current = apply_action(current, action)
    except (DeploymentError, ValueError) as exc:
        raise ValueError(f"deployment action failed: {exc}") from exc

    if effective_configuration(current) != effective_configuration(scenario.after):
        differences = _different_sections(
            effective_configuration(scenario.before), effective_configuration(current)
        )
        raise ValueError(
            "deployment actions do not reach the declared after configuration; "
            f"check sections: {', '.join(differences) or 'effective configuration'}"
        )

    role_arns = {role.arn for role in scenario.before.roles}
    for session in plan.sessions:
        if session.role_arn not in role_arns:
            raise ValueError(f"session {session.session_id} targets an unknown role")
        if (
            session.valid_until_step is not None
            and session.valid_until_step < session.valid_from_step
        ):
            raise ValueError(
                f"session {session.session_id} has an invalid validity range"
            )

    principals = {user.arn for user in scenario.before.users}
    principals.update(role_arns)
    for access in plan.legitimate_access:
        if access.principal not in principals:
            raise ValueError(
                f"legitimate access {access.name} targets an unknown principal"
            )

    for profile in plan.failure_profiles:
        if profile.fail_at_step > len(plan.actions):
            raise ValueError(
                f"failure profile {profile.id} points beyond the action list"
            )