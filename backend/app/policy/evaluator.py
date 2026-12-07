"""Deterministic effective-permission evaluation for the supported IAM subset.

This module intentionally returns ``UNKNOWN`` rather than guessing when a
matching statement uses semantics outside the supported model. The evaluator
is the single source of authorization decisions used by the simulator and the
Z3 verification stage.
"""

import fnmatch
import re
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from app.policy.models import (
    ConditionClause,
    IAMConfig,
    IAMRole,
    IAMUser,
    KMSKey,
    PermissionDecision,
    PolicyDocument,
    PolicyEvidence,
    PolicyStatement,
    ProtectedResource,
)

ACCOUNT_ARN_PATTERN = re.compile(r"^arn:aws:iam::(\d{12}):")


def _action_matches(pattern: str, action: str) -> bool:
    return fnmatch.fnmatchcase(action.lower(), pattern.lower())


def _resource_matches(pattern: str, resource: str) -> bool:
    return fnmatch.fnmatchcase(resource, pattern)


def _principal_matches(value: str, caller: str) -> bool:
    """Match an AWS principal value against a user or role ARN.

    Non-AWS principal kinds do not match a modeled user or role. Account roots
    and bare account IDs match any principal in that account.
    """
    if value == "*" or value == caller:
        return True
    if value.startswith("arn:aws:iam::") and value.endswith(":root"):
        account = value.split(":")[4]
        caller_match = ACCOUNT_ARN_PATTERN.match(caller)
        return bool(caller_match and caller_match.group(1) == account)
    if re.fullmatch(r"\d{12}", value):
        caller_match = ACCOUNT_ARN_PATTERN.match(caller)
        return bool(caller_match and caller_match.group(1) == value)
    if "*" in value or "?" in value:
        return fnmatch.fnmatchcase(caller, value)
    return False


def _principal_applies(statement: PolicyStatement, caller: str) -> bool:
    positive = [
        _principal_matches(value, caller)
        for principal in statement.principals
        if principal.kind == "AWS" or principal.kind == "CanonicalUser"
        for value in principal.values
    ]
    negative = [
        _principal_matches(value, caller)
        for principal in statement.not_principals
        if principal.kind == "AWS" or principal.kind == "CanonicalUser"
        for value in principal.values
    ]
    if statement.principals:
        return any(positive)
    if statement.not_principals:
        return not any(negative)
    return False


def _action_applies(statement: PolicyStatement, action: str) -> bool:
    if statement.actions:
        return any(_action_matches(pattern, action) for pattern in statement.actions)
    if statement.not_actions:
        return not any(
            _action_matches(pattern, action) for pattern in statement.not_actions
        )
    return False


def _resource_applies(statement: PolicyStatement, resource: str, policy_type: str) -> bool:
    if policy_type == "trust":
        return True
    if statement.resources:
        return any(_resource_matches(pattern, resource) for pattern in statement.resources)
    if statement.not_resources:
        return not any(
            _resource_matches(pattern, resource) for pattern in statement.not_resources
        )
    return False


def _condition_value_matches(operator: str, actual: str, expected: str) -> bool:
    actual_lower = actual.lower()
    expected_lower = expected.lower()
    if operator == "StringEquals":
        return actual == expected
    if operator == "StringNotEquals":
        return actual != expected
    if operator == "StringEqualsIgnoreCase":
        return actual_lower == expected_lower
    if operator == "StringNotEqualsIgnoreCase":
        return actual_lower != expected_lower
    if operator == "StringLike":
        return fnmatch.fnmatchcase(actual, expected)
    if operator == "StringNotLike":
        return not fnmatch.fnmatchcase(actual, expected)
    if operator == "ArnEquals":
        return actual == expected
    if operator == "ArnNotEquals":
        return actual != expected
    if operator == "ArnLike":
        return fnmatch.fnmatchcase(actual, expected)
    if operator == "ArnNotLike":
        return not fnmatch.fnmatchcase(actual, expected)
    if operator == "Bool":
        return actual_lower == expected_lower
    return False


def _conditions_apply(
    clauses: Sequence[ConditionClause], context: Dict[str, str]
) -> str:
    """Return true, false, or unknown for a statement's condition block."""
    saw_unknown = False
    for clause in clauses:
        if not clause.supported:
            saw_unknown = True
            continue
        key = clause.key.lower()
        if key not in context:
            saw_unknown = True
            continue
        actual = str(context[key])
        if clause.operator == "Bool":
            actual = "true" if actual.lower() in {"true", "1", "yes"} else "false"
        if not any(
            _condition_value_matches(clause.operator, actual, expected)
            for expected in clause.values
        ):
            return "false"
    return "unknown" if saw_unknown else "true"


def _evidence(
    document: PolicyDocument,
    statement: PolicyStatement,
    note: str,
    principal_attachment: Optional[str] = None,
) -> PolicyEvidence:
    return PolicyEvidence(
        policy_name=document.name,
        policy_type=document.policy_type,
        source=document.source,
        attachment=principal_attachment or document.attachment,
        statement_id=statement.sid,
        effect=statement.effect,
        actions=statement.actions or [f"NotAction:{x}" for x in statement.not_actions],
        resources=statement.resources
        or [f"NotResource:{x}" for x in statement.not_resources],
        principals=[
            f"{principal.kind}:{value}"
            for principal in statement.principals
            for value in principal.values
        ]
        + [
            f"NotPrincipal:{principal.kind}:{value}"
            for principal in statement.not_principals
            for value in principal.values
        ],
        conditions=statement.conditions,
        note=note,
    )


def _evaluate_documents(
    documents: Iterable[PolicyDocument],
    *,
    principal: str,
    action: str,
    resource: str,
    context: Dict[str, str],
    require_principal: bool,
) -> PermissionDecision:
    """Evaluate a set of documents using AWS-style explicit-deny precedence."""
    allow_evidence: List[PolicyEvidence] = []
    deny_evidence: List[PolicyEvidence] = []
    unknown_evidence: List[PolicyEvidence] = []
    unsupported: List[str] = []

    for document in documents:
        for statement in document.statements:
            if require_principal and not _principal_applies(statement, principal):
                continue
            if not _action_applies(statement, action):
                continue
            if not _resource_applies(statement, resource, document.policy_type):
                continue

            if statement.unsupported_reasons:
                unsupported.extend(statement.unsupported_reasons)
            condition_result = _conditions_apply(statement.conditions, context)
            if condition_result == "false":
                continue
            if condition_result == "unknown":
                unknown_evidence.append(
                    _evidence(
                        document,
                        statement,
                        "A matching statement uses conditions the model cannot determine.",
                    )
                )
                continue

            evidence = _evidence(document, statement, "Statement matched the request.")
            if statement.effect == "Deny":
                deny_evidence.append(evidence)
            else:
                allow_evidence.append(evidence)

    if deny_evidence:
        return PermissionDecision(
            decision="DENY",
            reason="An explicit Deny statement matched the request.",
            evidence=deny_evidence + allow_evidence + unknown_evidence,
            unsupported=unsupported,
            explicit_deny=True,
        )
    if unknown_evidence:
        return PermissionDecision(
            decision="UNKNOWN",
            reason="A matching statement depends on unsupported or missing condition data.",
            evidence=allow_evidence + unknown_evidence,
            unsupported=unsupported,
        )
    if allow_evidence:
        return PermissionDecision(
            decision="ALLOW",
            reason="At least one Allow statement matched the request.",
            evidence=allow_evidence,
            unsupported=unsupported,
        )
    return PermissionDecision(
        decision="DENY",
        reason="No matching Allow statement was found (implicit deny).",
        evidence=[],
        unsupported=unsupported,
    )


def _identity_for(config: IAMConfig, principal: str) -> Optional[object]:
    for user in config.users:
        if user.arn == principal:
            return user
    for role in config.roles:
        if role.arn == principal:
            return role
    return None


def _documents_for_identity(
    config: IAMConfig, identity: object
) -> List[PolicyDocument]:
    attached_names = getattr(identity, "attached_policy_names", [])
    managed = {policy.name: policy for policy in config.policies}
    documents: List[PolicyDocument] = []
    for name in attached_names:
        policy = managed.get(name)
        if policy is not None:
            documents.append(policy.document.model_copy(update={"attachment": identity.arn}))
    for inline in getattr(identity, "inline_policies", []):
        documents.append(inline.model_copy(update={"attachment": identity.arn}))
    return documents


def _account_from_arn(arn: str) -> Optional[str]:
    match = ACCOUNT_ARN_PATTERN.match(arn)
    return match.group(1) if match else None


def build_context(
    config: IAMConfig,
    principal: str,
    resource: str,
    scenario_context: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    context = {
        "aws:principalarn": principal,
        "aws:principalaccount": _account_from_arn(principal) or config.account_id,
        "aws:resourceaccount": _account_from_arn(resource) or config.account_id,
        "aws:sourceaccount": config.account_id,
    }
    if scenario_context:
        context.update({str(key).lower(): str(value) for key, value in scenario_context.items()})
    return context


def _combine_union(decisions: Sequence[PermissionDecision], reason: str) -> PermissionDecision:
    evidence: List[PolicyEvidence] = []
    unsupported: List[str] = []
    for decision in decisions:
        evidence.extend(decision.evidence)
        unsupported.extend(decision.unsupported)
    if any(decision.explicit_deny for decision in decisions):
        return PermissionDecision(
            decision="DENY",
            reason="An explicit Deny matched in one of the applicable policy sources.",
            evidence=evidence,
            unsupported=sorted(set(unsupported)),
            explicit_deny=True,
        )
    if any(decision.decision == "UNKNOWN" for decision in decisions):
        return PermissionDecision(
            decision="UNKNOWN",
            reason="At least one applicable policy source could not be evaluated.",
            evidence=evidence,
            unsupported=sorted(set(unsupported)),
        )
    if any(decision.decision == "ALLOW" for decision in decisions):
        return PermissionDecision(
            decision="ALLOW",
            reason=reason,
            evidence=evidence,
            unsupported=sorted(set(unsupported)),
        )
    return PermissionDecision(
        decision="DENY",
        reason="No applicable policy source allowed the request.",
        evidence=evidence,
        unsupported=sorted(set(unsupported)),
    )


def _combine_intersection(
    decisions: Sequence[PermissionDecision], reason: str
) -> PermissionDecision:
    evidence: List[PolicyEvidence] = []
    unsupported: List[str] = []
    for decision in decisions:
        evidence.extend(decision.evidence)
        unsupported.extend(decision.unsupported)
    if any(decision.explicit_deny for decision in decisions):
        return PermissionDecision(
            decision="DENY",
            reason="An explicit Deny blocked one of the required authorization checks.",
            evidence=evidence,
            unsupported=sorted(set(unsupported)),
            explicit_deny=True,
        )
    if any(decision.decision == "UNKNOWN" for decision in decisions):
        return PermissionDecision(
            decision="UNKNOWN",
            reason="One of the required authorization checks is unsupported or indeterminate.",
            evidence=evidence,
            unsupported=sorted(set(unsupported)),
        )
    if all(decision.decision == "ALLOW" for decision in decisions):
        return PermissionDecision(
            decision="ALLOW",
            reason=reason,
            evidence=evidence,
            unsupported=sorted(set(unsupported)),
        )
    return PermissionDecision(
        decision="DENY",
        reason="One of the required authorization checks did not allow the request.",
        evidence=evidence,
        unsupported=sorted(set(unsupported)),
    )


def evaluate_identity(
    config: IAMConfig,
    principal: str,
    action: str,
    resource: str,
    context: Optional[Dict[str, str]] = None,
) -> PermissionDecision:
    identity = _identity_for(config, principal)
    if identity is None:
        return PermissionDecision(
            decision="UNKNOWN",
            reason=f"Principal {principal} is not modeled in this configuration.",
        )
    ctx = build_context(config, principal, resource, context)
    return _evaluate_documents(
        _documents_for_identity(config, identity),
        principal=principal,
        action=action,
        resource=resource,
        context=ctx,
        require_principal=False,
    )


def _find_bucket(config: IAMConfig, resource: str):
    for bucket in config.s3_buckets:
        if resource == bucket.arn or resource.startswith(f"{bucket.arn}/"):
            return bucket
    return None


def _find_key(config: IAMConfig, resource: str) -> Optional[KMSKey]:
    for key in config.kms_keys:
        if key.arn == resource:
            return key
    return None


def _grant_decision(
    key: KMSKey, principal: str, action: str
) -> PermissionDecision:
    evidence: List[PolicyEvidence] = []
    for grant in key.grants:
        if not _principal_matches(grant.grantee_principal, principal):
            continue
        if not any(_action_matches(f"kms:{operation}", action) for operation in grant.operations):
            continue
        evidence.append(
            PolicyEvidence(
                policy_name=grant.grant_id,
                policy_type="kms_grant",
                source="grant",
                attachment=key.arn,
                statement_id=grant.grant_id,
                effect="Allow",
                actions=[f"kms:{operation}" for operation in grant.operations],
                resources=[key.arn],
                principals=[grant.grantee_principal],
                note="A KMS grant names the principal and operation.",
            )
        )
    if evidence:
        return PermissionDecision(
            decision="ALLOW",
            reason="A KMS grant allows the requested operation for this principal.",
            evidence=evidence,
        )
    return PermissionDecision(
        decision="DENY",
        reason="No KMS grant matched the principal and operation.",
    )


def evaluate_permission(
    config: IAMConfig,
    principal: str,
    action: str,
    resource: str,
    context: Optional[Dict[str, str]] = None,
) -> PermissionDecision:
    """Evaluate an action against identity and applicable resource policies."""
    identity = _identity_for(config, principal)
    if identity is None:
        return PermissionDecision(
            decision="UNKNOWN",
            reason=f"Principal {principal} is not modeled in this configuration.",
        )

    if action.lower() == "sts:assumerole":
        for role in config.roles:
            if role.arn == resource:
                return evaluate_assume(config, principal, role, context)

    identity_decision = evaluate_identity(config, principal, action, resource, context)
    source_decisions = [identity_decision]

    if action.lower().startswith("s3:"):
        bucket = _find_bucket(config, resource)
        if bucket is not None and bucket.policy is not None:
            source_decisions.append(
                _evaluate_documents(
                    [bucket.policy],
                    principal=principal,
                    action=action,
                    resource=resource,
                    context=build_context(config, principal, resource, context),
                    require_principal=True,
                )
            )
    elif action.lower().startswith("kms:"):
        key = _find_key(config, resource)
        if key is None:
            return PermissionDecision(
                decision="UNKNOWN",
                reason=f"KMS key {resource} is not modeled in this configuration.",
            )
        if key.key_policy is None:
            return PermissionDecision(
                decision="UNKNOWN",
                reason=f"KMS key {resource} has no modeled key policy.",
            )
        key_policy_decision = _evaluate_documents(
            [key.key_policy],
            principal=principal,
            action=action,
            resource=resource,
            context=build_context(config, principal, resource, context),
            require_principal=True,
        )
        grant_decision = _grant_decision(key, principal, action)
        source_decisions.extend([key_policy_decision, grant_decision])

    return _combine_union(
        source_decisions,
        "At least one applicable authorization source allows the request.",
    )


def evaluate_trust(
    config: IAMConfig,
    caller: str,
    role: IAMRole,
    context: Optional[Dict[str, str]] = None,
) -> PermissionDecision:
    ctx = build_context(config, caller, role.arn, context)
    return _evaluate_documents(
        [role.trust_policy],
        principal=caller,
        action="sts:AssumeRole",
        resource=role.arn,
        context=ctx,
        require_principal=True,
    )


def evaluate_assume(
    config: IAMConfig,
    caller: str,
    role: IAMRole,
    context: Optional[Dict[str, str]] = None,
) -> PermissionDecision:
    """Role assumption needs a caller-side STS permission and a trust Allow."""
    caller_decision = evaluate_identity(
        config, caller, "sts:AssumeRole", role.arn, context
    )
    trust_decision = evaluate_trust(config, caller, role, context)
    return _combine_intersection(
        [caller_decision, trust_decision],
        "The caller may assume the role and the role trust policy allows the caller.",
    )


def evaluate_resource_requirement(
    config: IAMConfig,
    principal: str,
    protected_resource: ProtectedResource,
    context: Optional[Dict[str, str]] = None,
) -> Tuple[PermissionDecision, List[PermissionDecision]]:
    """Evaluate every required action for a protected resource."""
    s3_decisions = [
        evaluate_permission(config, principal, action, protected_resource.arn, context)
        for action in protected_resource.required_actions
    ]
    kms_decisions: List[PermissionDecision] = []
    if protected_resource.kms_key_arn:
        kms_decisions = [
            evaluate_permission(
                config,
                principal,
                action,
                protected_resource.kms_key_arn,
                context,
            )
            for action in protected_resource.required_kms_actions
        ]
    return _combine_intersection(
        s3_decisions + kms_decisions,
        "Every required S3 and KMS action is allowed for this principal.",
    ), s3_decisions + kms_decisions
