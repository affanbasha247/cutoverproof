"""Permission-level comparison between before and after IAM configurations."""

import json
from typing import Dict, List, Optional, Sequence, Tuple

from app.policy.models import (
    DangerousChange,
    IAMConfig,
    ModifiedPermission,
    PermissionDiff,
    PermissionEntry,
    PolicyDocument,
    PolicyStatement,
    ProtectedResource,
)


def _conditions_key(document: PolicyDocument, statement: PolicyStatement) -> str:
    payload = [
        {
            "operator": condition.operator,
            "key": condition.key,
            "values": condition.values,
            "supported": condition.supported,
        }
        for condition in statement.conditions
    ]
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _principal_values(statement: PolicyStatement) -> List[str]:
    values: List[str] = []
    for principal in statement.principals:
        if principal.kind in {"AWS", "CanonicalUser"}:
            values.extend(principal.values)
    return values


def _statement_entries(
    document: PolicyDocument,
    statement: PolicyStatement,
    *,
    principal: Optional[str],
    resource_override: Optional[str] = None,
    action_override: Optional[str] = None,
    entry_effect: Optional[str] = None,
) -> List[PermissionEntry]:
    """Expand supported positive statements into comparable capability rows."""
    if statement.not_actions or statement.not_resources:
        return []
    principals = [principal] if principal is not None else _principal_values(statement)
    if not principals:
        return []
    actions = [action_override] if action_override else statement.actions
    resources = [resource_override] if resource_override else statement.resources
    if not actions or not resources:
        return []
    conditions = _conditions_key(document, statement)
    entries: List[PermissionEntry] = []
    for principal_value in principals:
        for action in actions:
            for resource in resources:
                entries.append(
                    PermissionEntry(
                        principal=principal_value,
                        action=action,
                        resource=resource,
                        effect=(entry_effect or statement.effect),  # type: ignore[arg-type]
                        policy_name=document.name,
                        policy_type=document.policy_type,
                        source=document.source,
                        attachment=document.attachment,
                        statement_id=statement.sid,
                        conditions=conditions,
                        unsupported=statement.unsupported_reasons,
                    )
                )
    return entries


def _unsupported_statement(document: PolicyDocument, statement: PolicyStatement) -> Optional[str]:
    if statement.unsupported_reasons:
        return (
            f"{document.name} statement {statement.sid or '<no-sid>'}: "
            + "; ".join(statement.unsupported_reasons)
        )
    if statement.not_actions or statement.not_resources:
        return (
            f"{document.name} statement {statement.sid or '<no-sid>'}: "
            "NotAction or NotResource is not expanded by the diff engine."
        )
    if document.policy_type in {"trust", "resource", "kms_key"} and not _principal_values(statement):
        return (
            f"{document.name} statement {statement.sid or '<no-sid>'}: "
            "no supported AWS principal was found."
        )
    return None


def config_permission_entries(
    config: IAMConfig,
) -> Tuple[List[PermissionEntry], List[str]]:
    """Collect comparable permissions from every supported policy source."""
    entries: List[PermissionEntry] = []
    unsupported: List[str] = []
    managed = {policy.name: policy for policy in config.policies}

    def add_document(document: PolicyDocument, principal: Optional[str] = None) -> None:
        for statement in document.statements:
            reason = _unsupported_statement(document, statement)
            if reason:
                unsupported.append(reason)
                continue
            entries.extend(
                _statement_entries(document, statement, principal=principal)
            )

    for user in config.users:
        for policy_name in user.attached_policy_names:
            policy = managed.get(policy_name)
            if policy:
                add_document(
                    policy.document.model_copy(update={"attachment": user.arn}),
                    principal=user.arn,
                )
        for inline in user.inline_policies:
            add_document(inline, principal=user.arn)

    for role in config.roles:
        for policy_name in role.attached_policy_names:
            policy = managed.get(policy_name)
            if policy:
                add_document(
                    policy.document.model_copy(update={"attachment": role.arn}),
                    principal=role.arn,
                )
        for inline in role.inline_policies:
            add_document(inline, principal=role.arn)

        for statement in role.trust_policy.statements:
            reason = _unsupported_statement(role.trust_policy, statement)
            if reason:
                unsupported.append(reason)
                continue
            for principal_value in _principal_values(statement):
                entries.extend(
                    _statement_entries(
                        role.trust_policy,
                        statement,
                        principal=principal_value,
                        resource_override=role.arn,
                        action_override="sts:AssumeRole",
                    )
                )

    for bucket in config.s3_buckets:
        if bucket.policy:
            add_document(bucket.policy)

    for key in config.kms_keys:
        if key.key_policy:
            add_document(key.key_policy)
        for grant in key.grants:
            for operation in grant.operations:
                entries.append(
                    PermissionEntry(
                        principal=grant.grantee_principal,
                        action=f"kms:{operation}",
                        resource=key.arn,
                        effect="Allow",
                        policy_name=grant.grant_id,
                        policy_type="kms_grant",
                        source="grant",
                        attachment=key.arn,
                        statement_id=grant.grant_id,
                        conditions="[]",
                    )
                )

    deduped: Dict[Tuple[str, str, str, str, str], PermissionEntry] = {}
    for entry in entries:
        key = (
            entry.principal,
            entry.action.lower(),
            entry.resource,
            entry.effect,
            entry.conditions,
        )
        deduped.setdefault(key, entry)
    return list(deduped.values()), unsupported


def _entry_key(entry: PermissionEntry) -> Tuple[str, str, str, str, str]:
    return (
        entry.principal,
        entry.action.lower(),
        entry.resource,
        entry.effect,
        entry.conditions,
    )


def _group_key(entry: PermissionEntry) -> Tuple[str, str, str]:
    return (entry.principal, entry.action.lower(), entry.resource)


def _matches_protected(
    entry: PermissionEntry, protected: ProtectedResource
) -> bool:
    if entry.effect != "Allow":
        return False
    return _entry_targets_protected(entry, protected)


def _entry_targets_protected(
    entry: PermissionEntry, protected: ProtectedResource
) -> bool:
    allowed_actions = {action.lower() for action in protected.required_actions}
    allowed_actions.update(action.lower() for action in protected.required_kms_actions)
    if entry.action.lower() not in allowed_actions:
        return False
    if entry.resource == protected.arn:
        return True
    if protected.kms_key_arn and entry.resource == protected.kms_key_arn:
        return True
    return entry.resource == "*"


def diff_configs(
    before: IAMConfig,
    after: IAMConfig,
    *,
    compromised_principal: Optional[str] = None,
    protected_resource: Optional[ProtectedResource] = None,
) -> PermissionDiff:
    before_entries, before_unsupported = config_permission_entries(before)
    after_entries, after_unsupported = config_permission_entries(after)

    before_by_key = {_entry_key(entry): entry for entry in before_entries}
    after_by_key = {_entry_key(entry): entry for entry in after_entries}

    added = [entry for key, entry in after_by_key.items() if key not in before_by_key]
    removed = [entry for key, entry in before_by_key.items() if key not in after_by_key]
    unchanged = [entry for key, entry in after_by_key.items() if key in before_by_key]

    before_groups: Dict[Tuple[str, str, str], List[PermissionEntry]] = {}
    after_groups: Dict[Tuple[str, str, str], List[PermissionEntry]] = {}
    for entry in before_entries:
        before_groups.setdefault(_group_key(entry), []).append(entry)
    for entry in after_entries:
        after_groups.setdefault(_group_key(entry), []).append(entry)

    modified: List[ModifiedPermission] = []
    modified_before_keys = set()
    modified_after_keys = set()
    for group, before_group in before_groups.items():
        after_group = after_groups.get(group)
        if not after_group:
            continue
        before_keys = {_entry_key(entry) for entry in before_group}
        after_keys = {_entry_key(entry) for entry in after_group}
        if before_keys & after_keys:
            continue
        before_entry = before_group[0]
        after_entry = after_group[0]
        changed = []
        if before_entry.effect != after_entry.effect:
            changed.append("effect changed")
        if before_entry.conditions != after_entry.conditions:
            changed.append("conditions changed")
        if not changed:
            changed.append("policy source changed")
        modified.append(
            ModifiedPermission(
                before=before_entry,
                after=after_entry,
                reason=", ".join(changed),
            )
        )
        modified_before_keys.update(before_keys)
        modified_after_keys.update(after_keys)

    added = [entry for entry in added if _entry_key(entry) not in modified_after_keys]
    removed = [entry for entry in removed if _entry_key(entry) not in modified_before_keys]
    surviving = [entry for entry in unchanged if entry.effect == "Allow"]

    dangerous: List[DangerousChange] = []
    if compromised_principal and protected_resource:
        for entry in added:
            if entry.principal == compromised_principal and _matches_protected(
                entry, protected_resource
            ):
                dangerous.append(
                    DangerousChange(
                        kind="added_direct_access",
                        principal=entry.principal,
                        action=entry.action,
                        resource=entry.resource,
                        description="The proposed configuration adds an Allow for the compromised principal.",
                    )
                )
            if (
                entry.principal == compromised_principal
                and entry.action.lower() == "sts:assumerole"
                and entry.effect == "Allow"
            ):
                dangerous.append(
                    DangerousChange(
                        kind="added_assume_role",
                        principal=entry.principal,
                        action=entry.action,
                        resource=entry.resource,
                        description="The proposed configuration lets the compromised principal assume another role.",
                    )
                )
        for entry in surviving:
            if entry.principal == compromised_principal and _matches_protected(
                entry, protected_resource
            ):
                dangerous.append(
                    DangerousChange(
                        kind="surviving_direct_access",
                        principal=entry.principal,
                        action=entry.action,
                        resource=entry.resource,
                        description="A direct Allow for the compromised principal survives the cutover.",
                    )
                )
        for entry in removed:
            if entry.effect == "Deny" and _entry_targets_protected(entry, protected_resource):
                dangerous.append(
                    DangerousChange(
                        kind="removed_deny",
                        principal=entry.principal,
                        action=entry.action,
                        resource=entry.resource,
                        description="A Deny that could have constrained access was removed.",
                    )
                )

    summary = {
        "added": len(added),
        "removed": len(removed),
        "unchanged": len(unchanged),
        "modified": len(modified),
        "surviving": len(surviving),
        "dangerous": len(dangerous),
    }
    return PermissionDiff(
        added=sorted(added, key=_entry_key),
        removed=sorted(removed, key=_entry_key),
        unchanged=sorted(unchanged, key=_entry_key),
        modified=modified,
        surviving=sorted(surviving, key=_entry_key),
        dangerous_changes=dangerous,
        unsupported_statements=sorted(set(before_unsupported + after_unsupported)),
        summary=summary,
    )
