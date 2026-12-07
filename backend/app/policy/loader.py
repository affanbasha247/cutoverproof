"""Load and normalize local IAM policy documents and scenarios."""

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from pydantic import ValidationError

from app.policy.models import (
    ConditionClause,
    DeploymentPlan,
    IAMConfig,
    IAMRole,
    IAMUser,
    KMSGrant,
    KMSKey,
    ManagedPolicy,
    PolicyDocument,
    PolicyStatement,
    PrincipalSpec,
    ProtectedResource,
    S3Bucket,
    Scenario,
)

SCENARIO_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")
ACCOUNT_ID_PATTERN = re.compile(r"^\d{12}$")
SUPPORTED_VERSIONS = {"2012-10-17", "2008-10-17"}
SUPPORTED_OPERATORS = {
    "StringEquals",
    "StringNotEquals",
    "StringEqualsIgnoreCase",
    "StringNotEqualsIgnoreCase",
    "StringLike",
    "StringNotLike",
    "ArnEquals",
    "ArnNotEquals",
    "ArnLike",
    "ArnNotLike",
    "Bool",
}
SUPPORTED_CONDITION_KEYS = {
    "aws:principalarn",
    "aws:principalaccount",
    "aws:resourceaccount",
    "aws:sourceaccount",
    "aws:sourcearn",
    "aws:securetransport",
}


class PolicyValidationError(ValueError):
    """A readable validation failure with one or more evidence paths."""

    def __init__(self, errors: List[str]):
        self.errors = errors
        super().__init__("; ".join(errors))


def _as_string_list(value: Any, field: str, errors: List[str]) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        if not value.strip():
            errors.append(f"{field} must not be empty")
            return []
        return [value]
    if isinstance(value, list):
        result: List[str] = []
        for index, item in enumerate(value):
            if not isinstance(item, str) or not item.strip():
                errors.append(f"{field}[{index}] must be a non-empty string")
            else:
                result.append(item)
        return result
    errors.append(f"{field} must be a string or a list of strings")
    return []


def _as_object(value: Any, field: str, errors: List[str]) -> Dict[str, Any]:
    if not isinstance(value, dict):
        errors.append(f"{field} must be an object")
        return {}
    return value


def _parse_principals(value: Any, field: str, errors: List[str]) -> List[PrincipalSpec]:
    if value is None:
        return []
    if isinstance(value, str):
        return [PrincipalSpec(kind="AWS", values=[value])] if value.strip() else []
    if isinstance(value, list):
        values = _as_string_list(value, field, errors)
        return [PrincipalSpec(kind="AWS", values=values)] if values else []
    if not isinstance(value, dict):
        errors.append(f"{field} must be a string, list, or principal object")
        return []

    principals: List[PrincipalSpec] = []
    for kind, raw_values in value.items():
        if kind not in {"AWS", "Service", "Federated", "CanonicalUser"}:
            errors.append(f"{field}.{kind} is not a supported principal type")
            continue
        values = _as_string_list(raw_values, f"{field}.{kind}", errors)
        if values:
            principals.append(PrincipalSpec(kind=kind, values=values))
    return principals


def _parse_conditions(value: Any, field: str, errors: List[str]) -> Tuple[List[ConditionClause], List[str]]:
    if value is None:
        return [], []
    if not isinstance(value, dict):
        errors.append(f"{field} must be an object")
        return [], []

    clauses: List[ConditionClause] = []
    unsupported: List[str] = []
    for operator, key_values in value.items():
        if not isinstance(key_values, dict):
            errors.append(f"{field}.{operator} must be an object")
            continue
        for key, raw_values in key_values.items():
            values = raw_values if isinstance(raw_values, list) else [raw_values]
            normalized: List[str] = []
            for item in values:
                if isinstance(item, bool):
                    normalized.append("true" if item else "false")
                elif isinstance(item, (str, int, float)):
                    normalized.append(str(item))
                else:
                    errors.append(
                        f"{field}.{operator}.{key} contains a non-scalar condition value"
                    )
            supported = True
            reasons: List[str] = []
            if operator not in SUPPORTED_OPERATORS:
                supported = False
                reasons.append(f"unsupported condition operator: {operator}")
            if str(key).lower() not in SUPPORTED_CONDITION_KEYS:
                supported = False
                reasons.append(f"unsupported condition key: {key}")
            reason = "; ".join(reasons) or None
            if reason:
                unsupported.append(reason)
            clauses.append(
                ConditionClause(
                    operator=operator,
                    key=str(key),
                    values=normalized,
                    supported=supported,
                    reason=reason,
                )
            )
    return clauses, unsupported


def parse_policy_document(
    raw: Any,
    *,
    name: str,
    policy_type: str,
    source: str,
    attachment: Optional[str] = None,
) -> PolicyDocument:
    """Normalize a policy document without discarding its original JSON."""
    errors: List[str] = []
    if not isinstance(raw, dict):
        raise PolicyValidationError([f"policy {name}: document must be an object"])

    version = raw.get("Version", "2012-10-17")
    if not isinstance(version, str) or version not in SUPPORTED_VERSIONS:
        errors.append(
            f"policy {name}: Version must be one of {sorted(SUPPORTED_VERSIONS)}"
        )

    statements_raw = raw.get("Statement")
    if isinstance(statements_raw, dict):
        statements_raw = [statements_raw]
    if not isinstance(statements_raw, list) or not statements_raw:
        errors.append(f"policy {name}: Statement must be a non-empty object or list")
        statements_raw = []

    statements: List[PolicyStatement] = []
    for index, statement_raw in enumerate(statements_raw):
        prefix = f"policy {name}.Statement[{index}]"
        if not isinstance(statement_raw, dict):
            errors.append(f"{prefix} must be an object")
            continue

        effect = statement_raw.get("Effect")
        if effect not in {"Allow", "Deny"}:
            errors.append(f"{prefix}.Effect must be Allow or Deny")

        actions = _as_string_list(statement_raw.get("Action"), f"{prefix}.Action", errors)
        not_actions = _as_string_list(
            statement_raw.get("NotAction"), f"{prefix}.NotAction", errors
        )
        if actions and not_actions:
            errors.append(f"{prefix} cannot contain both Action and NotAction")
        if not actions and not not_actions:
            errors.append(f"{prefix} must contain Action or NotAction")

        resources = _as_string_list(
            statement_raw.get("Resource"), f"{prefix}.Resource", errors
        )
        not_resources = _as_string_list(
            statement_raw.get("NotResource"), f"{prefix}.NotResource", errors
        )
        if resources and not_resources:
            errors.append(f"{prefix} cannot contain both Resource and NotResource")
        if policy_type in {"identity", "resource", "kms_key"} and not resources and not not_resources:
            errors.append(f"{prefix} must contain Resource or NotResource")

        principals = _parse_principals(
            statement_raw.get("Principal"), f"{prefix}.Principal", errors
        )
        not_principals = _parse_principals(
            statement_raw.get("NotPrincipal"), f"{prefix}.NotPrincipal", errors
        )
        if principals and not_principals:
            errors.append(f"{prefix} cannot contain both Principal and NotPrincipal")
        if policy_type in {"trust", "resource", "kms_key"} and not principals and not not_principals:
            errors.append(f"{prefix} must contain Principal or NotPrincipal")
        if policy_type == "identity" and (principals or not_principals):
            errors.append(f"{prefix}: identity policies cannot contain Principal")

        conditions, condition_reasons = _parse_conditions(
            statement_raw.get("Condition"), f"{prefix}.Condition", errors
        )

        statements.append(
            PolicyStatement(
                sid=statement_raw.get("Sid")
                if isinstance(statement_raw.get("Sid"), str)
                else None,
                effect=effect if effect in {"Allow", "Deny"} else "Deny",
                actions=actions,
                not_actions=not_actions,
                resources=resources,
                not_resources=not_resources,
                principals=principals,
                not_principals=not_principals,
                conditions=conditions,
                unsupported_reasons=condition_reasons,
                raw=statement_raw,
            )
        )

    if errors:
        raise PolicyValidationError(errors)
    return PolicyDocument(
        name=name,
        version=version,
        policy_type=policy_type,  # type: ignore[arg-type]
        source=source,  # type: ignore[arg-type]
        attachment=attachment,
        statements=statements,
        raw=raw,
    )


def _policy_list(value: Any, field: str, errors: List[str]) -> List[Dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list):
        errors.append(f"{field} must be a list")
        return []
    result: List[Dict[str, Any]] = []
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            errors.append(f"{field}[{index}] must be an object")
            continue
        result.append(item)
    return result


def _looks_canonical(raw: Dict[str, Any]) -> bool:
    for policy in raw.get("policies") or []:
        if isinstance(policy, dict) and isinstance(policy.get("document"), dict):
            if "statements" in policy["document"]:
                return True
    for role in raw.get("roles") or []:
        if isinstance(role, dict) and isinstance(role.get("trust_policy"), dict):
            if "statements" in role["trust_policy"]:
                return True
    for user in raw.get("users") or []:
        for inline in user.get("inline_policies", []) if isinstance(user, dict) else []:
            if isinstance(inline, dict) and isinstance(inline.get("document"), dict):
                if "statements" in inline["document"]:
                    return True
    return False


def load_config(raw: Any) -> IAMConfig:
    """Build a validated canonical configuration from a raw IAM model."""
    errors: List[str] = []
    if not isinstance(raw, dict):
        raise PolicyValidationError(["IAM configuration must be an object"])

    if _looks_canonical(raw):
        try:
            return IAMConfig.model_validate(raw)
        except ValidationError as exc:
            raise PolicyValidationError(
                [f"{'.'.join(str(part) for part in error['loc'])}: {error['msg']}" for error in exc.errors()]
            ) from exc

    schema_version = raw.get("schema_version", 1)
    if schema_version != 1:
        errors.append("schema_version must be 1")

    account_id = raw.get("account_id")
    if not isinstance(account_id, str) or not ACCOUNT_ID_PATTERN.match(account_id):
        errors.append("account_id must be a 12-digit string")
        account_id = "000000000000"

    policies: List[ManagedPolicy] = []
    policy_names = set()
    for index, item in enumerate(_policy_list(raw.get("policies"), "policies", errors)):
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            errors.append(f"policies[{index}].name must be a non-empty string")
            continue
        if name in policy_names:
            errors.append(f"duplicate policy name: {name}")
            continue
        policy_names.add(name)
        arn = item.get("arn") or f"arn:aws:iam::{account_id}:policy/{name}"
        try:
            document = parse_policy_document(
                item.get("document"),
                name=name,
                policy_type="identity",
                source="managed",
            )
        except PolicyValidationError as exc:
            errors.extend(exc.errors)
            continue
        policies.append(ManagedPolicy(name=name, arn=str(arn), document=document))

    users: List[IAMUser] = []
    user_arns = set()
    for index, item in enumerate(_policy_list(raw.get("users"), "users", errors)):
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            errors.append(f"users[{index}].name must be a non-empty string")
            continue
        arn = str(item.get("arn") or f"arn:aws:iam::{account_id}:user/{name}")
        if arn in user_arns:
            errors.append(f"duplicate user ARN: {arn}")
            continue
        user_arns.add(arn)
        attached = _as_string_list(
            item.get("attached_policies"), f"users[{index}].attached_policies", errors
        )
        inline_policies: List[PolicyDocument] = []
        for inline_index, inline in enumerate(
            _policy_list(item.get("inline_policies"), f"users[{index}].inline_policies", errors)
        ):
            inline_name = inline.get("name") or f"{name}-inline-{inline_index}"
            try:
                inline_policies.append(
                    parse_policy_document(
                        inline.get("document"),
                        name=str(inline_name),
                        policy_type="identity",
                        source="inline",
                        attachment=arn,
                    )
                )
            except PolicyValidationError as exc:
                errors.extend(exc.errors)
        users.append(
            IAMUser(
                name=name,
                arn=arn,
                attached_policy_names=attached,
                inline_policies=inline_policies,
            )
        )

    roles: List[IAMRole] = []
    role_arns = set()
    for index, item in enumerate(_policy_list(raw.get("roles"), "roles", errors)):
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            errors.append(f"roles[{index}].name must be a non-empty string")
            continue
        arn = str(item.get("arn") or f"arn:aws:iam::{account_id}:role/{name}")
        if arn in role_arns:
            errors.append(f"duplicate role ARN: {arn}")
            continue
        role_arns.add(arn)
        try:
            trust_policy = parse_policy_document(
                item.get("trust_policy"),
                name=f"{name}-trust",
                policy_type="trust",
                source="trust",
                attachment=arn,
            )
        except PolicyValidationError as exc:
            errors.extend(exc.errors)
            continue
        attached = _as_string_list(
            item.get("attached_policies"), f"roles[{index}].attached_policies", errors
        )
        inline_policies: List[PolicyDocument] = []
        for inline_index, inline in enumerate(
            _policy_list(item.get("inline_policies"), f"roles[{index}].inline_policies", errors)
        ):
            inline_name = inline.get("name") or f"{name}-inline-{inline_index}"
            try:
                inline_policies.append(
                    parse_policy_document(
                        inline.get("document"),
                        name=str(inline_name),
                        policy_type="identity",
                        source="inline",
                        attachment=arn,
                    )
                )
            except PolicyValidationError as exc:
                errors.extend(exc.errors)
        roles.append(
            IAMRole(
                name=name,
                arn=arn,
                trust_policy=trust_policy,
                attached_policy_names=attached,
                inline_policies=inline_policies,
            )
        )

    referenced = {policy for user in users for policy in user.attached_policy_names}
    referenced.update(policy for role in roles for policy in role.attached_policy_names)
    unknown = sorted(referenced - policy_names)
    if unknown:
        errors.append(f"attached policies not found: {', '.join(unknown)}")

    buckets: List[S3Bucket] = []
    for index, item in enumerate(_policy_list(raw.get("s3_buckets"), "s3_buckets", errors)):
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            errors.append(f"s3_buckets[{index}].name must be a non-empty string")
            continue
        arn = str(item.get("arn") or f"arn:aws:s3:::{name}")
        raw_policy = item.get("policy")
        policy: Optional[PolicyDocument] = None
        if raw_policy is not None:
            try:
                policy = parse_policy_document(
                    raw_policy,
                    name=f"{name}-bucket-policy",
                    policy_type="resource",
                    source="bucket",
                    attachment=arn,
                )
            except PolicyValidationError as exc:
                errors.extend(exc.errors)
        buckets.append(S3Bucket(name=name, arn=arn, policy=policy))

    keys: List[KMSKey] = []
    for index, item in enumerate(_policy_list(raw.get("kms_keys"), "kms_keys", errors)):
        arn = item.get("arn")
        if not isinstance(arn, str) or not arn.strip():
            errors.append(f"kms_keys[{index}].arn must be a non-empty string")
            continue
        key_policy: Optional[PolicyDocument] = None
        if item.get("key_policy") is not None:
            try:
                key_policy = parse_policy_document(
                    item.get("key_policy"),
                    name=f"{arn}-key-policy",
                    policy_type="kms_key",
                    source="kms_key",
                    attachment=arn,
                )
            except PolicyValidationError as exc:
                errors.extend(exc.errors)

        grants: List[KMSGrant] = []
        for grant_index, grant in enumerate(
            _policy_list(item.get("grants"), f"kms_keys[{index}].grants", errors)
        ):
            grantee = grant.get("grantee_principal")
            if not isinstance(grantee, str) or not grantee.strip():
                errors.append(
                    f"kms_keys[{index}].grants[{grant_index}].grantee_principal must be a string"
                )
                continue
            grants.append(
                KMSGrant(
                    grant_id=str(grant.get("grant_id") or f"grant-{grant_index}"),
                    grantee_principal=grantee,
                    operations=_as_string_list(
                        grant.get("operations"),
                        f"kms_keys[{index}].grants[{grant_index}].operations",
                        errors,
                    ),
                    constraints=grant.get("constraints")
                    if isinstance(grant.get("constraints"), dict)
                    else {},
                )
            )
        keys.append(KMSKey(arn=arn, key_policy=key_policy, grants=grants))

    if errors:
        raise PolicyValidationError(errors)
    return IAMConfig(
        schema_version=1,
        account_id=account_id,
        users=users,
        roles=roles,
        policies=policies,
        s3_buckets=buckets,
        kms_keys=keys,
    )


def load_config_file(path: Path) -> IAMConfig:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PolicyValidationError([f"could not read {path}: {exc}"]) from exc
    except json.JSONDecodeError as exc:
        raise PolicyValidationError([f"invalid JSON in {path}: {exc}"]) from exc
    return load_config(raw)


def load_scenario(path: Path) -> Scenario:
    """Load a scenario file, normalizing both before and after configurations."""
    if not SCENARIO_ID_PATTERN.match(path.stem):
        raise PolicyValidationError([f"invalid scenario id: {path.stem}"])
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PolicyValidationError([f"could not read scenario {path}: {exc}"]) from exc
    except json.JSONDecodeError as exc:
        raise PolicyValidationError([f"invalid JSON in scenario {path}: {exc}"]) from exc
    if not isinstance(raw, dict):
        raise PolicyValidationError(["scenario must be an object"])

    scenario_id = raw.get("id", path.stem)
    if scenario_id != path.stem:
        raise PolicyValidationError(
            [f"scenario id {scenario_id!r} must match filename {path.stem!r}"]
        )

    for field in ("title", "description", "compromised_principal"):
        if not isinstance(raw.get(field), str) or not raw[field].strip():
            raise PolicyValidationError([f"scenario {field} must be a non-empty string"])

    try:
        protected = ProtectedResource.model_validate(raw.get("protected_resource"))
    except ValidationError as exc:
        raise PolicyValidationError(
            [f"protected_resource: {exc.errors()[0]['msg']}"]
        ) from exc

    context = raw.get("context", {})
    if not isinstance(context, dict):
        raise PolicyValidationError(["scenario context must be an object"])
    context = {str(key): str(value) for key, value in context.items()}

    before = load_config(raw.get("before"))
    after = load_config(raw.get("after"))
    try:
        deployment = (
            DeploymentPlan.model_validate(raw.get("deployment"))
            if raw.get("deployment") is not None
            else None
        )
    except ValidationError as exc:
        raise PolicyValidationError(
            [f"deployment: {error['msg']}" for error in exc.errors()]
        ) from exc

    scenario = Scenario(
        id=scenario_id,
        title=raw["title"],
        description=raw["description"],
        compromised_principal=raw["compromised_principal"],
        protected_resource=protected,
        context=context,
        before=before,
        after=after,
        deployment=deployment,
    )
    if deployment is not None:
        from app.deployment.actions import validate_deployment_plan

        try:
            validate_deployment_plan(scenario)
        except ValueError as exc:
            raise PolicyValidationError([str(exc)]) from exc
    return scenario


def load_scenario_by_id(scenarios_dir: Path, scenario_id: str) -> Scenario:
    if not SCENARIO_ID_PATTERN.match(scenario_id):
        raise PolicyValidationError(["invalid scenario id"])
    path = scenarios_dir / f"{scenario_id}.json"
    if not path.is_file():
        raise FileNotFoundError(scenario_id)
    return load_scenario(path)


def list_scenarios(scenarios_dir: Path) -> List[Tuple[str, str, str, bool]]:
    """Return valid local scenarios as (id, title, description, planner-ready)."""
    summaries: List[Tuple[str, str, str, bool]] = []
    if not scenarios_dir.exists():
        return summaries
    for path in sorted(scenarios_dir.glob("*.json")):
        try:
            scenario = load_scenario(path)
        except PolicyValidationError:
            continue
        summaries.append(
            (
                scenario.id,
                scenario.title,
                scenario.description,
                scenario.deployment is not None,
            )
        )
    return summaries
