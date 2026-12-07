"""Canonical, evidence-preserving IAM models.

The models in this module are the boundary between raw AWS-shaped JSON and the
authorization engines. They deliberately keep the original statement in
``raw`` so reports can point back to the source document.
"""

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

Effect = Literal["Allow", "Deny"]
PolicyType = Literal["identity", "trust", "resource", "kms_key"]
PolicySource = Literal["managed", "inline", "trust", "bucket", "kms_key"]


class ConditionClause(BaseModel):
    operator: str
    key: str
    values: List[str] = Field(default_factory=list)
    supported: bool = True
    reason: Optional[str] = None


class PrincipalSpec(BaseModel):
    kind: Literal["AWS", "Service", "Federated", "CanonicalUser"]
    values: List[str] = Field(default_factory=list)
    supported: bool = True
    reason: Optional[str] = None


class PolicyStatement(BaseModel):
    sid: Optional[str] = None
    effect: Effect
    actions: List[str] = Field(default_factory=list)
    not_actions: List[str] = Field(default_factory=list)
    resources: List[str] = Field(default_factory=list)
    not_resources: List[str] = Field(default_factory=list)
    principals: List[PrincipalSpec] = Field(default_factory=list)
    not_principals: List[PrincipalSpec] = Field(default_factory=list)
    conditions: List[ConditionClause] = Field(default_factory=list)
    unsupported_reasons: List[str] = Field(default_factory=list)
    raw: Dict[str, Any] = Field(default_factory=dict)


class PolicyDocument(BaseModel):
    name: str
    version: str = "2012-10-17"
    policy_type: PolicyType
    source: PolicySource
    attachment: Optional[str] = None
    statements: List[PolicyStatement] = Field(default_factory=list)
    raw: Dict[str, Any] = Field(default_factory=dict)


class InlinePolicy(BaseModel):
    name: str
    document: PolicyDocument


class IAMUser(BaseModel):
    name: str
    arn: str
    attached_policy_names: List[str] = Field(default_factory=list)
    inline_policies: List[PolicyDocument] = Field(default_factory=list)


class IAMRole(BaseModel):
    name: str
    arn: str
    trust_policy: PolicyDocument
    attached_policy_names: List[str] = Field(default_factory=list)
    inline_policies: List[PolicyDocument] = Field(default_factory=list)


class ManagedPolicy(BaseModel):
    name: str
    arn: str
    document: PolicyDocument


class S3Bucket(BaseModel):
    name: str
    arn: str
    policy: Optional[PolicyDocument] = None


class KMSGrant(BaseModel):
    grant_id: str
    grantee_principal: str
    operations: List[str] = Field(default_factory=list)
    constraints: Dict[str, Any] = Field(default_factory=dict)


class KMSKey(BaseModel):
    arn: str
    key_policy: Optional[PolicyDocument] = None
    grants: List[KMSGrant] = Field(default_factory=list)


class IAMConfig(BaseModel):
    schema_version: int = 1
    account_id: str
    users: List[IAMUser] = Field(default_factory=list)
    roles: List[IAMRole] = Field(default_factory=list)
    policies: List[ManagedPolicy] = Field(default_factory=list)
    s3_buckets: List[S3Bucket] = Field(default_factory=list)
    kms_keys: List[KMSKey] = Field(default_factory=list)


class ProtectedResource(BaseModel):
    name: str
    arn: str
    required_actions: List[str] = Field(default_factory=lambda: ["s3:GetObject"])
    kms_key_arn: Optional[str] = None
    required_kms_actions: List[str] = Field(default_factory=lambda: ["kms:Decrypt"])


ActionKind = Literal[
    "detach_managed_policy",
    "attach_managed_policy",
    "remove_inline_policy",
    "add_inline_policy",
    "replace_trust_policy",
    "replace_bucket_policy",
    "replace_key_policy",
    "delete_kms_grant",
    "add_kms_grant",
    "replace_identity_policies",
]


class DeploymentAction(BaseModel):
    id: str
    kind: ActionKind
    description: str
    principal: Optional[str] = None
    role_arn: Optional[str] = None
    policy_name: Optional[str] = None
    policy_names: List[str] = Field(default_factory=list)
    bucket_arn: Optional[str] = None
    key_arn: Optional[str] = None
    grant_id: Optional[str] = None
    document: Optional[Dict[str, Any]] = None
    grant: Optional[Dict[str, Any]] = None


class PropagationPolicy(BaseModel):
    identity: int = Field(default=0, ge=0)
    trust: int = Field(default=0, ge=0)
    bucket: int = Field(default=1, ge=0)
    kms_key: int = Field(default=1, ge=0)
    kms_grant: int = Field(default=1, ge=0)


class SessionCredential(BaseModel):
    session_id: str
    role_arn: str
    valid_from_step: int = Field(default=0, ge=0)
    valid_until_step: Optional[int] = Field(default=None, ge=0)


class LegitimateAccess(BaseModel):
    name: str
    principal: str
    protected_resource: ProtectedResource


class FailureProfile(BaseModel):
    id: str
    fail_at_step: int = Field(gt=0)
    when: Literal["before", "after"] = "after"
    rollback: bool = True


class DeploymentPlan(BaseModel):
    actions: List[DeploymentAction] = Field(default_factory=list)
    propagation: PropagationPolicy = Field(default_factory=PropagationPolicy)
    sessions: List[SessionCredential] = Field(default_factory=list)
    legitimate_access: List[LegitimateAccess] = Field(default_factory=list)
    failure_profiles: List[FailureProfile] = Field(default_factory=list)


class Scenario(BaseModel):
    id: str
    title: str
    description: str
    compromised_principal: str
    protected_resource: ProtectedResource
    context: Dict[str, str] = Field(default_factory=dict)
    before: IAMConfig
    after: IAMConfig
    deployment: Optional[DeploymentPlan] = None


class PolicyEvidence(BaseModel):
    policy_name: str
    policy_type: str
    source: str
    attachment: Optional[str] = None
    statement_id: Optional[str] = None
    effect: str
    actions: List[str] = Field(default_factory=list)
    resources: List[str] = Field(default_factory=list)
    principals: List[str] = Field(default_factory=list)
    conditions: List[ConditionClause] = Field(default_factory=list)
    note: str


class PermissionDecision(BaseModel):
    decision: Literal["ALLOW", "DENY", "UNKNOWN"]
    reason: str
    evidence: List[PolicyEvidence] = Field(default_factory=list)
    unsupported: List[str] = Field(default_factory=list)
    explicit_deny: bool = False


class PermissionEntry(BaseModel):
    principal: str
    action: str
    resource: str
    effect: Effect
    policy_name: str
    policy_type: str
    source: str
    attachment: Optional[str] = None
    statement_id: Optional[str] = None
    conditions: str
    unsupported: List[str] = Field(default_factory=list)


class ModifiedPermission(BaseModel):
    before: PermissionEntry
    after: PermissionEntry
    reason: str


class DangerousChange(BaseModel):
    kind: str
    principal: str
    action: str
    resource: str
    description: str


class PermissionDiff(BaseModel):
    added: List[PermissionEntry] = Field(default_factory=list)
    removed: List[PermissionEntry] = Field(default_factory=list)
    unchanged: List[PermissionEntry] = Field(default_factory=list)
    modified: List[ModifiedPermission] = Field(default_factory=list)
    surviving: List[PermissionEntry] = Field(default_factory=list)
    dangerous_changes: List[DangerousChange] = Field(default_factory=list)
    unsupported_statements: List[str] = Field(default_factory=list)
    summary: Dict[str, int] = Field(default_factory=dict)
