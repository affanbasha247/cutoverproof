"""Pydantic response and request models for the CutoverProof API."""

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

from app.policy.models import PermissionDiff, ProtectedResource
from app.simulator.models import CutoverSimulation
from app.verification.models import VerificationResult


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    mode: str


class LatestActivity(BaseModel):
    report_id: str
    title: str
    security_status: str
    created_at: str


class OverviewResponse(BaseModel):
    scenarios_tested: int
    safe_transitions: int
    unsafe_transitions: int
    attack_paths: int
    latest_activity: Optional[LatestActivity] = None
    security_status: Literal["no_data", "safe", "at_risk", "unknown"]


class ConfigFileInfo(BaseModel):
    id: str
    filename: str
    size_bytes: int
    modified_at: str


class ConfigListResponse(BaseModel):
    configs: List[ConfigFileInfo]


class ReportFileInfo(BaseModel):
    id: str
    filename: str
    title: Optional[str] = None
    created_at: Optional[str] = None
    security_status: Optional[str] = None


class ReportListResponse(BaseModel):
    reports: List[ReportFileInfo]


class ScenarioSummary(BaseModel):
    id: str
    title: str
    description: str
    has_deployment_plan: bool = False


class ScenarioListResponse(BaseModel):
    scenarios: List[ScenarioSummary]


class PolicyValidateRequest(BaseModel):
    document: Dict[str, Any]
    policy_type: Literal["identity", "trust", "resource", "kms_key"] = "identity"
    source: Literal["managed", "inline", "trust", "bucket", "kms_key"] = "managed"
    name: str = "policy"
    attachment: Optional[str] = None


class PermissionEvaluateRequest(BaseModel):
    config: Dict[str, Any]
    principal: str
    action: str
    resource: str
    context: Dict[str, str] = Field(default_factory=dict)


class PermissionDiffRequest(BaseModel):
    scenario_id: Optional[str] = None
    before: Optional[Dict[str, Any]] = None
    after: Optional[Dict[str, Any]] = None
    compromised_principal: Optional[str] = None
    protected_resource: Optional[ProtectedResource] = None


class ScenarioRequest(BaseModel):
    scenario_id: str


class VerificationRequest(BaseModel):
    scenario_id: str
    timeout_ms: int = Field(default=3000, ge=100, le=10000)


class ScenarioAnalysisResponse(BaseModel):
    scenario_id: str
    title: str
    description: str
    compromised_principal: str
    protected_resource: ProtectedResource
    cutover_status: Literal["SAFE", "UNSAFE", "UNKNOWN"]
    reason: str
    diff: PermissionDiff
    simulation: CutoverSimulation
    verification: VerificationResult


class TransitionRequest(BaseModel):
    scenario_id: str
    action_ids: Optional[List[str]] = None
    failure_profile_id: Optional[str] = None


class PlannerRequest(BaseModel):
    scenario_id: str


class ReportGenerateRequest(BaseModel):
    scenario_id: str
    include_planner: bool = True


class ReportGenerateResponse(BaseModel):
    id: str
    filename: str
    created_at: str
    security_status: str
    report: Dict[str, Any]
