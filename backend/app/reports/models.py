"""Versioned report models."""

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

from app.policy.models import ProtectedResource
from app.simulator.models import AttackPath


class ReportSummary(BaseModel):
    scenarios_tested: int = 1
    attack_paths: List[AttackPath] = Field(default_factory=list)


class ReportDocument(BaseModel):
    schema_version: int = 1
    id: str
    created_at: str
    title: str
    description: str
    scenario_id: str
    compromised_principal: str
    protected_resource: ProtectedResource
    security_status: Literal["safe", "at_risk", "unknown"]
    summary: ReportSummary = Field(default_factory=ReportSummary)
    analysis: Dict[str, Any] = Field(default_factory=dict)
    planner: Optional[Dict[str, Any]] = None
    transition: Optional[Dict[str, Any]] = None
    recommendations: List[str] = Field(default_factory=list)
    assumptions: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)


class ReportGenerateResponse(BaseModel):
    id: str
    filename: str
    created_at: str
    security_status: str
    report: ReportDocument