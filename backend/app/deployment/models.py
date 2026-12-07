"""Response models for deployment-state simulation."""

from typing import List, Literal, Optional

from pydantic import BaseModel, Field

from app.policy.models import PermissionDecision
from app.simulator.models import SimulationResult
from app.verification.models import SolverOutcome


class LegitimateAccessDecision(BaseModel):
    name: str
    principal: str
    decision: PermissionDecision


class DeploymentStage(BaseModel):
    index: int
    tick: int
    kind: Literal["initial", "action", "settled", "failure", "rollback"]
    action_ids: List[str] = Field(default_factory=list)
    pending_action_ids: List[str] = Field(default_factory=list)
    active_sessions: List[str] = Field(default_factory=list)
    status: Literal["SAFE", "UNSAFE", "UNKNOWN"]
    reason: str
    simulation: SimulationResult
    verification: SolverOutcome
    legitimate: List[LegitimateAccessDecision] = Field(default_factory=list)


class FailureResult(BaseModel):
    profile_id: str
    fail_at_step: int
    when: Literal["before", "after"]
    failure_stage: DeploymentStage
    rollback_stage: Optional[DeploymentStage] = None
    discarded_pending: List[str] = Field(default_factory=list)


class TransitionMetrics(BaseModel):
    unsafe_stages: int = 0
    unknown_stages: int = 0
    legitimate_failures: int = 0
    exposure_ticks: int = 0
    completion_steps: int = 0
    failure_exposure_ticks: int = 0
    solver_calls: int = 0
    verification_ms: float = 0.0


class TransitionSimulation(BaseModel):
    scenario_id: str
    sequence_id: str
    status: Literal["SAFE", "UNSAFE", "UNKNOWN"]
    stages: List[DeploymentStage] = Field(default_factory=list)
    failure_results: List[FailureResult] = Field(default_factory=list)
    metrics: TransitionMetrics = Field(default_factory=TransitionMetrics)
    limitations: List[str] = Field(default_factory=list)

class PlannerCandidate(BaseModel):
    strategy: str
    label: str
    action_ids: List[str] = Field(default_factory=list)
    status: Literal["SAFE", "UNSAFE", "UNKNOWN"]
    accepted: bool = False
    failure_safe: bool = False
    metrics: TransitionMetrics = Field(default_factory=TransitionMetrics)
    simulation: Optional[TransitionSimulation] = None


class PlannerResult(BaseModel):
    scenario_id: str
    status: Literal["SAFE", "UNSAFE", "UNKNOWN"]
    recommended: Optional[PlannerCandidate] = None
    candidates: List[PlannerCandidate] = Field(default_factory=list)
    baselines: List[PlannerCandidate] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)
