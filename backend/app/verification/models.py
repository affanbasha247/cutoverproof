"""Formal verification result models."""

from typing import List, Literal, Optional

from pydantic import BaseModel, Field

from app.policy.models import ProtectedResource
from app.simulator.models import AttackPath


class SolverOutcome(BaseModel):
    status: Literal["SAT", "UNSAT", "UNKNOWN"]
    security_status: Literal["UNSAFE", "SAFE", "UNKNOWN"]
    invariant: str
    solver_version: str
    timeout_ms: int
    reason: str
    counterexample_paths: List[AttackPath] = Field(default_factory=list)
    reachable_principals: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)


class VerificationResult(BaseModel):
    scenario_id: str
    compromised_principal: str
    protected_resource: ProtectedResource
    before: SolverOutcome
    after: SolverOutcome
    cutover_status: Literal["SAFE", "UNSAFE", "UNKNOWN"]
    invariant: str
    detected_attack_paths: List[AttackPath] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)
    unsupported: Optional[List[str]] = None
