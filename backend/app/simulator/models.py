"""Authorization graph and attack-path result models."""

from typing import List, Literal, Optional

from pydantic import BaseModel, Field

from app.policy.models import PermissionDecision, PolicyEvidence, ProtectedResource


class GraphNode(BaseModel):
    id: str
    label: str
    kind: Literal["principal", "resource", "kms_key"]
    arn: Optional[str] = None


class GraphEdge(BaseModel):
    id: str
    source: str
    target: str
    mechanism: str
    action: str
    decision: Literal["ALLOW", "DENY", "UNKNOWN"]
    reason: str
    evidence: List[PolicyEvidence] = Field(default_factory=list)
    unsupported: List[str] = Field(default_factory=list)


class AttackPath(BaseModel):
    id: str
    status: Literal["ALLOW", "UNKNOWN"]
    principal: str
    nodes: List[str] = Field(default_factory=list)
    edges: List[GraphEdge] = Field(default_factory=list)
    s3_decision: PermissionDecision
    kms_decision: Optional[PermissionDecision] = None
    unsupported: List[str] = Field(default_factory=list)


class SimulationResult(BaseModel):
    scenario_id: str
    compromised_principal: str
    protected_resource: ProtectedResource
    graph_nodes: List[GraphNode] = Field(default_factory=list)
    graph_edges: List[GraphEdge] = Field(default_factory=list)
    paths: List[AttackPath] = Field(default_factory=list)
    status: Literal["SAFE", "UNSAFE", "UNKNOWN"]
    allowed_paths: int = 0
    unknown_paths: int = 0


class CutoverSimulation(BaseModel):
    scenario_id: str
    before: SimulationResult
    after: SimulationResult
    cutover_status: Literal["SAFE", "UNSAFE", "UNKNOWN"]
    reason: str
