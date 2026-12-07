"""Deterministic authorization-graph and attack-path simulation."""

from collections import defaultdict
from typing import Dict, List, Optional, Sequence, Set, Tuple

from app.policy.evaluator import evaluate_assume, evaluate_permission
from app.policy.models import (
    IAMConfig,
    PermissionDecision,
    PolicyEvidence,
    ProtectedResource,
    Scenario,
    SessionCredential,
)
from app.simulator.models import (
    AttackPath,
    CutoverSimulation,
    GraphEdge,
    GraphNode,
    SimulationResult,
)

MAX_PATHS = 25


def _principal_node(arn: str, label: str) -> GraphNode:
    return GraphNode(
        id=f"principal:{arn}",
        label=label,
        kind="principal",
        arn=arn,
    )


def _resource_node(arn: str, label: str, kind: str) -> GraphNode:
    return GraphNode(
        id=f"{kind}:{arn}",
        label=label,
        kind="resource" if kind == "resource" else "kms_key",
        arn=arn,
    )


def _combined_requirements(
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
            reason="An explicit Deny applies to at least one required action.",
            evidence=evidence,
            unsupported=sorted(set(unsupported)),
            explicit_deny=True,
        )
    if any(decision.decision == "UNKNOWN" for decision in decisions):
        return PermissionDecision(
            decision="UNKNOWN",
            reason="At least one required action could not be evaluated.",
            evidence=evidence,
            unsupported=sorted(set(unsupported)),
        )
    if decisions and all(decision.decision == "ALLOW" for decision in decisions):
        return PermissionDecision(
            decision="ALLOW",
            reason=reason,
            evidence=evidence,
            unsupported=sorted(set(unsupported)),
        )
    return PermissionDecision(
        decision="DENY",
        reason="At least one required action is not allowed.",
        evidence=evidence,
        unsupported=sorted(set(unsupported)),
    )


def _access_decisions(
    config: IAMConfig,
    principal: str,
    protected_resource: ProtectedResource,
    context: Dict[str, str],
) -> Tuple[PermissionDecision, Optional[PermissionDecision]]:
    s3_decisions = [
        evaluate_permission(config, principal, action, protected_resource.arn, context)
        for action in protected_resource.required_actions
    ]
    s3 = _combined_requirements(
        s3_decisions,
        "Every required S3 action is allowed for this principal.",
    )
    kms: Optional[PermissionDecision] = None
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
        kms = _combined_requirements(
            kms_decisions,
            "Every required KMS action is allowed for this principal.",
        )
    return s3, kms


def _mechanism(decision: PermissionDecision) -> str:
    types = {evidence.policy_type for evidence in decision.evidence}
    if not types:
        return "implicit_deny"
    if "kms_grant" in types:
        return "kms_grant"
    if "trust" in types:
        return "trust_policy"
    if "resource" in types or "kms_key" in types:
        return "resource_policy"
    return "identity_policy"


def _edge(
    *,
    edge_id: str,
    source: str,
    target: str,
    mechanism: str,
    action: str,
    decision: PermissionDecision,
) -> GraphEdge:
    return GraphEdge(
        id=edge_id,
        source=source,
        target=target,
        mechanism=mechanism,
        action=action,
        decision=decision.decision,
        reason=decision.reason,
        evidence=decision.evidence,
        unsupported=decision.unsupported,
    )


def _access_edge_decision(decision: PermissionDecision) -> bool:
    return decision.decision in {"ALLOW", "UNKNOWN"}


def _path_status(
    assume_edges: Sequence[GraphEdge],
    s3: PermissionDecision,
    kms: Optional[PermissionDecision],
) -> Optional[str]:
    if s3.decision == "DENY" or (kms is not None and kms.decision == "DENY"):
        return None
    if any(edge.decision == "UNKNOWN" for edge in assume_edges):
        return "UNKNOWN"
    if s3.decision == "UNKNOWN" or (kms is not None and kms.decision == "UNKNOWN"):
        return "UNKNOWN"
    return "ALLOW"


def simulate_config(
    scenario_id: str,
    config: IAMConfig,
    compromised_principal: str,
    protected_resource: ProtectedResource,
    context: Dict[str, str],
    active_sessions: Sequence[SessionCredential] = (),
) -> SimulationResult:
    principal_labels: Dict[str, str] = {compromised_principal: "Compromised principal"}
    for role in config.roles:
        principal_labels[role.arn] = role.name
    for user in config.users:
        principal_labels.setdefault(user.arn, user.name)

    nodes: List[GraphNode] = [
        _principal_node(compromised_principal, principal_labels[compromised_principal])
    ]
    for role in config.roles:
        nodes.append(_principal_node(role.arn, role.name))
    s3_node = _resource_node(protected_resource.arn, protected_resource.name, "resource")
    nodes.append(s3_node)
    kms_node: Optional[GraphNode] = None
    if protected_resource.kms_key_arn:
        kms_node = _resource_node(
            protected_resource.kms_key_arn, "Encryption key", "kms"
        )
        nodes.append(kms_node)

    edges: List[GraphEdge] = []
    assume_edges: List[GraphEdge] = []
    callers = [compromised_principal] + [role.arn for role in config.roles]
    for caller in callers:
        for role in config.roles:
            if caller == role.arn:
                continue
            decision = evaluate_assume(config, caller, role, context)
            if decision.decision == "DENY":
                continue
            edge = _edge(
                edge_id=f"assume:{caller}:{role.arn}",
                source=f"principal:{caller}",
                target=f"principal:{role.arn}",
                mechanism="assume_role",
                action="sts:AssumeRole",
                decision=decision,
            )
            edges.append(edge)
            assume_edges.append(edge)

    for session in active_sessions:
        role = next((item for item in config.roles if item.arn == session.role_arn), None)
        if role is None:
            continue
        evidence = PolicyEvidence(
            policy_name=session.session_id,
            policy_type="session",
            source="session",
            attachment=role.arn,
            statement_id=session.session_id,
            effect="Allow",
            actions=["sts:AssumeRole"],
            resources=[role.arn],
            principals=[compromised_principal],
            note="A valid attacker-held session acts as the role while its role policies allow the request.",
        )
        edge = GraphEdge(
            id=f"session:{session.session_id}",
            source=f"principal:{compromised_principal}",
            target=f"principal:{role.arn}",
            mechanism="session_credential",
            action="sts:AssumeRole",
            decision="ALLOW",
            reason="An active modeled session credential is valid at this stage.",
            evidence=[evidence],
            unsupported=[],
        )
        edges.append(edge)
        assume_edges.append(edge)

    access: Dict[str, Tuple[PermissionDecision, Optional[PermissionDecision]]] = {}
    for principal in callers:
        s3, kms = _access_decisions(config, principal, protected_resource, context)
        access[principal] = (s3, kms)
        if _access_edge_decision(s3):
            edges.append(
                _edge(
                    edge_id=f"read:{principal}:{protected_resource.arn}",
                    source=f"principal:{principal}",
                    target=s3_node.id,
                    mechanism=_mechanism(s3),
                    action=protected_resource.required_actions[0],
                    decision=s3,
                )
            )
        if kms is not None and kms_node is not None and _access_edge_decision(kms):
            edges.append(
                _edge(
                    edge_id=f"decrypt:{principal}:{protected_resource.kms_key_arn}",
                    source=f"principal:{principal}",
                    target=kms_node.id,
                    mechanism=_mechanism(kms),
                    action=protected_resource.required_kms_actions[0],
                    decision=kms,
                )
            )

    adjacency: Dict[str, List[GraphEdge]] = defaultdict(list)
    for edge in assume_edges:
        source_arn = edge.source.split("principal:", 1)[1]
        adjacency[source_arn].append(edge)
    for source in adjacency:
        adjacency[source].sort(key=lambda edge: edge.target)

    paths: List[AttackPath] = []
    seen: Set[Tuple[Tuple[str, ...], str]] = set()

    def walk(
        current: str,
        principal_path: List[str],
        edge_path: List[GraphEdge],
        visited: Set[str],
    ) -> None:
        s3, kms = access[current]
        status = _path_status(edge_path, s3, kms)
        if status is not None:
            node_path = [f"principal:{arn}" for arn in principal_path]
            if s3.decision != "DENY":
                node_path.append(s3_node.id)
            if kms_node is not None and kms is not None and kms.decision != "DENY":
                node_path.append(kms_node.id)
            access_edges = [
                edge
                for edge in edges
                if edge.source == f"principal:{current}"
                and (edge.id.startswith("read:") or edge.id.startswith("decrypt:"))
            ]
            path_edges = list(edge_path) + access_edges
            path_key = (tuple(principal_path), status)
            if path_key not in seen:
                seen.add(path_key)
                unsupported = sorted(
                    set(
                        reason
                        for edge in path_edges
                        for reason in edge.unsupported
                    )
                    | set(s3.unsupported)
                    | set(kms.unsupported if kms is not None else [])
                )
                paths.append(
                    AttackPath(
                        id=f"path-{len(paths) + 1:02d}",
                        status=status,  # type: ignore[arg-type]
                        principal=current,
                        nodes=node_path,
                        edges=path_edges,
                        s3_decision=s3,
                        kms_decision=kms,
                        unsupported=unsupported,
                    )
                )

        if len(principal_path) > len(config.roles):
            return
        for edge in adjacency.get(current, []):
            target_arn = edge.target.split("principal:", 1)[1]
            if target_arn in visited:
                continue
            visited.add(target_arn)
            walk(
                target_arn,
                principal_path + [target_arn],
                edge_path + [edge],
                visited,
            )
            visited.remove(target_arn)

    walk(compromised_principal, [compromised_principal], [], {compromised_principal})

    paths.sort(key=lambda path: (0 if path.status == "ALLOW" else 1, len(path.edges), path.principal))
    paths = paths[:MAX_PATHS]
    for index, path in enumerate(paths):
        path.id = f"path-{index + 1:02d}"

    allowed_paths = sum(1 for path in paths if path.status == "ALLOW")
    unknown_paths = sum(1 for path in paths if path.status == "UNKNOWN")
    if allowed_paths:
        status = "UNSAFE"
    elif unknown_paths:
        status = "UNKNOWN"
    else:
        status = "SAFE"
    return SimulationResult(
        scenario_id=scenario_id,
        compromised_principal=compromised_principal,
        protected_resource=protected_resource,
        graph_nodes=nodes,
        graph_edges=edges,
        paths=paths,
        status=status,  # type: ignore[arg-type]
        allowed_paths=allowed_paths,
        unknown_paths=unknown_paths,
    )


def simulate_scenario(scenario: Scenario) -> CutoverSimulation:
    before = simulate_config(
        scenario.id,
        scenario.before,
        scenario.compromised_principal,
        scenario.protected_resource,
        scenario.context,
    )
    after = simulate_config(
        scenario.id,
        scenario.after,
        scenario.compromised_principal,
        scenario.protected_resource,
        scenario.context,
    )
    if after.status == "UNSAFE":
        reason = (
            f"{after.allowed_paths} supported attack path(s) remain after the cutover."
        )
    elif after.status == "UNKNOWN":
        reason = (
            "No supported attack path was confirmed, but at least one path depends "
            "on unsupported or indeterminate semantics."
        )
    else:
        reason = (
            "No supported attack path from the compromised principal to the "
            "protected resource remains in the post-cutover model."
        )
    return CutoverSimulation(
        scenario_id=scenario.id,
        before=before,
        after=after,
        cutover_status=after.status,
        reason=reason,
    )
