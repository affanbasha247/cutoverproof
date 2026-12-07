"""Z3 verification over the concrete authorization graph.

The policy evaluator determines whether each supported edge exists. Z3 then
checks reachability through those edges. This separation is deliberate: the
solver verifies the graph produced by the preceding engines rather than
re-implementing wildcard policy matching in a second, disconnected model.
"""

from typing import Dict, List, Optional, Set, Tuple

import z3

from app.simulator.models import AttackPath, SimulationResult
from app.verification.models import SolverOutcome, VerificationResult

INVARIANT = (
    "NOT Reachable(compromised_principal, protected_resource): the compromised "
    "principal must have no supported path to the protected S3 object and its "
    "required KMS key after the cutover."
)

LIMITATIONS = [
    "Z3 verifies reachability over the deterministic, supported authorization edges produced by the evaluator.",
    "IAM wildcard matching and condition evaluation happen in the Python evaluator, not inside Z3.",
    "The model is same-account only and does not include SCPs, permission boundaries, sessions, propagation delays, or Terraform.",
    "KMS grants are modeled as direct allows; an explicit Deny in the key policy still blocks the grant.",
    "A matching statement with unsupported conditions produces UNKNOWN rather than an optimistic result.",
]


def _principal_arns(simulation: SimulationResult) -> List[str]:
    result: List[str] = []
    for node in simulation.graph_nodes:
        if node.kind == "principal" and node.arn and node.arn not in result:
            result.append(node.arn)
    if simulation.compromised_principal not in result:
        result.insert(0, simulation.compromised_principal)
    return result


def _access_by_principal(simulation: SimulationResult) -> Dict[str, Tuple[str, Optional[str]]]:
    access: Dict[str, Tuple[str, Optional[str]]] = {}
    for arn in _principal_arns(simulation):
        read: Optional[str] = None
        decrypt: Optional[str] = None
        source = f"principal:{arn}"
        for edge in simulation.graph_edges:
            if edge.source != source:
                continue
            if edge.id.startswith("read:"):
                read = edge.decision
            elif edge.id.startswith("decrypt:"):
                decrypt = edge.decision
        access[arn] = (read or "DENY", decrypt)
    return access


def _unknown_paths(simulation: SimulationResult) -> List[AttackPath]:
    return [path for path in simulation.paths if path.status == "UNKNOWN"]


def verify_simulation(
    simulation: SimulationResult, *, timeout_ms: int = 3000
) -> SolverOutcome:
    principal_arns = _principal_arns(simulation)
    access = _access_by_principal(simulation)
    allowed_principals = [
        arn
        for arn in principal_arns
        if access[arn][0] == "ALLOW"
        and (access[arn][1] is None or access[arn][1] == "ALLOW")
    ]

    if _unknown_paths(simulation) and not any(
        path.status == "ALLOW" for path in simulation.paths
    ):
        return SolverOutcome(
            status="UNKNOWN",
            security_status="UNKNOWN",
            invariant=INVARIANT,
            solver_version=z3.get_version_string(),
            timeout_ms=timeout_ms,
            reason=(
                "The authorization graph contains a path that depends on unsupported "
                "or indeterminate semantics. Z3 does not turn that path into either "
                "a SAT or an UNSAT verdict."
            ),
            limitations=LIMITATIONS,
        )

    reachable = {
        arn: z3.Bool(f"reachable_{index}")
        for index, arn in enumerate(principal_arns)
    }
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    solver.add(reachable[simulation.compromised_principal])

    assume_edges = [
        edge
        for edge in simulation.graph_edges
        if edge.mechanism in {"assume_role", "session_credential"}
    ]

    # Reachability is defined by incoming supported assume edges. Without this
    # equation, a solver could arbitrarily set an unreachable role to true.
    for arn in principal_arns:
        if arn == simulation.compromised_principal:
            continue
        incoming = [
            reachable[edge.source[len("principal:") :]]
            for edge in assume_edges
            if edge.decision == "ALLOW"
            and edge.target == f"principal:{arn}"
        ]
        solver.add(reachable[arn] == z3.Or(incoming) if incoming else reachable[arn] == False)

    if allowed_principals:
        access_formula = z3.Or(
            [reachable[arn] for arn in allowed_principals]
        )
    else:
        access_formula = z3.BoolVal(False)
    solver.add(access_formula)
    result = solver.check()

    if result == z3.unknown:
        return SolverOutcome(
            status="UNKNOWN",
            security_status="UNKNOWN",
            invariant=INVARIANT,
            solver_version=z3.get_version_string(),
            timeout_ms=timeout_ms,
            reason=f"Z3 returned unknown: {solver.reason_unknown()}.",
            limitations=LIMITATIONS,
        )

    if result == z3.unsat:
        return SolverOutcome(
            status="UNSAT",
            security_status="SAFE",
            invariant=INVARIANT,
            solver_version=z3.get_version_string(),
            timeout_ms=timeout_ms,
            reason=(
                "No assignment can reach a principal with every required S3 and KMS "
                "capability in the encoded post-cutover graph."
            ),
            reachable_principals=[],
            limitations=LIMITATIONS,
        )

    model = solver.model()
    reached = [
        arn
        for arn in principal_arns
        if z3.is_true(model.eval(reachable[arn], model_completion=True))
    ]
    counterexamples = [
        path for path in simulation.paths if path.status == "ALLOW"
    ]
    if not counterexamples:
        return SolverOutcome(
            status="UNKNOWN",
            security_status="UNKNOWN",
            invariant=INVARIANT,
            solver_version=z3.get_version_string(),
            timeout_ms=timeout_ms,
            reason=(
                "Z3 returned SAT, but the simulator did not preserve a traceable "
                "allowed path. The result is intentionally not treated as safe."
            ),
            reachable_principals=reached,
            limitations=LIMITATIONS,
        )

    return SolverOutcome(
        status="SAT",
        security_status="UNSAFE",
        invariant=INVARIANT,
        solver_version=z3.get_version_string(),
        timeout_ms=timeout_ms,
        reason=(
            "Z3 found a reachable principal with all required S3 and KMS "
            "capabilities, so the security invariant is violated."
        ),
        counterexample_paths=counterexamples,
        reachable_principals=reached,
        limitations=LIMITATIONS,
    )


def verify_scenario(
    before: SimulationResult,
    after: SimulationResult,
    *,
    timeout_ms: int = 3000,
) -> VerificationResult:
    before_outcome = verify_simulation(before, timeout_ms=timeout_ms)
    after_outcome = verify_simulation(after, timeout_ms=timeout_ms)
    unsupported: Set[str] = set()
    for path in before.paths + after.paths:
        unsupported.update(path.unsupported)
    return VerificationResult(
        scenario_id=after.scenario_id,
        compromised_principal=after.compromised_principal,
        protected_resource=after.protected_resource,
        before=before_outcome,
        after=after_outcome,
        cutover_status=after_outcome.security_status,
        invariant=INVARIANT,
        detected_attack_paths=after_outcome.counterexample_paths,
        limitations=sorted(set(LIMITATIONS + after_outcome.limitations)),
        unsupported=sorted(unsupported) if unsupported else None,
    )
