"""Safe deployment planner.

The planner searches orderings of the explicit deployment actions, evaluates
every intermediate state with the same transition simulator and Z3 engine, and
reports measured baseline comparisons. It never marks a sequence safe from a
heuristic score alone.
"""

from itertools import permutations
from typing import Dict, List, Sequence, Set, Tuple

from app.deployment.actions import DeploymentError, apply_action
from app.deployment.models import (
    PlannerCandidate,
    PlannerResult,
    TransitionSimulation,
)
from app.deployment.transition import LIMITATIONS, TransitionSimulator
from app.policy.evaluator import evaluate_resource_requirement
from app.policy.models import DeploymentAction, Scenario, SessionCredential
from app.simulator.attack import simulate_config

BEAM_WIDTH = 24
EXHAUSTIVE_LIMIT = 6
STATUS_RANK = {"SAFE": 0, "UNKNOWN": 1, "UNSAFE": 2}


def deny_first_order(actions: Sequence[DeploymentAction]) -> List[str]:
    rank = {
        "replace_identity_policies": 0,
        "detach_managed_policy": 0,
        "remove_inline_policy": 0,
        "delete_kms_grant": 1,
        "replace_trust_policy": 2,
        "replace_bucket_policy": 3,
        "replace_key_policy": 3,
        "attach_managed_policy": 4,
        "add_inline_policy": 4,
        "add_kms_grant": 5,
    }
    ordered = sorted(
        enumerate(actions),
        key=lambda pair: (rank.get(pair[1].kind, 6), pair[0]),
    )
    return [action.id for _, action in ordered]


def _active_sessions(plan, tick: int) -> List[SessionCredential]:
    return [
        session
        for session in plan.sessions
        if session.valid_from_step <= tick
        and (session.valid_until_step is None or tick <= session.valid_until_step)
    ]


def _prefix_score(scenario: Scenario, prefix: Sequence[str]) -> Tuple[int, int, int]:
    plan = scenario.deployment
    assert plan is not None
    config = scenario.before.model_copy(deep=True)
    actions = {action.id: action for action in plan.actions}
    try:
        for action_id in prefix:
            config = apply_action(config, actions[action_id])
    except DeploymentError:
        return (2, 999, 999)
    simulation = simulate_config(
        scenario.id,
        config,
        scenario.compromised_principal,
        scenario.protected_resource,
        scenario.context,
        active_sessions=_active_sessions(plan, len(prefix)),
    )
    legit_failures = 0
    for access in plan.legitimate_access:
        decision = evaluate_resource_requirement(
            config,
            access.principal,
            access.protected_resource,
            scenario.context,
        )[0]
        if decision.decision != "ALLOW":
            legit_failures += 1
    return STATUS_RANK[simulation.status], simulation.allowed_paths, legit_failures


def _beam_sequences(scenario: Scenario, actions: Sequence[DeploymentAction]) -> List[Tuple[str, ...]]:
    beam: List[Tuple[str, ...]] = [()]
    for _ in actions:
        expanded: Set[Tuple[str, ...]] = set()
        for prefix in beam:
            remaining = [action.id for action in actions if action.id not in prefix]
            for action_id in remaining:
                expanded.add(prefix + (action_id,))
        if not expanded:
            break
        ranked = sorted(
            expanded,
            key=lambda sequence: (
                _prefix_score(scenario, sequence),
                sequence,
            ),
        )
        beam = ranked[:BEAM_WIDTH]
    return beam


def _candidate_key(candidate: PlannerCandidate) -> Tuple:
    return (
        STATUS_RANK[candidate.status],
        candidate.metrics.legitimate_failures,
        candidate.metrics.unsafe_stages,
        candidate.metrics.unknown_stages,
        candidate.metrics.exposure_ticks,
        candidate.metrics.failure_exposure_ticks,
        tuple(candidate.action_ids),
    )


def _summary(candidate: PlannerCandidate) -> PlannerCandidate:
    return candidate.model_copy(update={"simulation": None})


def plan_scenario(scenario: Scenario, *, timeout_ms: int = 3000) -> PlannerResult:
    plan = scenario.deployment
    if plan is None:
        raise ValueError("scenario has no deployment plan")

    actions = plan.actions
    n = len(actions)
    authored = tuple(action.id for action in actions)
    reverse = tuple(reversed(authored))
    deny_first = tuple(deny_first_order(actions))

    if n <= EXHAUSTIVE_LIMIT:
        sequences: List[Tuple[str, ...]] = list(permutations(authored))
    else:
        sequences = _beam_sequences(scenario, actions)

    labels: Dict[Tuple[str, ...], str] = {}
    if authored == deny_first:
        labels[authored] = "Authored / deny-first order"
    else:
        labels[authored] = "Authored order"
        labels[deny_first] = "Deny-first order"
    labels[reverse] = "Reverse order"
    ordered: List[Tuple[str, ...]] = []
    seen: Set[Tuple[str, ...]] = set()
    for sequence in (authored, deny_first, reverse) + tuple(sequences):
        if sequence in seen:
            continue
        seen.add(sequence)
        ordered.append(sequence)

    simulator = TransitionSimulator(scenario, timeout_ms=timeout_ms)
    candidates: List[PlannerCandidate] = []

    for index, sequence in enumerate(ordered, start=1):
        try:
            transition = simulator.run(sequence, sequence_id=f"candidate-{index}")
        except DeploymentError:
            continue
        failure_safe = all(
            failure.failure_stage.status == "SAFE"
            and all(
                decision.decision.decision == "ALLOW"
                for decision in failure.failure_stage.legitimate
            )
            for failure in transition.failure_results
        )
        candidate = PlannerCandidate(
            strategy=labels.get(sequence, f"Search candidate {index}"),
            label=f"Sequence {index}",
            action_ids=list(sequence),
            status=transition.status,
            accepted=transition.status == "SAFE",
            failure_safe=failure_safe,
            metrics=transition.metrics,
            simulation=transition,
        )
        candidates.append(candidate)

    if not candidates:
        return PlannerResult(
            scenario_id=scenario.id,
            status="UNKNOWN",
            recommended=None,
            candidates=[],
            baselines=[],
            limitations=LIMITATIONS,
        )

    candidates.sort(key=_candidate_key)
    best = candidates[0]
    recommended = None
    if best.status == "SAFE":
        full = best.simulation
        recommended = best.model_copy(update={"simulation": full})

    baseline_names = {
        "Authored order",
        "Deny-first order",
        "Authored / deny-first order",
        "Reverse order",
    }
    baselines = [
        _summary(candidate)
        for candidate in candidates
        if candidate.strategy in baseline_names
    ]
    summary_candidates = [
        _summary(candidate) if candidate.simulation is not None else candidate
        for candidate in candidates
    ]
    return PlannerResult(
        scenario_id=scenario.id,
        status=best.status,
        recommended=recommended,
        candidates=summary_candidates,
        baselines=baselines,
        limitations=LIMITATIONS,
    )