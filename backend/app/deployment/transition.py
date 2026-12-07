"""Deterministic deployment-state simulation.

The simulator owns the transition semantics: typed actions, per-category
propagation, active sessions, failure states, and snapshot rollback. Each stage
is evaluated by the same graph and Z3 engine used for static scenarios.
"""

import json
import time
from typing import Dict, List, Optional, Sequence, Set, Tuple

from app.deployment.actions import (
    ACTION_PROPAGATION_CATEGORY,
    DeploymentError,
    apply_action,
    effective_configuration,
)
from app.deployment.models import (
    DeploymentStage,
    FailureResult,
    LegitimateAccessDecision,
    TransitionMetrics,
    TransitionSimulation,
)
from app.policy.evaluator import evaluate_resource_requirement
from app.policy.models import (
    DeploymentAction,
    DeploymentPlan,
    Scenario,
    SessionCredential,
)
from app.simulator.attack import simulate_config
from app.verification.z3_engine import verify_simulation

LIMITATIONS = [
    "Propagation delays are logical model stages, not AWS service guarantees.",
    "Rollback restores the pre-deployment snapshot; it does not call AWS inverse APIs.",
    "Session policies are not modeled; role permissions are re-evaluated for active sessions.",
    "The planner is local and bounded; it does not prove safety outside the documented model.",
]


class TransitionSimulator:
    def __init__(self, scenario: Scenario, *, timeout_ms: int = 3000):
        if scenario.deployment is None:
            raise ValueError("scenario has no deployment plan")
        self.scenario = scenario
        self.plan: DeploymentPlan = scenario.deployment
        self.timeout_ms = timeout_ms
        self.cache: Dict[Tuple[str, Tuple[str, ...]], Tuple[object, object, List[LegitimateAccessDecision]]] = {}
        self.run_solver_calls = 0

    def active_sessions(self, tick: int) -> List[SessionCredential]:
        result: List[SessionCredential] = []
        for session in self.plan.sessions:
            if session.valid_from_step > tick:
                continue
            if session.valid_until_step is not None and tick > session.valid_until_step:
                continue
            result.append(session)
        return result

    def _evaluate(
        self,
        config,
        *,
        tick: int,
        kind: str,
        action_ids: Sequence[str],
        pending: Sequence[DeploymentAction],
    ):
        sessions = self.active_sessions(tick)
        key = (
            json.dumps(effective_configuration(config), sort_keys=True),
            tuple(session.session_id for session in sessions),
        )
        cached = self.cache.get(key)
        if cached is not None:
            simulation, verification, legitimate = cached
            cached_hit = True
        else:
            simulation = simulate_config(
                self.scenario.id,
                config,
                self.scenario.compromised_principal,
                self.scenario.protected_resource,
                self.scenario.context,
                active_sessions=sessions,
            )
            verification = verify_simulation(simulation, timeout_ms=self.timeout_ms)
            legitimate = []
            for access in self.plan.legitimate_access:
                decision = evaluate_resource_requirement(
                    config,
                    access.principal,
                    access.protected_resource,
                    self.scenario.context,
                )[0]
                legitimate.append(
                    LegitimateAccessDecision(
                        name=access.name,
                        principal=access.principal,
                        decision=decision,
                    )
                )
            self.cache[key] = (simulation, verification, legitimate)
            self.run_solver_calls += 1
            cached_hit = False

        unknown_legit = any(
            decision.decision.decision == "UNKNOWN" for decision in legitimate
        )
        if verification.status == "UNKNOWN" or unknown_legit:
            status = "UNKNOWN"
        elif verification.status == "SAT":
            status = "UNSAFE"
        elif any(
            decision.decision.decision != "ALLOW" for decision in legitimate
        ):
            status = "UNSAFE"
        else:
            status = "SAFE"

        if status == "SAFE":
            reason = "No modeled attacker path and all legitimate access checks passed."
        elif status == "UNKNOWN":
            reason = verification.reason if verification.status == "UNKNOWN" else "A legitimate access check is unknown."
        elif verification.status == "SAT":
            reason = "A modeled attacker path exists at this stage."
        else:
            reason = "A legitimate access requirement is not allowed at this stage."

        stage = DeploymentStage(
            index=0,
            tick=tick,
            kind=kind,  # type: ignore[arg-type]
            action_ids=list(action_ids),
            pending_action_ids=[action.id for action in pending],
            active_sessions=[session.session_id for session in sessions],
            status=status,  # type: ignore[arg-type]
            reason=reason,
            simulation=simulation,
            verification=verification,
            legitimate=legitimate,
        )
        return stage, cached_hit

    @staticmethod
    def _due(
        config,
        pending: List[Tuple[int, DeploymentAction]],
        tick: int,
    ):
        remaining: List[Tuple[int, DeploymentAction]] = []
        for effective_at, action in sorted(pending, key=lambda item: item[0]):
            if effective_at <= tick:
                config = apply_action(config, action)
            else:
                remaining.append((effective_at, action))
        return config, remaining

    def _stage(
        self,
        config,
        *,
        index: int,
        tick: int,
        kind: str,
        action_ids: Sequence[str],
        pending: Sequence[DeploymentAction],
    ) -> DeploymentStage:
        stage, _ = self._evaluate(config, tick=tick, kind=kind, action_ids=action_ids, pending=pending)
        stage.index = index
        return stage

    def _run_normal(self, action_ids: Sequence[str]) -> List[DeploymentStage]:
        actions = {action.id: action for action in self.plan.actions}
        ordered = [actions[action_id] for action_id in action_ids]
        config = self.scenario.before.model_copy(deep=True)
        pending: List[Tuple[int, DeploymentAction]] = []
        applied: List[str] = []
        stages = [
            self._stage(
                config,
                index=1,
                tick=0,
                kind="initial",
                action_ids=[],
                pending=[],
            )
        ]

        tick = 0
        for action in ordered:
            tick += 1
            config, pending = self._due(config, pending, tick)
            delay = getattr(self.plan.propagation, ACTION_PROPAGATION_CATEGORY[action.kind])
            if delay == 0:
                config = apply_action(config, action)
            else:
                pending.append((tick + delay, action))
            applied.append(action.id)
            stages.append(
                self._stage(
                    config,
                    index=len(stages) + 1,
                    tick=tick,
                    kind="action",
                    action_ids=applied,
                    pending=[item[1] for item in pending],
                )
            )

        while pending:
            tick += 1
            before = len(pending)
            config, pending = self._due(config, pending, tick)
            if len(pending) == before:
                continue
            stages.append(
                self._stage(
                    config,
                    index=len(stages) + 1,
                    tick=tick,
                    kind="settled",
                    action_ids=applied,
                    pending=[item[1] for item in pending],
                )
            )
        return stages

    def _run_failure(self, profile) -> FailureResult:
        actions = self.plan.actions
        fail_at = profile.fail_at_step
        config = self.scenario.before.model_copy(deep=True)
        pending: List[Tuple[int, DeploymentAction]] = []
        applied: List[str] = []
        tick = 0
        failure_stage = None

        for index, action in enumerate(actions, start=1):
            tick = index
            config, pending = self._due(config, pending, tick)
            if profile.when == "before" and index == fail_at:
                failure_stage = self._stage(
                    config,
                    index=1,
                    tick=tick,
                    kind="failure",
                    action_ids=applied,
                    pending=[item[1] for item in pending],
                )
                break

            delay = getattr(self.plan.propagation, ACTION_PROPAGATION_CATEGORY[action.kind])
            if delay == 0:
                config = apply_action(config, action)
            else:
                pending.append((tick + delay, action))
            applied.append(action.id)

            if profile.when == "after" and index == fail_at:
                failure_stage = self._stage(
                    config,
                    index=1,
                    tick=tick,
                    kind="failure",
                    action_ids=applied,
                    pending=[item[1] for item in pending],
                )
                break

        if failure_stage is None:
            raise DeploymentError(
                f"failure profile {profile.id} did not produce a failure stage"
            )

        rollback_stage = None
        if profile.rollback:
            rollback_stage = self._stage(
                self.scenario.before.model_copy(deep=True),
                index=2,
                tick=tick,
                kind="rollback",
                action_ids=[],
                pending=[],
            )
        return FailureResult(
            profile_id=profile.id,
            fail_at_step=fail_at,
            when=profile.when,
            failure_stage=failure_stage,
            rollback_stage=rollback_stage,
            discarded_pending=[action.id for _, action in pending],
        )

    def run(
        self,
        action_ids: Optional[Sequence[str]] = None,
        *,
        failure_profile_id: Optional[str] = None,
        sequence_id: str = "sequence",
    ) -> TransitionSimulation:
        started = time.perf_counter()
        self.run_solver_calls = 0
        if action_ids is None:
            ordered_ids = [action.id for action in self.plan.actions]
        else:
            ordered_ids = list(action_ids)
            known = {action.id for action in self.plan.actions}
            if len(ordered_ids) != len(self.plan.actions) or set(ordered_ids) != known:
                raise DeploymentError(
                    "action_ids must contain every deployment action exactly once"
                )

        stages = self._run_normal(ordered_ids)
        profiles = self.plan.failure_profiles
        if failure_profile_id is not None:
            profiles = [profile for profile in profiles if profile.id == failure_profile_id]
            if not profiles:
                raise DeploymentError(f"unknown failure profile: {failure_profile_id}")
        failures = [self._run_failure(profile) for profile in profiles]

        deployment_stages = [stage for stage in stages if stage.kind != "initial"]
        unsafe = sum(1 for stage in deployment_stages if stage.status == "UNSAFE")
        unknown = sum(1 for stage in deployment_stages if stage.status == "UNKNOWN")
        legit = sum(
            1
            for stage in deployment_stages
            if any(item.decision.decision != "ALLOW" for item in stage.legitimate)
        )
        exposure = sum(
            1 for stage in deployment_stages if stage.simulation.allowed_paths > 0
        )
        failure_exposure = 0
        for failure in failures:
            failure_exposure += (
                1 if failure.failure_stage.simulation.allowed_paths > 0 else 0
            )
            if (
                failure.rollback_stage is not None
                and failure.rollback_stage.simulation.allowed_paths > 0
            ):
                failure_exposure += 1

        if unknown:
            status = "UNKNOWN"
        elif unsafe:
            status = "UNSAFE"
        else:
            status = "SAFE"
        metrics = TransitionMetrics(
            unsafe_stages=unsafe,
            unknown_stages=unknown,
            legitimate_failures=legit,
            exposure_ticks=exposure,
            completion_steps=len(deployment_stages),
            failure_exposure_ticks=failure_exposure,
            solver_calls=self.run_solver_calls,
            verification_ms=round((time.perf_counter() - started) * 1000, 3),
        )
        return TransitionSimulation(
            scenario_id=self.scenario.id,
            sequence_id=sequence_id,
            status=status,  # type: ignore[arg-type]
            stages=stages,
            failure_results=failures,
            metrics=metrics,
            limitations=LIMITATIONS,
        )