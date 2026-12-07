"""Orchestration for a complete bounded cutover analysis."""

from app.api.schemas import ScenarioAnalysisResponse
from app.policy.diff import diff_configs
from app.policy.models import Scenario
from app.simulator.attack import simulate_scenario
from app.verification.z3_engine import verify_scenario


def analyze_scenario(scenario: Scenario, *, timeout_ms: int = 3000) -> ScenarioAnalysisResponse:
    diff = diff_configs(
        scenario.before,
        scenario.after,
        compromised_principal=scenario.compromised_principal,
        protected_resource=scenario.protected_resource,
    )
    simulation = simulate_scenario(scenario)
    verification = verify_scenario(
        simulation.before,
        simulation.after,
        timeout_ms=timeout_ms,
    )
    return ScenarioAnalysisResponse(
        scenario_id=scenario.id,
        title=scenario.title,
        description=scenario.description,
        compromised_principal=scenario.compromised_principal,
        protected_resource=scenario.protected_resource,
        cutover_status=verification.cutover_status,
        reason=verification.after.reason,
        diff=diff,
        simulation=simulation,
        verification=verification,
    )
