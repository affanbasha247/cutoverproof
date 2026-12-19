"""Transition simulation and deployment planning endpoints."""

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import get_scenarios_dir
from app.api.schemas import PlannerRequest, TransitionRequest
from app.deployment.actions import DeploymentError
from app.deployment.models import PlannerResult, TransitionSimulation
from app.deployment.planner import plan_scenario
from app.deployment.transition import TransitionSimulator
from app.policy.loader import PolicyValidationError, load_scenario_by_id

router = APIRouter()


def _scenario_or_http(scenarios_dir: Path, scenario_id: str):
    try:
        return load_scenario_by_id(scenarios_dir, scenario_id)
    except PolicyValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"message": "Scenario validation failed.", "errors": exc.errors},
        ) from exc
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=404,
            detail={"message": f"Scenario {scenario_id!r} was not found."},
        ) from exc


def _require_plan(scenario):
    if scenario.deployment is None:
        raise HTTPException(
            status_code=422,
            detail={
                "message": "This scenario has no deployment plan. Add typed deployment actions before running transitions or planning."
            },
        )


@router.post(
    "/transitions/simulate",
    response_model=TransitionSimulation,
    tags=["transitions"],
)
def simulate_transition(
    request: TransitionRequest,
    scenarios_dir: Path = Depends(get_scenarios_dir),
) -> TransitionSimulation:
    scenario = _scenario_or_http(scenarios_dir, request.scenario_id)
    _require_plan(scenario)
    simulator = TransitionSimulator(scenario)
    try:
        return simulator.run(
            request.action_ids,
            failure_profile_id=request.failure_profile_id,
            sequence_id="custom" if request.action_ids else "authored",
        )
    except (DeploymentError, ValueError) as exc:
        raise HTTPException(
            status_code=422,
            detail={"message": str(exc)},
        ) from exc


@router.post("/planner/run", response_model=PlannerResult, tags=["planner"])
def run_planner(
    request: PlannerRequest,
    scenarios_dir: Path = Depends(get_scenarios_dir),
) -> PlannerResult:
    scenario = _scenario_or_http(scenarios_dir, request.scenario_id)
    _require_plan(scenario)
    try:
        return plan_scenario(scenario)
    except (DeploymentError, ValueError) as exc:
        raise HTTPException(
            status_code=422,
            detail={"message": str(exc)},
        ) from exc