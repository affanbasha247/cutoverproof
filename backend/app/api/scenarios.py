"""Scenario discovery and execution endpoints."""

from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import get_scenarios_dir
from app.api.schemas import (
    ScenarioAnalysisResponse,
    ScenarioListResponse,
    ScenarioRequest,
    ScenarioSummary,
)
from app.analysis.service import analyze_scenario
from app.policy.loader import PolicyValidationError, list_scenarios, load_scenario_by_id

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


@router.get("/scenarios", response_model=ScenarioListResponse, tags=["scenarios"])
def scenarios(scenarios_dir: Path = Depends(get_scenarios_dir)) -> ScenarioListResponse:
    return ScenarioListResponse(
        scenarios=[
            ScenarioSummary(
                id=scenario_id,
                title=title,
                description=description,
                has_deployment_plan=has_plan,
            )
            for scenario_id, title, description, has_plan in list_scenarios(scenarios_dir)
        ]
    )


@router.post("/analysis/run", response_model=ScenarioAnalysisResponse, tags=["analysis"])
def run_analysis(
    request: ScenarioRequest,
    scenarios_dir: Path = Depends(get_scenarios_dir),
) -> ScenarioAnalysisResponse:
    scenario = _scenario_or_http(scenarios_dir, request.scenario_id)
    return analyze_scenario(scenario)


@router.post("/simulation/run", response_model=ScenarioAnalysisResponse, tags=["analysis"])
def run_simulation(
    request: ScenarioRequest,
    scenarios_dir: Path = Depends(get_scenarios_dir),
) -> ScenarioAnalysisResponse:
    """Compatibility alias for the original Phase 1 simulation route."""
    scenario = _scenario_or_http(scenarios_dir, request.scenario_id)
    return analyze_scenario(scenario)
