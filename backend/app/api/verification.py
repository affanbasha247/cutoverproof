"""Z3 verification endpoints."""

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import get_scenarios_dir
from app.api.schemas import VerificationRequest
from app.policy.loader import (
    PolicyValidationError,
    load_scenario_by_id,
)
from app.simulator.attack import simulate_scenario
from app.verification.models import VerificationResult
from app.verification.z3_engine import verify_scenario

router = APIRouter()


def _load_scenario(scenarios_dir: Path, scenario_id: str):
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


@router.post("/verification/run", response_model=VerificationResult, tags=["verification"])
def run_verification(
    request: VerificationRequest,
    scenarios_dir: Path = Depends(get_scenarios_dir),
) -> VerificationResult:
    scenario = _load_scenario(scenarios_dir, request.scenario_id)
    simulation = simulate_scenario(scenario)
    return verify_scenario(
        simulation.before,
        simulation.after,
        timeout_ms=request.timeout_ms,
    )


@router.get(
    "/verification/{scenario_id}",
    response_model=VerificationResult,
    tags=["verification"],
)
def get_verification(
    scenario_id: str,
    scenarios_dir: Path = Depends(get_scenarios_dir),
) -> VerificationResult:
    """Recompute the deterministic result for a local scenario."""
    scenario = _load_scenario(scenarios_dir, scenario_id)
    simulation = simulate_scenario(scenario)
    return verify_scenario(simulation.before, simulation.after)
