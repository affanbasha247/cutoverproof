"""IAM validation, evaluation, diffing, and graph simulation endpoints."""

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import get_scenarios_dir
from app.api.schemas import (
    PermissionDiffRequest,
    PermissionEvaluateRequest,
    PolicyValidateRequest,
    ScenarioRequest,
)
from app.policy.diff import diff_configs
from app.policy.evaluator import evaluate_permission
from app.policy.loader import (
    PolicyValidationError,
    load_config,
    load_scenario_by_id,
    parse_policy_document,
)
from app.policy.models import (
    PermissionDecision,
    PermissionDiff,
    PolicyDocument,
)
from app.simulator.attack import simulate_scenario
from app.simulator.models import CutoverSimulation

router = APIRouter()


def _validation_error(exc: PolicyValidationError) -> HTTPException:
    return HTTPException(
        status_code=422,
        detail={"message": "IAM validation failed.", "errors": exc.errors},
    )


def _load_scenario(scenarios_dir: Path, scenario_id: str):
    try:
        return load_scenario_by_id(scenarios_dir, scenario_id)
    except PolicyValidationError as exc:
        raise _validation_error(exc) from exc
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=404,
            detail={"message": f"Scenario {scenario_id!r} was not found."},
        ) from exc


@router.post(
    "/analysis/policies/validate",
    response_model=PolicyDocument,
    tags=["analysis"],
)
def validate_policy(request: PolicyValidateRequest) -> PolicyDocument:
    try:
        return parse_policy_document(
            request.document,
            name=request.name,
            policy_type=request.policy_type,
            source=request.source,
            attachment=request.attachment,
        )
    except PolicyValidationError as exc:
        raise _validation_error(exc) from exc


@router.post(
    "/analysis/permissions/evaluate",
    response_model=PermissionDecision,
    tags=["analysis"],
)
def evaluate(request: PermissionEvaluateRequest) -> PermissionDecision:
    try:
        config = load_config(request.config)
    except PolicyValidationError as exc:
        raise _validation_error(exc) from exc
    return evaluate_permission(
        config,
        request.principal,
        request.action,
        request.resource,
        request.context,
    )


@router.post(
    "/analysis/permissions/diff",
    response_model=PermissionDiff,
    tags=["analysis"],
)
def diff(
    request: PermissionDiffRequest,
    scenarios_dir: Path = Depends(get_scenarios_dir),
) -> PermissionDiff:
    if request.scenario_id:
        scenario = _load_scenario(scenarios_dir, request.scenario_id)
        return diff_configs(
            scenario.before,
            scenario.after,
            compromised_principal=scenario.compromised_principal,
            protected_resource=scenario.protected_resource,
        )
    if request.before is None or request.after is None:
        raise HTTPException(
            status_code=422,
            detail={
                "message": "Provide scenario_id or both before and after configurations."
            },
        )
    try:
        before = load_config(request.before)
        after = load_config(request.after)
    except PolicyValidationError as exc:
        raise _validation_error(exc) from exc
    return diff_configs(
        before,
        after,
        compromised_principal=request.compromised_principal,
        protected_resource=request.protected_resource,
    )


@router.post(
    "/analysis/attack-paths/simulate",
    response_model=CutoverSimulation,
    tags=["analysis"],
)
def simulate(
    request: ScenarioRequest,
    scenarios_dir: Path = Depends(get_scenarios_dir),
) -> CutoverSimulation:
    scenario = _load_scenario(scenarios_dir, request.scenario_id)
    return simulate_scenario(scenario)
