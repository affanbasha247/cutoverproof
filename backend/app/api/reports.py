"""Report listing, generation, and raw report retrieval."""

import json
import re
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse

from app.api.deps import get_reports_dir, get_scenarios_dir
from app.api.schemas import ReportGenerateRequest, ReportGenerateResponse, ReportListResponse
from app.policy.loader import PolicyValidationError, load_scenario_by_id
from app.reports.generator import generate_report
from app.reports.models import ReportGenerateResponse as ReportGenModel
from app.reports.store import list_reports

router = APIRouter()

REPORT_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")


@router.post(
    "/reports/generate",
    response_model=ReportGenerateResponse,
    tags=["reports"],
)
def generate(
    request: ReportGenerateRequest,
    scenarios_dir: Path = Depends(get_scenarios_dir),
    reports_dir: Path = Depends(get_reports_dir),
) -> ReportGenerateResponse:
    try:
        scenario = load_scenario_by_id(scenarios_dir, request.scenario_id)
    except PolicyValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"message": "Scenario validation failed.", "errors": exc.errors},
        ) from exc
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=404,
            detail={"message": f"Scenario {request.scenario_id!r} was not found."},
        ) from exc
    return generate_report(
        scenario,
        include_planner=request.include_planner,
        reports_dir=reports_dir,
    )


@router.get("/reports", response_model=ReportListResponse)
def reports(reports_dir: Path = Depends(get_reports_dir)) -> ReportListResponse:
    return ReportListResponse(reports=list_reports(reports_dir))


@router.get("/reports/{report_id}")
def report_detail(
    report_id: str,
    reports_dir: Path = Depends(get_reports_dir),
) -> JSONResponse:
    if not REPORT_ID_PATTERN.match(report_id):
        raise HTTPException(
            status_code=400,
            detail={"message": "Invalid report identifier.", "phase": 1},
        )

    report_path = (reports_dir / f"{report_id}.json").resolve()
    if report_path.parent != reports_dir.resolve():
        raise HTTPException(
            status_code=400,
            detail={"message": "Invalid report path.", "phase": 1},
        )
    if not report_path.is_file():
        raise HTTPException(
            status_code=404,
            detail={"message": "Report not found.", "phase": 1},
        )

    try:
        content = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=422,
            detail={"message": f"Report is not valid JSON: {exc}", "phase": 1},
        ) from exc

    return JSONResponse(content=content)