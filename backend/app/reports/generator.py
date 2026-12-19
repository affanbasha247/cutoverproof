"""Generate and persist versioned local analysis reports."""

import json
import os
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from app.analysis.service import analyze_scenario
from app.core import paths
from app.deployment.planner import plan_scenario
from app.deployment.transition import TransitionSimulator
from app.policy.models import Scenario
from app.reports.models import ReportDocument, ReportGenerateResponse, ReportSummary

STATUS_MAP = {"SAFE": "safe", "UNSAFE": "at_risk", "UNKNOWN": "unknown"}


def _recommendations(
    analysis: dict,
    planner: Optional[dict],
    transition: Optional[dict],
) -> list[str]:
    recommendations: list[str] = []
    if planner and planner.get("recommended"):
        action_ids = planner["recommended"].get("action_ids", [])
        recommendations.append(
            "Use the planned deployment order: " + ", ".join(action_ids)
        )
        metrics = planner["recommended"].get("metrics", {})
        if metrics.get("failure_exposure_ticks", 0):
            recommendations.append(
                "Review the reported failure exposure before applying the sequence."
            )
    elif planner:
        recommendations.append(
            "No safe deployment order was found in the bounded model. Review the candidate exposure before proceeding."
        )
    elif analysis.get("verification", {}).get("cutover_status") == "UNSAFE":
        recommendations.append(
            "Review the surviving attack paths and remove the remaining trust, resource-policy, or grant capability."
        )
    else:
        recommendations.append(
            "No modeled attack path remains in the post-cutover graph."
        )
    return recommendations


def generate_report(
    scenario: Scenario,
    *,
    include_planner: bool = True,
    reports_dir: Path = paths.REPORTS_DIR,
) -> ReportGenerateResponse:
    analysis = analyze_scenario(scenario).model_dump()
    planner_dict = None
    transition_dict = None

    if scenario.deployment is not None and include_planner:
        planner = plan_scenario(scenario)
        planner_dict = planner.model_dump()
        chosen = planner.recommended
        if chosen is not None and chosen.simulation is not None:
            transition_dict = chosen.simulation.model_dump()
        else:
            action_ids = (
                planner.candidates[0].action_ids
                if planner.candidates
                else [action.id for action in scenario.deployment.actions]
            )
            transition_dict = TransitionSimulator(scenario).run(
                action_ids, sequence_id="fallback"
            ).model_dump()

    cutover_status = analysis.get("verification", {}).get(
        "cutover_status", "UNKNOWN"
    )
    security_status = STATUS_MAP.get(cutover_status, "unknown")
    attack_paths = (
        analysis.get("simulation", {})
        .get("after", {})
        .get("paths", [])
    )

    assumptions = [
        "Local simulation only; no AWS API calls or remote deployment.",
        "The result is bounded by the documented IAM subset in docs/assumptions.md.",
    ]
    assumptions.extend(
        analysis.get("verification", {}).get("limitations", [])
    )

    limitations = list(
        analysis.get("verification", {}).get("limitations", [])
    )
    if planner_dict:
        limitations.extend(planner_dict.get("limitations", []))
    if transition_dict:
        limitations.extend(transition_dict.get("limitations", []))

    created_at = datetime.now(timezone.utc).isoformat()
    report_id = uuid.uuid4().hex
    report = ReportDocument(
        id=report_id,
        created_at=created_at,
        title=scenario.title,
        description=scenario.description,
        scenario_id=scenario.id,
        compromised_principal=scenario.compromised_principal,
        protected_resource=scenario.protected_resource,
        security_status=security_status,  # type: ignore[arg-type]
        summary=ReportSummary(attack_paths=attack_paths),
        analysis=analysis,
        planner=planner_dict,
        transition=transition_dict,
        recommendations=_recommendations(analysis, planner_dict, transition_dict),
        assumptions=sorted(set(assumptions)),
        limitations=sorted(set(limitations)),
    )

    reports_dir.mkdir(parents=True, exist_ok=True)
    filename = f"{report_id}.json"
    destination = reports_dir / filename
    handle = tempfile.NamedTemporaryFile(
        "w",
        encoding="utf-8",
        dir=reports_dir,
        delete=False,
    )
    try:
        json.dump(report.model_dump(), handle, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    finally:
        handle.close()
    os.replace(handle.name, destination)

    return ReportGenerateResponse(
        id=report_id,
        filename=filename,
        created_at=created_at,
        security_status=security_status,
        report=report,
    )