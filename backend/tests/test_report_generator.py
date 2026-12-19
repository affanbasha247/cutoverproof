import json
from pathlib import Path

from app.policy.loader import load_scenario
from app.reports.generator import generate_report
from app.reports.store import build_overview

SCENARIOS = Path(__file__).resolve().parents[2] / "data" / "scenarios"


def test_generate_deployment_report_has_planner_and_transition(tmp_path):
    scenario = load_scenario(SCENARIOS / "safe-cutover.json")

    result = generate_report(scenario, reports_dir=tmp_path)

    assert result.security_status == "safe"
    assert result.report.planner is not None
    assert result.report.transition is not None
    assert result.report.summary.scenarios_tested == 1
    assert (tmp_path / result.filename).is_file()
    payload = json.loads((tmp_path / result.filename).read_text())
    assert payload["schema_version"] == 1
    assert payload["id"] == result.id


def test_static_report_has_no_planner(tmp_path):
    scenario = load_scenario(SCENARIOS / "compromised-employee.json")

    result = generate_report(scenario, reports_dir=tmp_path)

    assert result.security_status == "at_risk"
    assert result.report.planner is None
    assert result.report.transition is None
    assert result.report.summary.attack_paths


def test_reports_are_append_only(tmp_path):
    scenario = load_scenario(SCENARIOS / "safe-cutover.json")

    first = generate_report(scenario, reports_dir=tmp_path)
    second = generate_report(scenario, reports_dir=tmp_path)

    assert first.id != second.id
    assert len(list(tmp_path.glob("*.json"))) == 2


def test_generated_reports_drive_overview(tmp_path):
    scenario = load_scenario(SCENARIOS / "safe-cutover.json")
    generate_report(scenario, reports_dir=tmp_path)
    generate_report(scenario, reports_dir=tmp_path)

    overview = build_overview(tmp_path)

    assert overview.scenarios_tested == 2
    assert overview.safe_transitions == 2
    assert overview.security_status == "safe"
    assert overview.latest_activity is not None