from pathlib import Path

from app.deployment.transition import TransitionSimulator
from app.policy.loader import load_scenario

SCENARIOS = Path(__file__).resolve().parents[2] / "data" / "scenarios"


def test_safe_cutover_has_safe_post_baseline_stages():
    scenario = load_scenario(SCENARIOS / "safe-cutover.json")

    result = TransitionSimulator(scenario).run()

    assert result.status == "SAFE"
    assert result.stages[0].kind == "initial"
    assert result.stages[0].status == "UNSAFE"
    assert all(stage.status == "SAFE" for stage in result.stages[1:])
    assert result.metrics.legitimate_failures == 0
    assert result.metrics.exposure_ticks == 0


def test_reverse_order_is_unsafe_while_authored_order_is_safe():
    scenario = load_scenario(SCENARIOS / "safe-cutover.json")
    simulator = TransitionSimulator(scenario)
    authored = simulator.run()

    reverse = simulator.run(list(reversed([action.id for action in scenario.deployment.actions])))

    assert authored.status == "SAFE"
    assert reverse.status == "UNSAFE"
    assert reverse.metrics.unsafe_stages >= 1


def test_delayed_key_policy_remains_pending_for_one_stage():
    scenario = load_scenario(SCENARIOS / "safe-cutover.json")

    result = TransitionSimulator(scenario).run()

    action_stage = next(stage for stage in result.stages if stage.kind == "action" and stage.tick == 2)
    settled_stage = next(stage for stage in result.stages if stage.kind == "settled")
    assert "remove-alice-key-access" in action_stage.pending_action_ids
    assert settled_stage.tick == 3
    assert settled_stage.pending_action_ids == []


def test_failure_profile_reports_failure_and_rollback():
    scenario = load_scenario(SCENARIOS / "safe-cutover.json")

    result = TransitionSimulator(scenario).run(
        failure_profile_id="fail-after-quarantine"
    )

    failure = result.failure_results[0]
    assert failure.failure_stage.status == "SAFE"
    assert failure.rollback_stage is not None
    assert failure.rollback_stage.status == "UNSAFE"
    assert result.metrics.failure_exposure_ticks >= 1


def test_session_survives_until_its_expiry_step():
    scenario = load_scenario(SCENARIOS / "session-grant-survivor.json")

    result = TransitionSimulator(scenario).run()

    assert result.stages[0].active_sessions == ["alice-reader-session"]
    assert result.stages[1].active_sessions == ["alice-reader-session"]
    assert result.stages[-1].active_sessions == []
    assert result.status == "UNSAFE"