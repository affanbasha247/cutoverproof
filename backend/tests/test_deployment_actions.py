from pathlib import Path

import pytest

from app.deployment.actions import (
    DeploymentError,
    apply_action,
    effective_configuration,
)
from app.policy.loader import load_scenario

SCENARIOS = Path(__file__).resolve().parents[2] / "data" / "scenarios"


def _apply_all(scenario):
    config = scenario.before.model_copy(deep=True)
    for action in scenario.deployment.actions:
        config = apply_action(config, action)
    return config


def test_safe_cutover_actions_reach_the_effective_after_configuration():
    scenario = load_scenario(SCENARIOS / "safe-cutover.json")

    result = _apply_all(scenario)

    assert effective_configuration(result) == effective_configuration(scenario.after)


def test_session_survivor_actions_reach_the_effective_after_configuration():
    scenario = load_scenario(SCENARIOS / "session-grant-survivor.json")

    result = _apply_all(scenario)

    assert effective_configuration(result) == effective_configuration(scenario.after)


def test_unknown_principal_action_is_rejected():
    scenario = load_scenario(SCENARIOS / "safe-cutover.json")
    action = scenario.deployment.actions[0].model_copy(
        update={"principal": "arn:aws:iam::111122223333:user/missing"}
    )

    with pytest.raises(DeploymentError):
        apply_action(scenario.before, action)


def test_apply_action_does_not_mutate_the_input_configuration():
    scenario = load_scenario(SCENARIOS / "safe-cutover.json")
    before = scenario.before.model_dump()

    apply_action(scenario.before, scenario.deployment.actions[0])

    assert scenario.before.model_dump() == before