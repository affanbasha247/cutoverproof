from app.evaluation.harness import build_evaluation


def test_evaluation_has_three_strategies_per_case():
    result = build_evaluation()

    assert len(result["cases"]) == 3
    for case in result["cases"]:
        assert [strategy["strategy"] for strategy in case["strategies"]] == [
            "authored",
            "deny_first",
            "planned",
        ]


def test_planner_window_authored_is_unsafe_and_planned_is_safe():
    result = build_evaluation()
    case = next(case for case in result["cases"] if case["scenario_id"] == "planner-window")
    strategies = {strategy["strategy"]: strategy for strategy in case["strategies"]}

    assert strategies["authored"]["status"] == "UNSAFE"
    assert strategies["authored"]["metrics"]["unauthorized_operations"] == 1
    assert strategies["planned"]["status"] == "SAFE"
    assert strategies["planned"]["metrics"]["unauthorized_operations"] == 0
    assert strategies["planned"]["metrics"]["legitimate_failures"] == 0


def test_session_survivor_is_not_marked_safe():
    result = build_evaluation()
    case = next(
        case for case in result["cases"] if case["scenario_id"] == "session-grant-survivor"
    )

    assert case["planner_status"] == "UNSAFE"
    assert all(strategy["status"] == "UNSAFE" for strategy in case["strategies"])
    assert all(
        strategy["metrics"]["unauthorized_operations"] > 0
        for strategy in case["strategies"]
    )


def test_security_counts_are_deterministic_ignoring_timing():
    first = build_evaluation()
    second = build_evaluation()

    def stable(result):
        payload = {
            "cases": [
                {
                    "scenario_id": case["scenario_id"],
                    "strategies": [
                        {
                            "strategy": strategy["strategy"],
                            "status": strategy["status"],
                            "metrics": {
                                key: value
                                for key, value in strategy["metrics"].items()
                                if key != "verification_ms"
                            },
                        }
                        for strategy in case["strategies"]
                    ],
                }
                for case in result["cases"]
            ]
        }
        return payload

    assert stable(first) == stable(second)