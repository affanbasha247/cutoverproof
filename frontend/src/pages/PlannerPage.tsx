import { AlertTriangle, Route } from "lucide-react";
import { useEffect, useState } from "react";

import EmptyState from "../components/EmptyState";
import ErrorPanel from "../components/ErrorPanel";
import PageHeader from "../components/PageHeader";
import PathChain from "../components/PathChain";
import ScenarioSelect from "../components/ScenarioSelect";
import StatusBadge from "../components/StatusBadge";
import { useApi } from "../hooks/useApi";
import { useApiAction } from "../hooks/useApiAction";
import type { PlannerCandidate, PlannerResult, ScenarioListResponse, DeploymentStage } from "../types/api";

function statusValue(status: PlannerCandidate["status"]) {
  if (status === "SAFE") return "safe";
  if (status === "UNSAFE") return "at_risk";
  return "unknown";
}

function solverValue(status: "SAT" | "UNSAT" | "UNKNOWN") {
  if (status === "UNSAT") return "safe";
  if (status === "SAT") return "at_risk";
  return "unknown";
}

function stageLabel(kind: DeploymentStage["kind"]) {
  if (kind === "initial") return "Baseline";
  if (kind === "action") return "Action";
  if (kind === "settled") return "Settled";
  if (kind === "failure") return "Failure";
  return "Rollback";
}

function CandidateTable({ candidates }: { candidates: PlannerCandidate[] }) {
  return (
    <div className="overflow-x-auto">
      <table className="data-table">
        <thead>
          <tr>
            <th>Strategy</th>
            <th>Status</th>
            <th>Unsafe stages</th>
            <th>Legit failures</th>
            <th>Exposure</th>
            <th>Failure exposure</th>
          </tr>
        </thead>
        <tbody>
          {candidates.map((candidate) => (
            <tr key={`${candidate.strategy}:${candidate.action_ids.join(",")}`}>
              <td data-label="Strategy">
                <span className="block font-medium text-ink">{candidate.strategy}</span>
                <span className="mt-0.5 block font-mono text-[11px] text-muted">
                  {candidate.action_ids.join(" → ")}
                </span>
              </td>
              <td data-label="Status">
                <StatusBadge status={statusValue(candidate.status)} label={candidate.status} />
              </td>
              <td data-label="Unsafe stages">{candidate.metrics.unsafe_stages}</td>
              <td data-label="Legit failures">{candidate.metrics.legitimate_failures}</td>
              <td data-label="Exposure">{candidate.metrics.exposure_ticks}</td>
              <td data-label="Failure exposure">{candidate.metrics.failure_exposure_ticks}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function PlannerPage() {
  const scenarios = useApi<ScenarioListResponse>("/scenarios");
  const planner = useApiAction<PlannerResult>("/planner/run");
  const [scenarioId, setScenarioId] = useState("");
  const plannerScenarios =
    scenarios.data?.scenarios.filter((scenario) => scenario.has_deployment_plan) ?? [];

  useEffect(() => {
    if (!scenarioId && plannerScenarios.length > 0) {
      setScenarioId(plannerScenarios[0].id);
    }
  }, [plannerScenarios, scenarioId]);

  function handleScenarioChange(next: string) {
    setScenarioId(next);
    planner.reset();
  }

  function runPlanner() {
    if (scenarioId) {
      void planner.run({ scenario_id: scenarioId });
    }
  }

  const result = planner.data;
  const recommended = result?.recommended ?? null;

  return (
    <div className="space-y-8">
      <PageHeader
        title="Deployment planner"
        description="Search deployment orders, reject sequences with intermediate exposure, and preserve the application's required access at every stage."
        action={
          <button
            type="button"
            className="key key--primary"
            onClick={runPlanner}
            disabled={!scenarioId || planner.loading}
          >
            <Route className="h-4 w-4" aria-hidden="true" />
            {planner.loading ? "Planning" : "Plan deployment"}
          </button>
        }
      />

      {scenarios.error ? <ErrorPanel message={scenarios.error} onRetry={scenarios.refetch} /> : null}
      {planner.error ? <ErrorPanel message={planner.error} onRetry={runPlanner} /> : null}

      <section className="panel p-5 sm:p-6">
        <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-end">
          <div>
            <div className="flex items-center gap-2">
              <Route className="h-4 w-4 text-warning" aria-hidden="true" />
              <h2 className="section-title">Deployment search</h2>
            </div>
            <p className="mt-1 max-w-[70ch] text-sm leading-6 text-muted">
              The planner enumerates small action sets exhaustively and uses a bounded
              beam search above six actions. Authored, reverse, and deny-first orders are
              always included as baselines.
            </p>
          </div>
          <ScenarioSelect
            scenarios={plannerScenarios}
            value={scenarioId}
            onChange={handleScenarioChange}
            disabled={scenarios.loading || planner.loading}
          />
        </div>

        {!planner.loading && plannerScenarios.length === 0 ? (
          <div className="mt-5">
            <EmptyState
              icon={Route}
              title="No deployment-ready scenarios"
              description="Add a deployment block with typed actions to a scenario before running the planner."
            />
          </div>
        ) : null}
      </section>

      {result ? (
        <div className="space-y-6">
          <section className="panel p-5 sm:p-6">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <h2 className="section-title">Recommended sequence</h2>
                <p className="mt-1 max-w-[75ch] text-sm leading-6 text-ink-2">
                  {recommended
                    ? recommended.accepted
                      ? "This order has no modeled attacker path at any post-baseline stage and preserves every legitimate access requirement."
                      : "The best candidate is not safe."
                    : "No safe sequence was found. The candidates below show the measured exposure."}
                </p>
              </div>
              <StatusBadge status={statusValue(result.status)} label={result.status} />
            </div>

            {recommended ? (
              <>
                <ol className="mt-5 grid gap-2 md:grid-cols-2">
                  {recommended.action_ids.map((actionId, index) => (
                    <li
                      key={actionId}
                      className="flex items-center gap-3 rounded border border-rule bg-paper-2 px-3 py-2"
                    >
                      <span className="font-mono text-xs text-muted">
                        {String(index + 1).padStart(2, "0")}
                      </span>
                      <span className="font-mono text-xs text-ink">{actionId}</span>
                    </li>
                  ))}
                </ol>
                <div className="mt-4 flex flex-wrap gap-4 text-xs text-muted">
                  <span>Unsafe stages: {recommended.metrics.unsafe_stages}</span>
                  <span>Legitimate failures: {recommended.metrics.legitimate_failures}</span>
                  <span>Exposure ticks: {recommended.metrics.exposure_ticks}</span>
                  <span>Failure exposure: {recommended.metrics.failure_exposure_ticks}</span>
                  <span>Solver calls: {recommended.metrics.solver_calls}</span>
                </div>
              </>
            ) : null}
          </section>

          <section className="panel p-5 sm:p-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="section-title">Strategy comparison</h2>
              <span className="tag">Measured locally</span>
            </div>
            <div className="mt-4">
              <CandidateTable candidates={result.baselines} />
            </div>
          </section>

          <details className="panel p-5 sm:p-6">
            <summary className="cursor-pointer text-sm font-medium text-ink">
              All evaluated candidates ({result.candidates.length})
            </summary>
            <div className="mt-4">
              <CandidateTable candidates={result.candidates} />
            </div>
          </details>

          {recommended?.simulation ? (
            <section className="panel p-5 sm:p-6">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="section-title">Stage-by-stage evidence</h2>
                  <p className="mt-1 text-sm text-muted">
                    Baseline is shown for context. The verdict counts stages caused by the sequence.
                  </p>
                </div>
                <span className="tag tag--accent">{recommended.simulation.stages.length} stages</span>
              </div>

              <ol className="mt-4 divide-y divide-rule">
                {recommended.simulation.stages.map((stage) => {
                  const failedLegit = stage.legitimate.filter(
                    (item) => item.decision.decision !== "ALLOW",
                  );
                  const firstPath = stage.simulation.paths[0];
                  return (
                    <li key={`${stage.kind}-${stage.index}`} className="py-4 first:pt-0">
                      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-xs text-muted">
                              {String(stage.index).padStart(2, "0")}
                            </span>
                            <span className="item-title">{stageLabel(stage.kind)}</span>
                            <StatusBadge
                              status={statusValue(stage.status)}
                              label={stage.status}
                            />
                            <StatusBadge
                              status={solverValue(stage.verification.status)}
                              label={stage.verification.status}
                            />
                          </div>
                          <p className="mt-1 text-xs leading-5 text-muted">{stage.reason}</p>
                          <p className="mt-1 font-mono text-[11px] text-muted">
                            tick {stage.tick} · actions:{" "}
                            {stage.action_ids.length > 0 ? stage.action_ids.join(", ") : "none"}
                            {stage.pending_action_ids.length > 0
                              ? ` · pending: ${stage.pending_action_ids.join(", ")}`
                              : ""}
                          </p>
                          {failedLegit.length > 0 ? (
                            <p className="mt-1 text-xs text-error">
                              Legitimate access failed: {failedLegit.map((item) => item.name).join(", ")}
                            </p>
                          ) : null}
                        </div>
                        <div className="shrink-0 text-xs text-muted">
                          {stage.simulation.allowed_paths} allowed path(s)
                          {stage.active_sessions.length > 0
                            ? ` · session: ${stage.active_sessions.join(", ")}`
                            : ""}
                        </div>
                      </div>
                      {firstPath && stage.simulation.allowed_paths > 0 ? (
                        <div className="mt-3">
                          <PathChain path={firstPath} />
                        </div>
                      ) : null}
                    </li>
                  );
                })}
              </ol>
            </section>
          ) : null}

          {recommended?.simulation && recommended.simulation.failure_results.length > 0 ? (
            <section className="panel p-5 sm:p-6">
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-warning" aria-hidden="true" />
                <h2 className="section-title">Failure and rollback exposure</h2>
              </div>
              <div className="mt-4 space-y-4">
                {recommended.simulation.failure_results.map((failure) => (
                  <div key={failure.profile_id} className="border-t border-rule pt-4 first:border-t-0 first:pt-0">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="font-mono text-xs text-ink">{failure.profile_id}</p>
                      <span className="text-xs text-muted">
                        fail at step {failure.fail_at_step} ({failure.when})
                      </span>
                    </div>
                    <div className="mt-2 flex flex-wrap gap-4 text-xs text-muted">
                      <span>
                        Failure state:{" "}
                        <StatusBadge
                          status={statusValue(failure.failure_stage.status)}
                          label={failure.failure_stage.status}
                        />
                      </span>
                      {failure.rollback_stage ? (
                        <span>
                          Rollback:{" "}
                          <StatusBadge
                            status={statusValue(failure.rollback_stage.status)}
                            label={failure.rollback_stage.status}
                          />
                        </span>
                      ) : (
                        <span>Rollback: not configured</span>
                      )}
                      <span>Discarded pending: {failure.discarded_pending.length}</span>
                    </div>
                  </div>
                ))}
              </div>
            </section>
          ) : null}

          <section className="panel p-5 sm:p-6">
            <h2 className="section-title">Limitations carried into this result</h2>
            <ul className="mt-3 space-y-2 text-xs leading-5 text-muted">
              {result.limitations.map((limitation) => (
                <li key={limitation}>{limitation}</li>
              ))}
            </ul>
          </section>
        </div>
      ) : !planner.loading && plannerScenarios.length > 0 ? (
        <EmptyState
          icon={Route}
          title="No plan result yet"
          description="Select a deployment-ready scenario and run the planner. Results are computed from the actual action set and stage graph."
        />
      ) : null}
    </div>
  );
}