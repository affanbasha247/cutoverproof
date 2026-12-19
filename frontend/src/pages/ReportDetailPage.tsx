import { Download, FileText, ShieldCheck } from "lucide-react";
import { Link, useParams } from "react-router-dom";

import AttackGraph from "../components/AttackGraph";
import EmptyState from "../components/EmptyState";
import ErrorPanel from "../components/ErrorPanel";
import PageHeader from "../components/PageHeader";
import PathChain from "../components/PathChain";
import StatusBadge from "../components/StatusBadge";
import { useApi } from "../hooks/useApi";
import { formatDateTime } from "../services/format";
import type { ReportDocument } from "../types/api";

export default function ReportDetailPage() {
  const { id = "" } = useParams<{ id: string }>();
  const { data: report, loading, error, refetch } = useApi<ReportDocument>(
    `/reports/${encodeURIComponent(id)}`,
  );

  if (loading) {
    return (
      <div className="space-y-3">
        <div className="skeleton h-8 w-1/3" />
        <div className="skeleton h-40 w-full" />
        <div className="skeleton h-64 w-full" />
      </div>
    );
  }

  if (error || !report) {
    return (
      <div className="space-y-4">
        <PageHeader
          title="Report"
          description="The requested report could not be loaded."
        />
        <ErrorPanel
          message={error ?? "Report not found."}
          onRetry={refetch}
        />
        <Link to="/reports" className="key">
          Back to reports
        </Link>
      </div>
    );
  }

  const transition = report.transition;
  const finalStage =
    transition && transition.stages.length > 0
      ? transition.stages[transition.stages.length - 1]
      : null;
  const simulation = finalStage?.simulation ?? report.analysis.simulation.after;
  const planner = report.planner;
  const recommended = planner?.recommended ?? null;

  return (
    <div className="space-y-8">
      <PageHeader
        title={report.title}
        description={report.description}
        action={
          <a
            className="key"
            href={`/api/reports/${encodeURIComponent(report.id)}`}
            download
          >
            <Download className="h-4 w-4" aria-hidden="true" />
            Download JSON
          </a>
        }
      />

      <section className="panel p-5 sm:p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs text-muted">{report.id}</span>
              <StatusBadge status={report.security_status} />
            </div>
            <p className="mt-2 text-sm text-muted">
              Scenario <span className="font-mono text-xs text-ink">{report.scenario_id}</span>
              {" · "}
              {formatDateTime(report.created_at)}
            </p>
          </div>
          <Link to="/reports" className="key">
            All reports
          </Link>
        </div>

        <div className="mt-5 grid grid-cols-2 gap-px border-y border-rule bg-rule sm:grid-cols-4">
          {[
            ["Scenarios", report.summary.scenarios_tested],
            ["Attack paths", report.summary.attack_paths.length],
            ["Solver", report.analysis.verification.after.status],
            ["Stages", transition?.stages.length ?? 0],
          ].map(([label, value]) => (
            <div key={String(label)} className="bg-paper px-3 py-3">
              <p className="text-xs text-muted">{label}</p>
              <p className="mt-1 font-mono text-lg font-medium text-ink">{value}</p>
            </div>
          ))}
        </div>

        <div className="mt-5 grid gap-6 lg:grid-cols-[1.4fr_1fr]">
          <div>
            <h2 className="section-title">Attack paths</h2>
            <p className="mt-1 text-sm text-muted">
              Post-cutover paths from the actual authorization graph.
            </p>
            <div className="mt-3 space-y-3">
              {simulation.paths.length > 0 ? (
                simulation.paths.slice(0, 6).map((path) => (
                  <PathChain key={path.id} path={path} />
                ))
              ) : (
                <EmptyState
                  icon={ShieldCheck}
                  title="No supported post-cutover path"
                  description="The report's graph contains no allowed path from the compromised principal to the protected resource."
                />
              )}
            </div>
          </div>

          <div>
            <h2 className="section-title">Authorization graph</h2>
            <p className="mt-1 text-sm text-muted">
              Allowed edges are cobalt; unknown edges are amber.
            </p>
            <div className="mt-3 rounded border border-rule p-3">
              <AttackGraph simulation={simulation} />
            </div>
          </div>
        </div>
      </section>

      {recommended ? (
        <section className="panel p-5 sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="section-title">Recommended deployment order</h2>
              <p className="mt-1 text-sm text-muted">
                {recommended.accepted
                  ? "The planner found a sequence with no post-baseline modeled attack path."
                  : "The best candidate is not safe."}
              </p>
            </div>
            <StatusBadge status={recommended.status === "SAFE" ? "safe" : recommended.status === "UNKNOWN" ? "unknown" : "at_risk"} label={recommended.status} />
          </div>
          <ol className="mt-4 grid gap-2 md:grid-cols-2">
            {recommended.action_ids.map((actionId, index) => (
              <li key={actionId} className="flex items-center gap-3 rounded border border-rule bg-paper-2 px-3 py-2">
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
          </div>
        </section>
      ) : planner ? (
        <section className="panel p-5 sm:p-6">
          <h2 className="section-title">Planner result</h2>
          <p className="mt-2 text-sm leading-6 text-ink-2">
            No safe deployment sequence was found in the bounded model. The report keeps
            the measured candidate exposure rather than inventing a safe order.
          </p>
          <p className="mt-2 text-xs text-muted">
            {planner.candidates.length} candidate(s) evaluated.
          </p>
        </section>
      ) : null}

      <section className="panel p-5 sm:p-6">
        <h2 className="section-title">Recommendations</h2>
        <ul className="mt-3 space-y-2 text-sm leading-6 text-ink-2">
          {report.recommendations.map((recommendation) => (
            <li key={recommendation} className="border-t border-rule pt-2 first:border-t-0 first:pt-0">
              {recommendation}
            </li>
          ))}
        </ul>
      </section>

      <div className="grid gap-4 lg:grid-cols-2">
        <section className="panel p-5 sm:p-6">
          <div className="flex items-center gap-2">
            <FileText className="h-4 w-4 text-muted" aria-hidden="true" />
            <h2 className="section-title">Assumptions</h2>
          </div>
          <ul className="mt-3 space-y-2 text-xs leading-5 text-muted">
            {report.assumptions.map((assumption) => (
              <li key={assumption}>{assumption}</li>
            ))}
          </ul>
        </section>
        <section className="panel p-5 sm:p-6">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-muted" aria-hidden="true" />
            <h2 className="section-title">Limitations</h2>
          </div>
          <ul className="mt-3 space-y-2 text-xs leading-5 text-muted">
            {report.limitations.map((limitation) => (
              <li key={limitation}>{limitation}</li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  );
}