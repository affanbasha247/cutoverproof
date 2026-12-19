import { Download, FileText, FolderOpen, Plus, RefreshCw } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import EmptyState from "../components/EmptyState";
import ErrorPanel from "../components/ErrorPanel";
import PageHeader from "../components/PageHeader";
import ScenarioSelect from "../components/ScenarioSelect";
import StatusBadge from "../components/StatusBadge";
import { useApi } from "../hooks/useApi";
import { apiPost } from "../services/api";
import { formatDateTime } from "../services/format";
import type {
  ReportGenerateResponse,
  ReportListResponse,
  ScenarioListResponse,
} from "../types/api";

export default function ReportsPage() {
  const navigate = useNavigate();
  const scenarios = useApi<ScenarioListResponse>("/scenarios");
  const reports = useApi<ReportListResponse>("/reports");
  const [scenarioId, setScenarioId] = useState("");
  const [generating, setGenerating] = useState(false);
  const [generateError, setGenerateError] = useState<string | null>(null);

  useEffect(() => {
    if (!scenarioId && scenarios.data?.scenarios.length) {
      setScenarioId(scenarios.data.scenarios[0].id);
    }
  }, [scenarioId, scenarios.data]);

  async function generateReport() {
    if (!scenarioId) return;
    setGenerating(true);
    setGenerateError(null);
    try {
      const result = await apiPost<ReportGenerateResponse>("/reports/generate", {
        scenario_id: scenarioId,
        include_planner: true,
      });
      reports.refetch();
      navigate(`/reports/${result.id}`);
    } catch (cause) {
      setGenerateError(cause instanceof Error ? cause.message : "Report generation failed.");
    } finally {
      setGenerating(false);
    }
  }

  const reportList = reports.data?.reports ?? [];

  return (
    <div className="space-y-8">
      <PageHeader
        title="Security reports"
        description="Generate a versioned evidence report from a local scenario. Reports are append-only JSON files and include the analysis, planner evidence when available, assumptions, and limitations."
        action={
          <button
            type="button"
            className="key key--primary"
            onClick={generateReport}
            disabled={!scenarioId || generating}
          >
            <Plus className="h-4 w-4" aria-hidden="true" />
            {generating ? "Generating" : "Generate report"}
          </button>
        }
      />

      {scenarios.error ? <ErrorPanel message={scenarios.error} onRetry={scenarios.refetch} /> : null}
      {reports.error ? <ErrorPanel message={reports.error} onRetry={reports.refetch} /> : null}
      {generateError ? <ErrorPanel message={generateError} onRetry={generateReport} /> : null}

      <section className="panel p-5 sm:p-6">
        <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-end">
          <div>
            <div className="flex items-center gap-2">
              <FileText className="h-4 w-4 text-accent" aria-hidden="true" />
              <h2 className="section-title">Report source</h2>
            </div>
            <p className="mt-1 max-w-[70ch] text-sm leading-6 text-muted">
              The report captures the static cutover analysis and, for deployment-ready
              scenarios, the planned sequence and stage evidence.
            </p>
          </div>
          <ScenarioSelect
            scenarios={scenarios.data?.scenarios ?? []}
            value={scenarioId}
            onChange={(next) => {
              setScenarioId(next);
              setGenerateError(null);
            }}
            disabled={scenarios.loading || generating}
          />
        </div>
      </section>

      <section className="panel p-5 sm:p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="section-title">Stored reports</h2>
            <p className="mt-1 text-sm text-muted">
              Files are discovered from{" "}
              <span className="font-mono text-xs text-ink">data/reports</span>.
            </p>
          </div>
          <button
            type="button"
            className="key"
            onClick={reports.refetch}
            disabled={reports.loading}
            title="Refresh report list"
          >
            <RefreshCw className="h-4 w-4" aria-hidden="true" />
            Refresh
          </button>
        </div>

        <div className="mt-5">
          {reports.loading ? (
            <div className="space-y-3">
              <div className="skeleton h-9 w-full" />
              <div className="skeleton h-9 w-full" />
              <div className="skeleton h-9 w-full" />
            </div>
          ) : reportList.length > 0 ? (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Report</th>
                  <th>Created</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {reportList.map((report) => (
                  <tr key={report.id}>
                    <td data-label="Report">
                      <span className="flex items-center gap-2">
                        <FileText className="h-4 w-4 shrink-0 text-muted" aria-hidden="true" />
                        <span>
                          <span className="block font-medium text-ink">
                            {report.title ?? report.filename}
                          </span>
                          <span className="mt-0.5 block font-mono text-xs text-muted">
                            {report.id}
                          </span>
                        </span>
                      </span>
                    </td>
                    <td data-label="Created">{formatDateTime(report.created_at)}</td>
                    <td data-label="Status">
                      <StatusBadge status={report.security_status} />
                    </td>
                    <td data-label="Actions">
                      <span className="flex flex-wrap items-center gap-4">
                        <Link
                          to={`/reports/${report.id}`}
                          className="text-xs font-medium text-accent underline decoration-rule-2 underline-offset-4 hover:decoration-accent"
                        >
                          View report
                        </Link>
                        <a
                          className="inline-flex items-center gap-1.5 text-xs font-medium text-accent underline decoration-rule-2 underline-offset-4 hover:decoration-accent"
                          href={`/api/reports/${encodeURIComponent(report.id)}`}
                          download
                        >
                          JSON
                          <Download className="h-3.5 w-3.5" aria-hidden="true" />
                        </a>
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <EmptyState
              icon={FolderOpen}
              title="No reports stored"
              description="Generate a report from a scenario above. Any real JSON report placed in data/reports is listed immediately."
            />
          )}
        </div>
      </section>

      <section className="panel p-5 sm:p-6">
        <h2 className="section-title">Report contents</h2>
        <dl className="mt-4 grid gap-x-8 gap-y-3 sm:grid-cols-2">
          {[
            "Overall security status and scenario summary",
            "Affected identities, resources, and attack paths",
            "Planner sequence and unsafe intermediate stages",
            "Z3 result, recommendations, assumptions, and limitations",
          ].map((item) => (
            <div key={item} className="border-t border-rule pt-3 text-sm text-ink-2">
              {item}
            </div>
          ))}
        </dl>
        <p className="mt-4 text-xs text-muted">
          Need the raw evidence?{" "}
          <a
            className="text-accent underline decoration-rule-2 underline-offset-4"
            href="/api/reports"
          >
            Browse the report JSON API
          </a>
          .
        </p>
      </section>
    </div>
  );
}