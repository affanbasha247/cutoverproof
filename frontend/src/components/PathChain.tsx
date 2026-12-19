import { ChevronRight } from "lucide-react";

import StatusBadge from "./StatusBadge";
import type { GraphEdge, PolicyEvidence } from "../types/api";

function shortNode(id: string): string {
  if (id.startsWith("principal:")) {
    return id.split("/").pop() ?? id;
  }
  if (id.startsWith("kms:")) {
    return "KMS key";
  }
  if (id.startsWith("resource:")) {
    return "S3 object";
  }
  return id;
}

function decisionStatus(decision: GraphEdge["decision"]): string {
  if (decision === "ALLOW") return "safe";
  if (decision === "UNKNOWN") return "unknown";
  return "at_risk";
}

export function EvidenceList({ evidence }: { evidence: PolicyEvidence[] }) {
  if (evidence.length === 0) {
    return <p className="text-xs text-muted">No policy evidence recorded.</p>;
  }
  return (
    <ul className="space-y-1.5">
      {evidence.map((item, index) => (
        <li
          key={`${item.policy_name}-${item.statement_id ?? index}`}
          className="rounded border border-edge bg-paper-2 px-3 py-2"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-mono text-xs text-ink">{item.policy_name}</span>
            <span className="text-[11px] text-muted">
              {item.policy_type} / {item.source}
            </span>
          </div>
          <p className="mt-1 text-xs leading-5 text-ink-2">{item.note}</p>
          <p className="mt-1 font-mono text-[11px] leading-5 text-muted">
            {item.actions.join(", ") || "no action"} → {item.resources.join(", ") || "no resource"}
          </p>
        </li>
      ))}
    </ul>
  );
}

export default function PathChain({ path }: { path: { status: string; edges: GraphEdge[]; principal: string; unsupported: string[] } }) {
  return (
    <div className="rounded border border-edge">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rule bg-paper-2 px-3 py-2">
        <div className="flex items-center gap-2 text-xs text-muted">
          <span className="font-mono text-[11px]">{path.edges.length} edge(s)</span>
          <span>to {shortNode(path.principal)}</span>
        </div>
        <StatusBadge
          status={path.status === "ALLOW" ? "safe" : "unknown"}
          label={path.status}
        />
      </div>
      <ol className="divide-y divide-rule">
        {path.edges.map((edge) => (
          <li key={edge.id} className="px-3 py-3">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="font-medium text-ink">{shortNode(edge.source)}</span>
              <ChevronRight className="h-3.5 w-3.5 text-muted" aria-hidden="true" />
              <span className="font-medium text-ink">{shortNode(edge.target)}</span>
              <span className="font-mono text-[11px] text-muted">{edge.action}</span>
              <StatusBadge
                status={decisionStatus(edge.decision)}
                label={edge.decision}
              />
            </div>
            <details className="mt-2">
              <summary className="cursor-pointer text-xs text-accent">
                Evidence ({edge.evidence.length})
              </summary>
              <div className="mt-2">
                <EvidenceList evidence={edge.evidence} />
              </div>
            </details>
          </li>
        ))}
      </ol>
      {path.unsupported.length > 0 ? (
        <p className="border-t border-rule px-3 py-2 text-xs leading-5 text-warning">
          Unsupported semantics: {path.unsupported.join("; ")}
        </p>
      ) : null}
    </div>
  );
}
