export type SecurityStatus = "no_data" | "safe" | "at_risk" | "unknown";

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  mode: string;
}

export interface LatestActivity {
  report_id: string;
  title: string;
  security_status: string;
  created_at: string;
}

export interface OverviewResponse {
  scenarios_tested: number;
  safe_transitions: number;
  unsafe_transitions: number;
  attack_paths: number;
  latest_activity: LatestActivity | null;
  security_status: SecurityStatus;
}

export interface ConfigFileInfo {
  id: string;
  filename: string;
  size_bytes: number;
  modified_at: string;
}

export interface ConfigListResponse {
  configs: ConfigFileInfo[];
}

export interface ReportFileInfo {
  id: string;
  filename: string;
  title: string | null;
  created_at: string | null;
  security_status: string | null;
}

export interface ReportListResponse {
  reports: ReportFileInfo[];
}

export type Decision = "ALLOW" | "DENY" | "UNKNOWN";
export type SolverStatus = "SAT" | "UNSAT" | "UNKNOWN";

export interface ConditionClause {
  operator: string;
  key: string;
  values: string[];
  supported: boolean;
  reason: string | null;
}

export interface PolicyEvidence {
  policy_name: string;
  policy_type: string;
  source: string;
  attachment: string | null;
  statement_id: string | null;
  effect: string;
  actions: string[];
  resources: string[];
  principals: string[];
  conditions: ConditionClause[];
  note: string;
}

export interface PermissionDecision {
  decision: Decision;
  reason: string;
  evidence: PolicyEvidence[];
  unsupported: string[];
  explicit_deny: boolean;
}

export interface ScenarioSummary {
  id: string;
  title: string;
  description: string;
  has_deployment_plan: boolean;
}

export interface ScenarioListResponse {
  scenarios: ScenarioSummary[];
}

export interface PermissionEntry {
  principal: string;
  action: string;
  resource: string;
  effect: "Allow" | "Deny";
  policy_name: string;
  policy_type: string;
  source: string;
  attachment: string | null;
  statement_id: string | null;
  conditions: string;
  unsupported: string[];
}

export interface ModifiedPermission {
  before: PermissionEntry;
  after: PermissionEntry;
  reason: string;
}

export interface DangerousChange {
  kind: string;
  principal: string;
  action: string;
  resource: string;
  description: string;
}

export interface PermissionDiff {
  added: PermissionEntry[];
  removed: PermissionEntry[];
  unchanged: PermissionEntry[];
  modified: ModifiedPermission[];
  surviving: PermissionEntry[];
  dangerous_changes: DangerousChange[];
  unsupported_statements: string[];
  summary: Record<string, number>;
}

export interface GraphNode {
  id: string;
  label: string;
  kind: "principal" | "resource" | "kms_key";
  arn: string | null;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  mechanism: string;
  action: string;
  decision: Decision;
  reason: string;
  evidence: PolicyEvidence[];
  unsupported: string[];
}

export interface AttackPath {
  id: string;
  status: "ALLOW" | "UNKNOWN";
  principal: string;
  nodes: string[];
  edges: GraphEdge[];
  s3_decision: PermissionDecision;
  kms_decision: PermissionDecision | null;
  unsupported: string[];
}

export interface SimulationResult {
  scenario_id: string;
  compromised_principal: string;
  protected_resource: {
    name: string;
    arn: string;
    required_actions: string[];
    kms_key_arn: string | null;
    required_kms_actions: string[];
  };
  graph_nodes: GraphNode[];
  graph_edges: GraphEdge[];
  paths: AttackPath[];
  status: "SAFE" | "UNSAFE" | "UNKNOWN";
  allowed_paths: number;
  unknown_paths: number;
}

export interface CutoverSimulation {
  scenario_id: string;
  before: SimulationResult;
  after: SimulationResult;
  cutover_status: "SAFE" | "UNSAFE" | "UNKNOWN";
  reason: string;
}

export interface SolverOutcome {
  status: SolverStatus;
  security_status: "SAFE" | "UNSAFE" | "UNKNOWN";
  invariant: string;
  solver_version: string;
  timeout_ms: number;
  reason: string;
  counterexample_paths: AttackPath[];
  reachable_principals: string[];
  limitations: string[];
}

export interface VerificationResult {
  scenario_id: string;
  compromised_principal: string;
  protected_resource: {
    name: string;
    arn: string;
    required_actions: string[];
    kms_key_arn: string | null;
    required_kms_actions: string[];
  };
  before: SolverOutcome;
  after: SolverOutcome;
  cutover_status: "SAFE" | "UNSAFE" | "UNKNOWN";
  invariant: string;
  detected_attack_paths: AttackPath[];
  limitations: string[];
  unsupported: string[] | null;
}

export interface ScenarioAnalysisResponse {
  scenario_id: string;
  title: string;
  description: string;
  compromised_principal: string;
  protected_resource: VerificationResult["protected_resource"];
  cutover_status: "SAFE" | "UNSAFE" | "UNKNOWN";
  reason: string;
  diff: PermissionDiff;
  simulation: CutoverSimulation;
  verification: VerificationResult;
}

export interface TransitionMetrics {
  unsafe_stages: number;
  unknown_stages: number;
  legitimate_failures: number;
  exposure_ticks: number;
  completion_steps: number;
  failure_exposure_ticks: number;
  solver_calls: number;
  verification_ms: number;
}

export interface LegitimateAccessDecision {
  name: string;
  principal: string;
  decision: PermissionDecision;
}

export interface DeploymentStage {
  index: number;
  tick: number;
  kind: "initial" | "action" | "settled" | "failure" | "rollback";
  action_ids: string[];
  pending_action_ids: string[];
  active_sessions: string[];
  status: "SAFE" | "UNSAFE" | "UNKNOWN";
  reason: string;
  simulation: SimulationResult;
  verification: SolverOutcome;
  legitimate: LegitimateAccessDecision[];
}

export interface FailureResult {
  profile_id: string;
  fail_at_step: number;
  when: "before" | "after";
  failure_stage: DeploymentStage;
  rollback_stage: DeploymentStage | null;
  discarded_pending: string[];
}

export interface TransitionSimulation {
  scenario_id: string;
  sequence_id: string;
  status: "SAFE" | "UNSAFE" | "UNKNOWN";
  stages: DeploymentStage[];
  failure_results: FailureResult[];
  metrics: TransitionMetrics;
  limitations: string[];
}

export interface PlannerCandidate {
  strategy: string;
  label: string;
  action_ids: string[];
  status: "SAFE" | "UNSAFE" | "UNKNOWN";
  accepted: boolean;
  failure_safe: boolean;
  metrics: TransitionMetrics;
  simulation: TransitionSimulation | null;
}

export interface PlannerResult {
  scenario_id: string;
  status: "SAFE" | "UNSAFE" | "UNKNOWN";
  recommended: PlannerCandidate | null;
  candidates: PlannerCandidate[];
  baselines: PlannerCandidate[];
  limitations: string[];
}

export interface ReportSummary {
  scenarios_tested: number;
  attack_paths: AttackPath[];
}

export interface ReportDocument {
  schema_version: number;
  id: string;
  created_at: string;
  title: string;
  description: string;
  scenario_id: string;
  compromised_principal: string;
  protected_resource: VerificationResult["protected_resource"];
  security_status: "safe" | "at_risk" | "unknown";
  summary: ReportSummary;
  analysis: ScenarioAnalysisResponse;
  planner: PlannerResult | null;
  transition: TransitionSimulation | null;
  recommendations: string[];
  assumptions: string[];
  limitations: string[];
}

export interface ReportGenerateResponse {
  id: string;
  filename: string;
  created_at: string;
  security_status: string;
  report: ReportDocument;
}