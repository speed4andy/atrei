export type Verdict = "allow" | "ask" | "deny";

export type ActionClass =
  | "passive"
  | "read_only_probe"
  | "active_check"
  | "state_changing"
  | "prohibited";

export interface AuthUser {
  id: number;
  username: string;
  created_at: string;
  last_login_at: string | null;
}

export interface AuthStatus {
  initialized: boolean;
  authenticated: boolean;
  user: AuthUser | null;
}

export interface AuthResponse {
  user: AuthUser;
  csrf_token: string;
}

export type EngagementStatus = "draft" | "active" | "paused" | "completed" | "archived";

export interface Engagement {
  id: string;
  name: string;
  client: string;
  description: string;
  authorization_ref: string;
  authorized_by: string;
  valid_from: string;
  valid_until: string;
  status: EngagementStatus;
  allow_active_checks: boolean;
  rate_limit_rps: number;
  in_scope_domains: string[];
  in_scope_ips: string[];
  allowed_ports: number[];
  excluded_domains: string[];
  excluded_ips: string[];
  allowed_tools: string[];
  created_at: string;
  updated_at: string;
}

export interface EngagementCreate {
  name: string;
  client: string;
  description: string;
  authorization_ref: string;
  authorized_by: string;
  valid_from: string;
  valid_until: string;
  allow_active_checks: boolean;
  rate_limit_rps: number;
  in_scope_domains: string[];
  in_scope_ips: string[];
  allowed_ports: number[];
  excluded_domains: string[];
  excluded_ips: string[];
  allowed_tools: string[];
}

export type EngagementUpdate = Partial<Omit<Engagement, "id" | "created_at" | "updated_at">>;

export interface EngagementList {
  items: Engagement[];
  total: number;
}

export interface ScopeSpec {
  domains: string[];
  ips: string[];
  ports: number[];
  excluded_domains: string[];
  excluded_ips: string[];
  allow_active_checks: boolean;
}

export interface Action {
  tool: string;
  action_class: ActionClass;
  target?: string | null;
  method?: string | null;
  port?: number | null;
  risk_tags?: string[];
  description?: string | null;
}

export interface PolicyDecision {
  verdict: Verdict;
  rule_id: string;
  reason: string;
  action_class: ActionClass;
  requires_approval: boolean;
  metadata: Record<string, unknown>;
}

export interface PolicyRule {
  id: string;
  verdict: Verdict;
  title: string;
  description: string;
}

export interface PolicyRulesResponse {
  rules: PolicyRule[];
  prohibited_tags: string[];
  prohibited_tools: string[];
  action_classes: ActionClass[];
}

export interface PolicyCheckRequest {
  action: Action;
  engagement_id?: string | null;
  scope?: ScopeSpec;
  engagement_status?: string;
}

export interface AuditEntry {
  id: number;
  ts: string;
  actor: string;
  event: string;
  subject: string | null;
  details: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditList {
  items: AuditEntry[];
  total: number;
}

export interface AuditVerification {
  valid: boolean;
  entries: number;
  first_invalid_id: number | null;
  message: string;
}

export type RunStatus = "queued" | "running" | "succeeded" | "failed" | "cancelled";

export type TaskStatus = "pending" | "running" | "done" | "failed" | "skipped";

export interface ToolInfo {
  name: string;
  title: string;
  description: string;
  action_class: ActionClass;
  requires_url: boolean;
  passive_sources: boolean;
  timeout_seconds: number;
}

export interface ToolCatalog {
  items: ToolInfo[];
  total: number;
}

export interface RunCounts {
  tasks_total?: number;
  tasks_done?: number;
  tasks_failed?: number;
  tasks_skipped?: number;
  egress_allowed?: number;
  egress_denied?: number;
  evidence_count?: number;
  findings_new?: number;
  analysis_error?: string;
  duration_ms?: number;
  interrupted?: boolean;
}

export interface RunTask {
  id: string;
  position: number;
  tool: string;
  target: string;
  action_class: string;
  status: TaskStatus;
  exit_code: number | null;
  timed_out: boolean;
  summary: Record<string, unknown>;
  output_path: string | null;
  error: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface Run {
  id: string;
  engagement_id: string;
  kind: string;
  status: RunStatus;
  tools: string[];
  targets: string[];
  cancel_requested: boolean;
  summary: RunCounts;
  error: string | null;
  created_by: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface RunDetail extends Run {
  tasks: RunTask[];
}

export interface RunList {
  items: Run[];
  total: number;
}

export interface TaskOutput {
  run_id: string;
  task_id: string;
  tool: string;
  target: string;
  status: TaskStatus;
  exit_code: number | null;
  timed_out: boolean;
  summary: Record<string, unknown>;
  output_path: string | null;
  stdout: string;
  stderr: string;
}

export type EgressDecisionKind = "allow" | "deny";

export interface EgressDecision {
  id: number;
  run_id: string;
  ts: string;
  kind: string;
  decision: EgressDecisionKind;
  rule_id: string;
  reason: string;
  host: string | null;
  port: number | null;
  method: string | null;
  path: string | null;
  resolved_ips: string[];
  status_code: number | null;
  bytes_in: number;
  bytes_out: number;
  client: string | null;
}

export interface EgressList {
  items: EgressDecision[];
  total: number;
  allowed: number;
  denied: number;
}

export type FindingSeverity = "critical" | "high" | "medium" | "low" | "info";

export type FindingStatus =
  | "open"
  | "verified"
  | "needs_manual_verification"
  | "false_positive"
  | "accepted_risk"
  | "fixed";

export type EvidenceKind =
  | "http_exchange"
  | "nuclei_match"
  | "port_scan"
  | "crawl_result"
  | "tool_output"
  | "manual_note";

export interface Evidence {
  id: string;
  engagement_id: string;
  run_id: string | null;
  run_task_id: string | null;
  kind: EvidenceKind | string;
  title: string;
  summary: string;
  sha256: string;
  size_bytes: number;
  content_type: string;
  redacted: boolean;
  redactions: string[];
  source: string;
  created_by: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface EvidenceList {
  items: Evidence[];
  total: number;
}

export interface EvidenceContent extends Evidence {
  content: string;
}

export interface EvidenceVerification {
  evidence_id: string;
  valid: boolean;
  exists: boolean;
  expected_sha256: string;
  actual_sha256: string | null;
  expected_size: number;
  actual_size: number | null;
}

export interface Finding {
  id: string;
  engagement_id: string;
  title: string;
  description: string;
  remediation: string;
  severity: FindingSeverity;
  status: FindingStatus;
  category: string;
  asset: string;
  parameter: string | null;
  cwe_id: number | null;
  cwe: string | null;
  cvss_vector: string | null;
  cvss_score: number | null;
  cvss_v4_vector: string | null;
  confidence: string;
  proof_requirement: string;
  source_tool: string | null;
  verification_reason: string | null;
  verified_at: string | null;
  verified_by: string | null;
  first_seen_at: string;
  last_seen_at: string;
  created_at: string;
  updated_at: string;
}

export interface FindingEvidenceLink {
  evidence_id: string;
  title: string;
  kind: string;
  relation: "proof" | "supporting";
  sha256: string;
  size_bytes: number;
  redacted: boolean;
  redactions: string[];
  summary: string;
  created_at: string | null;
}

export interface FindingEvent {
  id: number;
  ts: string;
  event: string;
  actor: string;
  from_status: FindingStatus | null;
  to_status: FindingStatus | null;
  note: string;
}

export interface FindingDetail extends Finding {
  details: Record<string, unknown>;
  evidence: FindingEvidenceLink[];
  events: FindingEvent[];
}

export interface FindingList {
  items: Finding[];
  total: number;
  by_severity: Record<string, number>;
  by_status: Record<string, number>;
}

export interface ReportOut {
  id: string;
  engagement_id: string;
  language: "cs" | "en";
  title: string;
  finding_count: number;
  verified_count: number;
  severity_counts: Record<string, number>;
  status_counts: Record<string, number>;
  html_sha256: string;
  json_sha256: string;
  generated_by: string;
  created_at: string;
}

export interface ReportList {
  items: ReportOut[];
  total: number;
}

export interface CoverageEntry {
  method: string;
  path: string;
  source: string;
  discovered: boolean;
  auth_required: boolean | null;
  operation_id: string | null;
  summary: string;
  evidence_count: number;
  finding_count: number;
  verified_findings: number;
  max_severity: string | null;
  status: "tested" | "gap" | string;
}

export interface CoverageReport {
  engagement_id: string;
  entries: CoverageEntry[];
  totals: {
    endpoints_total?: number;
    spec_endpoints?: number;
    observed_endpoints?: number;
    tested?: number;
    gaps?: number;
    with_findings?: number;
    coverage_percent?: number;
    evidence_total?: number;
    findings_total?: number;
    verified_total?: number;
  };
}

export interface CoverageImportResult {
  imported: number;
  endpoints_total: number;
  spec_version: string;
}

export interface OastCallback {
  ts: string;
  method: string;
  path: string;
  remote_ip: string;
  evidence_id: string;
}

export interface OastToken {
  id: string;
  engagement_id: string;
  token: string;
  description: string;
  created_by: string;
  created_at: string;
  expires_at: string;
  expired: boolean;
  callback_count: number;
  first_callback_at: string | null;
  last_callback_at: string | null;
  callbacks: OastCallback[];
  callback_url: string;
}

export interface OastTokenList {
  items: OastToken[];
  total: number;
}

export type LLMProviderType = "mock" | "openai" | "anthropic" | "openai_compatible" | "ollama";

export interface LLMProfile {
  id: string;
  name: string;
  provider: LLMProviderType | string;
  model: string;
  base_url: string | null;
  has_api_key: boolean;
  api_key_hint: string | null;
  input_cost_per_1k: number;
  output_cost_per_1k: number;
  max_output_tokens: number;
  temperature: number;
  timeout_seconds: number;
  priority: number;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface LLMProfileList {
  items: LLMProfile[];
  total: number;
}

export interface LLMProfileCreate {
  name: string;
  provider: LLMProviderType | string;
  model: string;
  base_url?: string | null;
  api_key?: string | null;
  priority?: number;
  input_cost_per_1k?: number;
  output_cost_per_1k?: number;
  enabled?: boolean;
}

export type AgentRunStatus =
  | "queued"
  | "planning"
  | "awaiting_approval"
  | "running"
  | "succeeded"
  | "failed"
  | "cancelled"
  | "budget_exhausted";

export type AgentStepStatus =
  | "pending"
  | "awaiting_approval"
  | "approved"
  | "denied"
  | "running"
  | "done"
  | "failed"
  | "skipped";

export interface AgentBudget {
  max_tokens: number;
  max_cost_usd: number;
  max_wall_seconds: number;
  max_tool_calls: number;
  max_steps: number;
}

export interface AgentUsage {
  input_tokens: number;
  output_tokens: number;
  total_tokens: number;
  cost_usd: number;
  llm_calls: number;
  tool_calls: number;
  steps_total: number;
  steps_executed: number;
  steps_failed: number;
  steps_denied: number;
  steps_skipped?: number;
  elapsed_ms: number;
}

export interface AgentPlanStep {
  tool: string;
  target: string;
  rationale?: string;
}

export interface AgentPlan {
  summary: string;
  steps: AgentPlanStep[];
  proposed?: number;
  planner_profile?: string;
  model?: string;
}

export interface AgentStep {
  id: string;
  position: number;
  tool: string;
  target: string;
  action_class: string;
  rationale: string;
  status: AgentStepStatus;
  decision_verdict: "allow" | "ask" | "deny" | string;
  decision_rule: string;
  decision_reason: string;
  approval_required: boolean;
  run_id: string | null;
  task_id: string | null;
  summary: Record<string, unknown>;
  error: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface AgentApproval {
  id: string;
  agent_run_id: string;
  step_id: string;
  engagement_id: string;
  status: "pending" | "approved" | "denied" | "expired";
  action: {
    tool?: string;
    target?: string;
    action_class?: string;
    step_position?: number;
    [key: string]: unknown;
  };
  rationale: string;
  requested_at: string;
  expires_at: string;
  decided_at: string | null;
  decided_by: string | null;
  note: string;
}

export interface AgentApprovalList {
  items: AgentApproval[];
  total: number;
}

export interface AgentEvent {
  id: number;
  ts: string;
  kind: string;
  message: string;
  details: Record<string, unknown>;
}

export interface AgentResult {
  summary?: string;
  reporter_profile?: string;
  reporter_model?: string;
  statistics?: Record<string, number>;
  generated_at?: string;
}

export interface AgentRun {
  id: string;
  engagement_id: string;
  goal: string;
  status: AgentRunStatus;
  planner_profile: string | null;
  worker_profile: string | null;
  reporter_profile: string | null;
  budget: AgentBudget;
  usage: AgentUsage;
  plan: AgentPlan | null;
  result: AgentResult | null;
  error: string | null;
  cancel_requested: boolean;
  created_by: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface AgentRunDetail extends AgentRun {
  steps: AgentStep[];
  approvals: AgentApproval[];
  events: AgentEvent[];
}

export interface AgentRunList {
  items: AgentRun[];
  total: number;
}

export interface AgentRunCreate {
  engagement_id: string;
  goal: string;
  planner_profile?: string;
  reporter_profile?: string;
  budget?: Partial<AgentBudget>;
}

export interface DashboardSummary {
  engagements_total: number;
  engagements_by_status: Partial<Record<EngagementStatus, number>>;
  audit_entries: number;
  audit_chain_valid: boolean;
  policy_rules: number;
  version: string;
}
