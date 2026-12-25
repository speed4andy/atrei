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

export interface DashboardSummary {
  engagements_total: number;
  engagements_by_status: Partial<Record<EngagementStatus, number>>;
  audit_entries: number;
  audit_chain_valid: boolean;
  policy_rules: number;
  version: string;
}
