import { QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import { vi } from "vitest";

import { App } from "../App";
import { ToastProvider } from "../components/Toast";
import { createQueryClient } from "../lib/queryClient";
import type {
  CoverageReport,
  AgentApproval,
  AgentEvent,
  AgentRun,
  AgentRunDetail,
  AgentStep,
  AuditEntry,
  AuditVerification,
  AuthStatus,
  AuthUser,
  DashboardSummary,
  EgressDecision,
  EgressList,
  Engagement,
  EvidenceContent,
  EvidenceVerification,
  Finding,
  FindingDetail,
  FindingEvent,
  FindingEvidenceLink,
  FindingList,
  LLMProfile,
  PolicyDecision,
  PolicyRulesResponse,
  ReportOut,
  Run,
  RunDetail,
  RunTask,
  TaskOutput,
  ToolCatalog,
} from "../lib/types";

export interface ApiCall {
  method: string;
  path: string;
  body: unknown;
  headers: Headers;
}

export interface ApiReply {
  status?: number;
  body?: unknown;
}

export type ApiHandler = (call: ApiCall) => ApiReply | undefined;

/** Install a fake fetch driven by a handler. Returns the recorded calls. */
export function mockFetch(handler: ApiHandler): ApiCall[] {
  const calls: ApiCall[] = [];
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const rawUrl =
      typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(rawUrl, "http://localhost");
    const method = (init?.method ?? "GET").toUpperCase();
    const body =
      typeof init?.body === "string" && init.body.length > 0 ? JSON.parse(init.body) : undefined;
    const call: ApiCall = {
      method,
      path: url.pathname + url.search,
      body,
      headers: new Headers(init?.headers),
    };
    calls.push(call);
    const reply = handler(call);
    if (!reply) {
      throw new Error(`Unhandled API call: ${method} ${call.path}`);
    }
    const status = reply.status ?? 200;
    if (status === 204) {
      return new Response(null, { status });
    }
    return new Response(JSON.stringify(reply.body ?? null), {
      status,
      headers: { "Content-Type": "application/json" },
    });
  });
  vi.stubGlobal("fetch", fetchMock);
  return calls;
}

export function renderApp() {
  const client = createQueryClient();
  client.setDefaultOptions({
    queries: { retry: false, staleTime: 0, gcTime: 0 },
    mutations: { retry: false },
  });
  return render(
    <QueryClientProvider client={client}>
      <ToastProvider>
        <App />
      </ToastProvider>
    </QueryClientProvider>,
  );
}

export const adminUser: AuthUser = {
  id: 1,
  username: "operator",
  created_at: "2026-01-01T09:00:00Z",
  last_login_at: "2026-01-02T10:00:00Z",
};

export const authedStatus: AuthStatus = {
  initialized: true,
  authenticated: true,
  user: adminUser,
};

export const summaryFixture: DashboardSummary = {
  engagements_total: 2,
  engagements_by_status: { draft: 1, active: 1 },
  audit_entries: 7,
  audit_chain_valid: true,
  policy_rules: 15,
  version: "1.0.0",
};

export function engagementFixture(overrides: Partial<Engagement> = {}): Engagement {
  return {
    id: "eng-1",
    name: "Acme external",
    client: "Acme Inc.",
    description: "",
    authorization_ref: "AUTH-2026-014",
    authorized_by: "Jane Doe, CISO",
    valid_from: "2026-01-01T00:00:00Z",
    valid_until: "2030-01-01T00:00:00Z",
    status: "active",
    allow_active_checks: true,
    rate_limit_rps: 2,
    in_scope_domains: ["example.com"],
    in_scope_ips: ["10.20.0.0/24"],
    allowed_ports: [80, 443],
    excluded_domains: [],
    excluded_ips: [],
    allowed_tools: ["curl"],
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    ...overrides,
  };
}

export const policyRulesFixture: PolicyRulesResponse = {
  rules: [
    {
      id: "safety.prohibited_tool",
      verdict: "deny",
      title: "Prohibited tool",
      description: "Tools that enable credential attacks are always denied.",
    },
    {
      id: "action.state_changing",
      verdict: "ask",
      title: "State-changing action",
      description: "Any state-changing action requires explicit approval.",
    },
  ],
  prohibited_tags: ["persistence", "brute_force"],
  prohibited_tools: ["hydra", "hashcat"],
  action_classes: ["passive", "read_only_probe", "active_check", "state_changing", "prohibited"],
};

export const auditEntriesFixture: AuditEntry[] = [
  {
    id: 2,
    ts: "2026-01-02T10:05:00Z",
    actor: "operator",
    event: "engagement.created",
    subject: "eng-1",
    details: { name: "Acme external", status: "draft" },
    prev_hash: "a".repeat(64),
    entry_hash: "b".repeat(64),
  },
  {
    id: 1,
    ts: "2026-01-02T10:00:00Z",
    actor: "system",
    event: "auth.setup_completed",
    subject: "operator",
    details: { user_id: 1 },
    prev_hash: "0".repeat(64),
    entry_hash: "a".repeat(64),
  },
];

export const auditVerifyFixture: AuditVerification = {
  valid: true,
  entries: 2,
  first_invalid_id: null,
  message: "audit chain is intact",
};

export const askDecisionFixture: PolicyDecision = {
  verdict: "ask",
  rule_id: "action.state_changing",
  reason: "state-changing actions always require operator approval",
  action_class: "state_changing",
  requires_approval: true,
  metadata: {},
};


export const toolCatalogFixture: ToolCatalog = {
  items: [
    {
      name: "curl",
      title: "HTTP probe (curl)",
      description: "Read-only GET probe.",
      action_class: "read_only_probe",
      requires_url: true,
      passive_sources: false,
      timeout_seconds: 30,
    },
    {
      name: "dig",
      title: "DNS lookup (dig)",
      description: "DNS lookup through the gateway resolver.",
      action_class: "read_only_probe",
      requires_url: false,
      passive_sources: false,
      timeout_seconds: 20,
    },
    {
      name: "nmap",
      title: "Safe port check (nmap)",
      description: "TCP connect scan of allowed ports.",
      action_class: "active_check",
      requires_url: false,
      passive_sources: false,
      timeout_seconds: 75,
    },
  ],
  total: 3,
};

export function runTaskFixture(overrides: Partial<RunTask> = {}): RunTask {
  return {
    id: "task-1",
    position: 0,
    tool: "curl",
    target: "http://example.com/",
    action_class: "read_only_probe",
    status: "done",
    exit_code: 0,
    timed_out: false,
    summary: { exit_code: 0, timed_out: false, duration_ms: 120, result: { status_code: 200 } },
    output_path: "tasks/task-1.stdout.txt",
    error: null,
    created_at: "2026-01-02T10:00:00Z",
    started_at: "2026-01-02T10:00:01Z",
    finished_at: "2026-01-02T10:00:02Z",
    ...overrides,
  };
}

export function runDetailFixture(overrides: Partial<RunDetail> = {}): RunDetail {
  return {
    id: "run-12345678",
    engagement_id: "eng-1",
    kind: "recon",
    status: "succeeded",
    tools: ["curl"],
    targets: ["example.com"],
    cancel_requested: false,
    summary: {
      tasks_total: 1,
      tasks_done: 1,
      tasks_failed: 0,
      tasks_skipped: 0,
      egress_allowed: 1,
      egress_denied: 1,
      duration_ms: 1500,
    },
    error: null,
    created_by: "operator",
    created_at: "2026-01-02T10:00:00Z",
    started_at: "2026-01-02T10:00:00Z",
    finished_at: "2026-01-02T10:00:02Z",
    tasks: [runTaskFixture()],
    ...overrides,
  };
}

export function runFixture(overrides: Partial<Run> = {}): Run {
  const { tasks: _tasks, ...run } = runDetailFixture();
  return { ...run, ...overrides };
}

export function egressDecisionFixture(overrides: Partial<EgressDecision> = {}): EgressDecision {
  return {
    id: 1,
    run_id: "run-12345678",
    ts: "2026-01-02T10:00:01Z",
    kind: "http",
    decision: "allow",
    rule_id: "gateway.allowed",
    reason: "Resolved addresses are permitted by the engagement scope.",
    host: "example.com",
    port: 80,
    method: "GET",
    path: "/",
    resolved_ips: ["93.184.216.34"],
    status_code: 200,
    bytes_in: 80,
    bytes_out: 512,
    client: "172.30.0.3",
    ...overrides,
  };
}

export function egressListFixture(overrides: Partial<EgressList> = {}): EgressList {
  const items = overrides.items ?? [
    egressDecisionFixture(),
    egressDecisionFixture({
      id: 2,
      ts: "2026-01-02T10:00:02Z",
      decision: "deny",
      rule_id: "gateway.always_blocked",
      reason: "Resolved address is blocked: metadata range.",
      host: "metadata.lab.test",
      port: 80,
      path: "/latest/meta-data/",
      resolved_ips: ["169.254.169.254"],
      status_code: 403,
    }),
  ];
  return {
    items,
    total: items.length,
    allowed: items.filter((item) => item.decision === "allow").length,
    denied: items.filter((item) => item.decision === "deny").length,
    ...overrides,
  };
}

export function taskOutputFixture(overrides: Partial<TaskOutput> = {}): TaskOutput {
  return {
    run_id: "run-12345678",
    task_id: "task-1",
    tool: "curl",
    target: "http://example.com/",
    status: "done",
    exit_code: 0,
    timed_out: false,
    summary: { exit_code: 0, timed_out: false, duration_ms: 120, result: { status_code: 200 } },
    output_path: "tasks/task-1.stdout.txt",
    stdout: "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<h1>Example</h1>",
    stderr: "",
    ...overrides,
  };
}


export function findingFixture(overrides: Partial<Finding> = {}): Finding {
  return {
    id: "finding-1",
    engagement_id: "eng-1",
    title: "Missing Content-Security-Policy header",
    description: "The response does not define a Content-Security-Policy header.",
    remediation: "Define a restrictive Content-Security-Policy.",
    severity: "medium",
    status: "verified",
    category: "headers",
    asset: "http://example.com",
    parameter: "content-security-policy",
    cwe_id: 693,
    cwe: "CWE-693",
    cvss_vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    cvss_score: 3.1,
    cvss_v4_vector: null,
    confidence: "high",
    proof_requirement: "http_exchange",
    source_tool: "curl",
    verification_reason:
      "Backed by linked proof evidence (http_exchange) captured by the sandbox runtime.",
    verified_at: "2026-01-02T10:00:05Z",
    verified_by: "runtime",
    first_seen_at: "2026-01-02T10:00:03Z",
    last_seen_at: "2026-01-02T10:00:03Z",
    created_at: "2026-01-02T10:00:03Z",
    updated_at: "2026-01-02T10:00:05Z",
    ...overrides,
  };
}

export function findingEvidenceLinkFixture(
  overrides: Partial<FindingEvidenceLink> = {},
): FindingEvidenceLink {
  return {
    evidence_id: "ev-1",
    title: "curl response — http://example.com/",
    kind: "http_exchange",
    relation: "proof",
    sha256: "a".repeat(64),
    size_bytes: 245,
    redacted: true,
    redactions: ["authorization_header"],
    summary: "HTTP 200 from http://example.com/",
    created_at: "2026-01-02T10:00:04Z",
    ...overrides,
  };
}

export function findingEventFixture(overrides: Partial<FindingEvent> = {}): FindingEvent {
  return {
    id: 1,
    ts: "2026-01-02T10:00:03Z",
    event: "created",
    actor: "runtime",
    from_status: null,
    to_status: "open",
    note: "",
    ...overrides,
  };
}

export function findingDetailFixture(overrides: Partial<FindingDetail> = {}): FindingDetail {
  return {
    ...findingFixture(),
    details: { rule: "missing-csp", url: "http://example.com/", status_code: 200 },
    evidence: [findingEvidenceLinkFixture()],
    events: [
      findingEventFixture(),
      findingEventFixture({
        id: 2,
        ts: "2026-01-02T10:00:04Z",
        event: "evidence_linked",
        note: "Linked http_exchange evidence (proof).",
      }),
      findingEventFixture({
        id: 3,
        ts: "2026-01-02T10:00:05Z",
        event: "verified",
        to_status: "verified",
        note: "Backed by linked proof evidence.",
      }),
    ],
    ...overrides,
  };
}

export function findingListFixture(overrides: Partial<FindingList> = {}): FindingList {
  const items = overrides.items ?? [findingFixture()];
  return {
    items,
    total: items.length,
    by_severity: { critical: 0, high: 0, medium: items.length, low: 0, info: 0 },
    by_status: {
      open: 0,
      verified: items.length,
      needs_manual_verification: 0,
      false_positive: 0,
      accepted_risk: 0,
      fixed: 0,
    },
    ...overrides,
  };
}

export const evidenceContentFixture: EvidenceContent = {
  id: "ev-1",
  engagement_id: "eng-1",
  run_id: "run-12345678",
  run_task_id: "task-2",
  kind: "http_exchange",
  title: "curl response — http://example.com/",
  summary: "HTTP 200 from http://example.com/",
  sha256: "a".repeat(64),
  size_bytes: 245,
  content_type: "text/plain; charset=utf-8",
  redacted: true,
  redactions: ["authorization_header"],
  source: "run:curl",
  created_by: "runtime",
  details: { tool: "curl", url: "http://example.com/", status_code: 200 },
  created_at: "2026-01-02T10:00:04Z",
  content:
    "HTTP/1.1 200 OK\r\nAuthorization: [REDACTED]\r\nContent-Type: text/html\r\n\r\n<h1>Example</h1>",
};

export const evidenceVerificationFixture: EvidenceVerification = {
  evidence_id: "ev-1",
  valid: true,
  exists: true,
  expected_sha256: "a".repeat(64),
  actual_sha256: "a".repeat(64),
  expected_size: 245,
  actual_size: 245,
};

export function reportFixture(overrides: Partial<ReportOut> = {}): ReportOut {
  return {
    id: "rep-1",
    engagement_id: "eng-1",
    language: "cs",
    title: "Bezpečnostní report - Acme external",
    finding_count: 1,
    verified_count: 1,
    severity_counts: { critical: 0, high: 0, medium: 1, low: 0, info: 0 },
    status_counts: {
      open: 0,
      verified: 1,
      needs_manual_verification: 0,
      false_positive: 0,
      accepted_risk: 0,
      fixed: 0,
    },
    html_sha256: "b".repeat(64),
    json_sha256: "c".repeat(64),
    generated_by: "operator",
    created_at: "2026-01-02T10:10:00Z",
    ...overrides,
  };
}


export function llmProfileFixture(overrides: Partial<LLMProfile> = {}): LLMProfile {
  return {
    id: "prof-1",
    name: "mock",
    provider: "mock",
    model: "mock-planner",
    base_url: null,
    has_api_key: false,
    api_key_hint: null,
    input_cost_per_1k: 0,
    output_cost_per_1k: 0,
    max_output_tokens: 1024,
    temperature: 0.2,
    timeout_seconds: 30,
    priority: 100,
    enabled: true,
    created_at: "2026-01-02T10:00:00Z",
    updated_at: "2026-01-02T10:00:00Z",
    ...overrides,
  };
}

export function agentEventFixture(overrides: Partial<AgentEvent> = {}): AgentEvent {
  return {
    id: 1,
    ts: "2026-01-02T10:00:01Z",
    kind: "run.started",
    message: "Agent run started.",
    details: {},
    ...overrides,
  };
}

export function agentStepFixture(overrides: Partial<AgentStep> = {}): AgentStep {
  return {
    id: "step-1",
    position: 0,
    tool: "curl",
    target: "http://example.com/",
    action_class: "read_only_probe",
    rationale: "Probe the primary URL.",
    status: "pending",
    decision_verdict: "allow",
    decision_rule: "action.read_only",
    decision_reason: "Read-only probe in scope.",
    approval_required: false,
    run_id: null,
    task_id: null,
    summary: {},
    error: null,
    created_at: "2026-01-02T10:00:02Z",
    started_at: null,
    finished_at: null,
    ...overrides,
  };
}

export function agentApprovalFixture(overrides: Partial<AgentApproval> = {}): AgentApproval {
  return {
    id: "approval-1",
    agent_run_id: "run-agent-1",
    step_id: "step-2",
    engagement_id: "eng-1",
    status: "pending",
    action: {
      tool: "nmap",
      target: "10.20.0.5",
      action_class: "active_check",
      step_position: 1,
    },
    rationale: "Check the engagement's allowed ports.",
    requested_at: "2026-01-02T10:00:02Z",
    expires_at: "2026-01-03T10:00:02Z",
    decided_at: null,
    decided_by: null,
    note: "",
    ...overrides,
  };
}

export function agentDetailFixture(overrides: Partial<AgentRunDetail> = {}): AgentRunDetail {
  return {
    id: "run-agent-1",
    engagement_id: "eng-1",
    goal: "Map the lab web root and check allowed ports",
    status: "awaiting_approval",
    planner_profile: "mock",
    worker_profile: "mock",
    reporter_profile: "mock",
    budget: {
      max_tokens: 12000,
      max_cost_usd: 1,
      max_wall_seconds: 600,
      max_tool_calls: 8,
      max_steps: 8,
    },
    usage: {
      input_tokens: 120,
      output_tokens: 60,
      total_tokens: 180,
      cost_usd: 0,
      llm_calls: 1,
      tool_calls: 0,
      steps_total: 2,
      steps_executed: 0,
      steps_failed: 0,
      steps_denied: 0,
      steps_skipped: 0,
      elapsed_ms: 1200,
    },
    plan: {
      summary: "Read-only probe and a safe port check.",
      steps: [
        { tool: "curl", target: "http://example.com/", rationale: "Probe the primary URL." },
        { tool: "nmap", target: "10.20.0.5", rationale: "Check allowed ports." },
      ],
      proposed: 2,
      planner_profile: "mock",
      model: "mock-planner",
    },
    result: null,
    error: null,
    cancel_requested: false,
    created_by: "operator",
    created_at: "2026-01-02T10:00:00Z",
    started_at: "2026-01-02T10:00:01Z",
    finished_at: null,
    steps: [
      agentStepFixture(),
      agentStepFixture({
        id: "step-2",
        position: 1,
        tool: "nmap",
        target: "10.20.0.5",
        action_class: "active_check",
        rationale: "Check the engagement's allowed ports.",
        status: "awaiting_approval",
        decision_verdict: "ask",
        decision_rule: "action.active_check_approval",
        decision_reason: "Active checks require approval unless the engagement allows them.",
        approval_required: true,
      }),
    ],
    approvals: [agentApprovalFixture()],
    events: [
      agentEventFixture(),
      agentEventFixture({ id: 2, kind: "llm.called", message: "LLM call (planner) via profile 'mock' (mock-planner)" }),
      agentEventFixture({ id: 3, kind: "plan.created", message: "Planner proposed 2 step(s): Read-only probe and a safe port check." }),
      agentEventFixture({ id: 4, kind: "approval.requested", message: "Approval requested for step 1: nmap -> 10.20.0.5" }),
    ],
    ...overrides,
  };
}

export function agentRunFixture(overrides: Partial<AgentRun> = {}): AgentRun {
  const { steps: _steps, approvals: _approvals, events: _events, ...run } = agentDetailFixture();
  return { ...run, ...overrides };
}


export function coverageReportFixture(overrides: Partial<CoverageReport> = {}): CoverageReport {
  return {
    engagement_id: "eng-1",
    entries: [
      {
        method: "GET",
        path: "/",
        source: "openapi",
        discovered: true,
        auth_required: false,
        operation_id: null,
        summary: "Home",
        evidence_count: 2,
        finding_count: 0,
        verified_findings: 0,
        max_severity: null,
        status: "tested",
      },
      {
        method: "POST",
        path: "/admin",
        source: "openapi",
        discovered: false,
        auth_required: true,
        operation_id: null,
        summary: "Admin action",
        evidence_count: 0,
        finding_count: 0,
        verified_findings: 0,
        max_severity: null,
        status: "gap",
      },
    ],
    totals: {
      endpoints_total: 2,
      spec_endpoints: 2,
      observed_endpoints: 0,
      tested: 1,
      gaps: 1,
      with_findings: 0,
      coverage_percent: 50,
      evidence_total: 3,
      findings_total: 1,
      verified_total: 1,
    },
    ...overrides,
  };
}

export function coverageEntryFixture(overrides: Partial<CoverageReport["entries"][number]> = {}) {
  return {
    method: "GET",
    path: "/health",
    source: "openapi",
    discovered: false,
    auth_required: false,
    operation_id: "getHealth",
    summary: "Health check",
    evidence_count: 0,
    finding_count: 0,
    verified_findings: 0,
    max_severity: null,
    status: "gap",
    ...overrides,
  };
}
