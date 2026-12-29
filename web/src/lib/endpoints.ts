import { api } from "./api";
import type {
  AgentApproval,
  AgentApprovalList,
  AgentRunCreate,
  AgentRunDetail,
  AgentRunList,
  AuditList,
  AuditVerification,
  AuthResponse,
  AuthStatus,
  DashboardSummary,
  EgressList,
  Engagement,
  EngagementCreate,
  EngagementList,
  EngagementUpdate,
  EvidenceContent,
  EvidenceList,
  CoverageImportResult,
  CoverageReport,
  EvidenceVerification,
  FindingDetail,
  FindingList,
  FindingSeverity,
  FindingStatus,
  LLMProfile,
  LLMProfileCreate,
  LLMProfileList,
  MemoryCreate,
  MemoryList,
  MemoryNote,
  PolicyCheckRequest,
  PolicyDecision,
  PolicyRulesResponse,
  ReportList,
  ReportOut,
  RunDetail,
  RunList,
  RunStatus,
  TaskOutput,
  ToolCatalog,
} from "./types";

export const authApi = {
  status: () => api.get<AuthStatus>("/auth/status"),
  setup: (payload: { setup_token: string; username: string; password: string }) =>
    api.post<AuthResponse>("/auth/setup", payload),
  login: (payload: { username: string; password: string }) =>
    api.post<AuthResponse>("/auth/login", payload),
  logout: () => api.post<void>("/auth/logout"),
};

export const engagementsApi = {
  list: () => api.get<EngagementList>("/engagements?limit=200"),
  create: (payload: EngagementCreate) => api.post<Engagement>("/engagements", payload),
  update: (id: string, payload: EngagementUpdate) =>
    api.patch<Engagement>(`/engagements/${encodeURIComponent(id)}`, payload),
  remove: (id: string) => api.delete(`/engagements/${encodeURIComponent(id)}`),
};

export const policyApi = {
  rules: () => api.get<PolicyRulesResponse>("/policy/rules"),
  check: (payload: PolicyCheckRequest) => api.post<PolicyDecision>("/policy/check", payload),
};

export const auditApi = {
  list: (limit = 100) => api.get<AuditList>(`/audit?limit=${limit}`),
  verify: () => api.get<AuditVerification>("/audit/verify"),
};

export const toolsApi = {
  list: () => api.get<ToolCatalog>("/tools"),
};

export interface RunListParams {
  engagement_id?: string;
  status?: RunStatus;
  limit?: number;
}

export const runsApi = {
  list: (params: RunListParams = {}) => {
    const query = new URLSearchParams();
    if (params.engagement_id) {
      query.set("engagement_id", params.engagement_id);
    }
    if (params.status) {
      query.set("status", params.status);
    }
    if (params.limit) {
      query.set("limit", String(params.limit));
    }
    const suffix = query.toString();
    return api.get<RunList>(`/runs${suffix ? `?${suffix}` : ""}`);
  },
  get: (id: string) => api.get<RunDetail>(`/runs/${encodeURIComponent(id)}`),
  create: (payload: { engagement_id: string; tools: string[]; targets: string[] }) =>
    api.post<RunDetail>("/runs", payload),
  cancel: (id: string) => api.post<RunDetail>(`/runs/${encodeURIComponent(id)}/cancel`),
  taskOutput: (runId: string, taskId: string) =>
    api.get<TaskOutput>(
      `/runs/${encodeURIComponent(runId)}/tasks/${encodeURIComponent(taskId)}/output`,
    ),
  egress: (runId: string, decision: "allow" | "deny" | "all" = "all", limit = 200) => {
    const query = new URLSearchParams();
    if (decision !== "all") {
      query.set("decision", decision);
    }
    query.set("limit", String(limit));
    return api.get<EgressList>(`/runs/${encodeURIComponent(runId)}/egress?${query.toString()}`);
  },
};

export interface FindingListParams {
  engagement_id?: string;
  status?: FindingStatus;
  severity?: FindingSeverity;
  limit?: number;
  offset?: number;
}

export const findingsApi = {
  list: (params: FindingListParams = {}) => {
    const query = new URLSearchParams();
    if (params.engagement_id) {
      query.set("engagement_id", params.engagement_id);
    }
    if (params.status) {
      query.set("status", params.status);
    }
    if (params.severity) {
      query.set("severity", params.severity);
    }
    query.set("limit", String(params.limit ?? 200));
    if (params.offset) {
      query.set("offset", String(params.offset));
    }
    return api.get<FindingList>(`/findings?${query.toString()}`);
  },
  get: (id: string) => api.get<FindingDetail>(`/findings/${encodeURIComponent(id)}`),
  setStatus: (id: string, payload: { status: FindingStatus; note?: string }) =>
    api.post<FindingDetail>(`/findings/${encodeURIComponent(id)}/status`, payload),
  attachEvidence: (id: string, payload: { evidence_id: string; relation: "proof" | "supporting" }) =>
    api.post<FindingDetail>(`/findings/${encodeURIComponent(id)}/evidence`, payload),
  retest: (id: string) => api.post<RunDetail>(`/findings/${encodeURIComponent(id)}/retest`),
};

export const memoryApi = {
  list: (engagementId: string) =>
    api.get<MemoryList>(`/engagements/${encodeURIComponent(engagementId)}/memories`),
  create: (engagementId: string, payload: MemoryCreate) =>
    api.post<MemoryNote>(`/engagements/${encodeURIComponent(engagementId)}/memories`, payload),
  remove: (id: string) => api.delete(`/memories/${encodeURIComponent(id)}`),
};

export const coverageApi = {
  get: (engagementId: string) =>
    api.get<CoverageReport>(`/engagements/${encodeURIComponent(engagementId)}/coverage`),
  importSpec: (engagementId: string, content: string) =>
    api.post<CoverageImportResult>(`/engagements/${encodeURIComponent(engagementId)}/api-spec`, {
      content,
    }),
};

export const evidenceApi = {
  list: (params: { engagement_id?: string; finding_id?: string; kind?: string } = {}) => {
    const query = new URLSearchParams();
    if (params.engagement_id) {
      query.set("engagement_id", params.engagement_id);
    }
    if (params.finding_id) {
      query.set("finding_id", params.finding_id);
    }
    if (params.kind) {
      query.set("kind", params.kind);
    }
    query.set("limit", "200");
    return api.get<EvidenceList>(`/evidence?${query.toString()}`);
  },
  content: (id: string) => api.get<EvidenceContent>(`/evidence/${encodeURIComponent(id)}/content`),
  verify: (id: string) => api.get<EvidenceVerification>(`/evidence/${encodeURIComponent(id)}/verify`),
};

export const reportsApi = {
  list: (engagementId?: string) =>
    api.get<ReportList>(
      `/reports?limit=50${engagementId ? `&engagement_id=${encodeURIComponent(engagementId)}` : ""}`,
    ),
  create: (payload: { engagement_id: string; language: "cs" | "en" }) =>
    api.post<ReportOut>("/reports", payload),
  downloadUrl: (id: string, format: "html" | "json", download = false) =>
    `/api/v1/reports/${encodeURIComponent(id)}/download?format=${format}${download ? "&download=true" : ""}`,
};

export const llmApi = {
  list: () => api.get<LLMProfileList>("/llm/profiles"),
  create: (payload: LLMProfileCreate) => api.post<LLMProfile>("/llm/profiles", payload),
  update: (
    id: string,
    payload: Partial<LLMProfileCreate> & { enabled?: boolean; clear_api_key?: boolean },
  ) => api.patch<LLMProfile>(`/llm/profiles/${encodeURIComponent(id)}`, payload),
  remove: (id: string) => api.delete(`/llm/profiles/${encodeURIComponent(id)}`),
};

export const agentApi = {
  list: (params: { engagement_id?: string; limit?: number } = {}) => {
    const query = new URLSearchParams();
    if (params.engagement_id) {
      query.set("engagement_id", params.engagement_id);
    }
    query.set("limit", String(params.limit ?? 50));
    return api.get<AgentRunList>(`/agent-runs?${query.toString()}`);
  },
  get: (id: string) => api.get<AgentRunDetail>(`/agent-runs/${encodeURIComponent(id)}`),
  create: (payload: AgentRunCreate) => api.post<AgentRunDetail>("/agent-runs", payload),
  cancel: (id: string) => api.post<AgentRunDetail>(`/agent-runs/${encodeURIComponent(id)}/cancel`),
};

export const approvalsApi = {
  list: (params: { status?: string; engagement_id?: string } = {}) => {
    const query = new URLSearchParams();
    if (params.status) {
      query.set("status", params.status);
    }
    if (params.engagement_id) {
      query.set("engagement_id", params.engagement_id);
    }
    const suffix = query.toString();
    return api.get<AgentApprovalList>(`/approvals${suffix ? `?${suffix}` : ""}`);
  },
  decide: (id: string, payload: { decision: "approve" | "deny"; note?: string }) =>
    api.post<AgentApproval>(`/approvals/${encodeURIComponent(id)}/decision`, payload),
};

export const systemApi = {
  summary: () => api.get<DashboardSummary>("/dashboard/summary"),
  health: () => api.get<{ status: string; version: string }>("/health"),
};
