import { api } from "./api";
import type {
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
  PolicyCheckRequest,
  PolicyDecision,
  PolicyRulesResponse,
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

export const systemApi = {
  summary: () => api.get<DashboardSummary>("/dashboard/summary"),
  health: () => api.get<{ status: string; version: string }>("/health"),
};
