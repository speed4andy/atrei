import { api } from "./api";
import type {
  AuditList,
  AuditVerification,
  AuthResponse,
  AuthStatus,
  DashboardSummary,
  Engagement,
  EngagementCreate,
  EngagementList,
  EngagementUpdate,
  PolicyCheckRequest,
  PolicyDecision,
  PolicyRulesResponse,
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

export const systemApi = {
  summary: () => api.get<DashboardSummary>("/dashboard/summary"),
  health: () => api.get<{ status: string; version: string }>("/health"),
};
