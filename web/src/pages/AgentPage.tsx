import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  KeyRound,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  Square,
  Trash2,
  XCircle,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import { useToast } from "../components/Toast";
import { PageHeader, VerdictBadge } from "../components/ui";
import { agentApi, approvalsApi, engagementsApi, llmApi } from "../lib/endpoints";
import { errorText } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import { useLanguage } from "../lib/hooks";
import type {
  AgentApproval,
  AgentRunDetail,
  AgentRunStatus,
  AgentStepStatus,
  LLMProfile,
} from "../lib/types";

const PROVIDERS = ["mock", "openai", "anthropic", "openai_compatible", "ollama"];
const ACTIVE_RUN_STATUSES: AgentRunStatus[] = ["queued", "planning", "awaiting_approval", "running"];

function isActiveRun(status: AgentRunStatus | undefined): boolean {
  return Boolean(status && ACTIVE_RUN_STATUSES.includes(status));
}

function agentStatusClass(status: AgentRunStatus): string {
  switch (status) {
    case "succeeded":
      return "astatus-ok";
    case "failed":
    case "budget_exhausted":
      return "astatus-bad";
    case "awaiting_approval":
      return "astatus-warn";
    case "cancelled":
      return "astatus-muted";
    default:
      return "astatus-active";
  }
}

function stepStatusClass(status: AgentStepStatus): string {
  switch (status) {
    case "done":
      return "astatus-ok";
    case "failed":
    case "denied":
      return "astatus-bad";
    case "awaiting_approval":
    case "approved":
      return "astatus-warn";
    case "running":
      return "astatus-active";
    default:
      return "astatus-muted";
  }
}

function verdictOf(value: string): "allow" | "ask" | "deny" {
  return value === "allow" || value === "ask" ? value : "deny";
}

function formatSeconds(ms: number | undefined): string {
  return `${((ms ?? 0) / 1000).toFixed(1)} s`;
}

function ApprovalCard({ approval, runId }: { approval: AgentApproval; runId: string }) {
  const { t } = useTranslation();
  const { language } = useLanguage();
  const { notify } = useToast();
  const queryClient = useQueryClient();
  const [note, setNote] = useState("");
  const [decisionError, setDecisionError] = useState<string | null>(null);

  const decide = useMutation({
    mutationFn: (decision: "approve" | "deny") =>
      approvalsApi.decide(approval.id, { decision, note: note.trim() || undefined }),
    onSuccess: async (_result, decision) => {
      setDecisionError(null);
      notify("success", t(decision === "approve" ? "agentPage.detail.approvedToast" : "agentPage.detail.deniedToast"));
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["agent-run", runId] }),
        queryClient.invalidateQueries({ queryKey: ["agent-runs"] }),
        queryClient.invalidateQueries({ queryKey: ["approvals"] }),
        queryClient.invalidateQueries({ queryKey: ["audit"] }),
      ]);
    },
    onError: (error) => {
      const message = errorText(error, t, "agentPage.detail.decisionError");
      setDecisionError(message);
      notify("error", message);
    },
  });

  const action = approval.action;
  return (
    <div className="approval-card" data-testid={`approval-${approval.id}`}>
      <div className="approval-head">
        <ShieldAlert size={16} aria-hidden="true" />
        <strong>{t("agentPage.detail.pendingApproval")}</strong>
        <span className="badge-soft">{t("agentPage.detail.expires")}: {formatDateTime(approval.expires_at, language)}</span>
      </div>
      <div className="approval-action">
        <span className="mono-chip">{String(action.tool ?? "?")}</span>
        <span className="approval-target">{String(action.target ?? "?")}</span>
        {action.action_class ? <span className="mono-chip">{String(action.action_class)}</span> : null}
      </div>
      {approval.rationale && <p className="pre-line">{approval.rationale}</p>}
      <div className="field">
        <label htmlFor={`approval-note-${approval.id}`}>{t("agentPage.detail.noteLabel")}</label>
        <input
          id={`approval-note-${approval.id}`}
          type="text"
          value={note}
          placeholder={t("agentPage.detail.notePlaceholder")}
          onChange={(event) => setNote(event.target.value)}
        />
      </div>
      <div className="approval-actions">
        <button
          type="button"
          className="btn btn-sm btn-primary"
          disabled={decide.isPending}
          onClick={() => decide.mutate("approve")}
        >
          <CheckCircle2 size={14} aria-hidden="true" />
          {t("agentPage.detail.approve")}
        </button>
        <button
          type="button"
          className="btn btn-sm btn-danger-ghost"
          disabled={decide.isPending}
          onClick={() => decide.mutate("deny")}
        >
          <XCircle size={14} aria-hidden="true" />
          {t("agentPage.detail.deny")}
        </button>
        {decide.isPending && <span className="working">{t("agentPage.detail.decisionWorking")}</span>}
      </div>
      {decisionError && (
        <div className="form-error" role="alert">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>{decisionError}</span>
        </div>
      )}
    </div>
  );
}

export function AgentPage() {
  const { t } = useTranslation();
  const { language } = useLanguage();
  const { notify } = useToast();
  const queryClient = useQueryClient();

  // LLM profile form
  const [showProfileForm, setShowProfileForm] = useState(false);
  const [profileName, setProfileName] = useState("");
  const [profileProvider, setProfileProvider] = useState("mock");
  const [profileModel, setProfileModel] = useState("mock-planner");
  const [profileBaseUrl, setProfileBaseUrl] = useState("");
  const [profileApiKey, setProfileApiKey] = useState("");
  const [profilePriority, setProfilePriority] = useState("100");
  const [profileError, setProfileError] = useState<string | null>(null);

  // New agent run form
  const [engagementId, setEngagementId] = useState("");
  const [plannerProfile, setPlannerProfile] = useState("");
  const [reporterProfile, setReporterProfile] = useState("");
  const [goal, setGoal] = useState("");
  const [maxSteps, setMaxSteps] = useState("8");
  const [maxToolCalls, setMaxToolCalls] = useState("8");
  const [maxTokens, setMaxTokens] = useState("12000");
  const [maxCost, setMaxCost] = useState("1");
  const [maxWall, setMaxWall] = useState("600");
  const [runError, setRunError] = useState<string | null>(null);

  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);

  const profiles = useQuery({ queryKey: ["llm-profiles"], queryFn: llmApi.list });
  const engagements = useQuery({ queryKey: ["engagements"], queryFn: engagementsApi.list });
  const runs = useQuery({
    queryKey: ["agent-runs"],
    queryFn: () => agentApi.list({ limit: 50 }),
    refetchInterval: (query) =>
      query.state.data?.items.some((item) => isActiveRun(item.status)) ? 1500 : false,
  });
  const detail = useQuery({
    queryKey: ["agent-run", selectedRunId],
    queryFn: () => agentApi.get(selectedRunId as string),
    enabled: Boolean(selectedRunId),
    refetchInterval: (query) => (isActiveRun(query.state.data?.status) ? 1000 : false),
  });

  const profileItems = useMemo(() => profiles.data?.items ?? [], [profiles.data]);
  const enabledProfiles = useMemo(
    () => profileItems.filter((item) => item.enabled),
    [profileItems],
  );
  const engagementItems = useMemo(() => engagements.data?.items ?? [], [engagements.data]);
  const activeEngagements = useMemo(
    () => engagementItems.filter((item) => item.status === "active"),
    [engagementItems],
  );
  const runItems = useMemo(() => runs.data?.items ?? [], [runs.data]);

  useEffect(() => {
    if (!plannerProfile || !enabledProfiles.some((item) => item.name === plannerProfile)) {
      setPlannerProfile(enabledProfiles[0]?.name ?? "");
    }
    if (reporterProfile && !enabledProfiles.some((item) => item.name === reporterProfile)) {
      setReporterProfile("");
    }
  }, [enabledProfiles, plannerProfile, reporterProfile]);

  useEffect(() => {
    if (!selectedRunId && runItems.length > 0) {
      setSelectedRunId(runItems[0].id);
    }
  }, [runItems, selectedRunId]);

  const createProfile = useMutation({
    mutationFn: () =>
      llmApi.create({
        name: profileName.trim(),
        provider: profileProvider,
        model: profileModel.trim(),
        priority: Number(profilePriority) || 100,
        ...(profileBaseUrl.trim() ? { base_url: profileBaseUrl.trim() } : {}),
        ...(profileApiKey.trim() ? { api_key: profileApiKey.trim() } : {}),
      }),
    onSuccess: async () => {
      setProfileError(null);
      setShowProfileForm(false);
      setProfileName("");
      setProfileProvider("mock");
      setProfileModel("mock-planner");
      setProfileBaseUrl("");
      setProfileApiKey("");
      setProfilePriority("100");
      notify("success", t("agentPage.profiles.saved"));
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["llm-profiles"] }),
        queryClient.invalidateQueries({ queryKey: ["audit"] }),
      ]);
    },
    onError: (error) => setProfileError(errorText(error, t, "agentPage.profiles.error")),
  });

  const toggleProfile = useMutation({
    mutationFn: (profile: LLMProfile) =>
      llmApi.update(profile.id, { enabled: !profile.enabled }),
    onSuccess: async (updated) => {
      notify(
        "success",
        t(updated.enabled ? "agentPage.profiles.enabledToast" : "agentPage.profiles.disabledToast", {
          name: updated.name,
        }),
      );
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["llm-profiles"] }),
        queryClient.invalidateQueries({ queryKey: ["audit"] }),
      ]);
    },
    onError: (error) => notify("error", errorText(error, t, "agentPage.profiles.error")),
  });

  const removeProfile = useMutation({
    mutationFn: (profile: LLMProfile) => llmApi.remove(profile.id),
    onSuccess: async () => {
      notify("success", t("agentPage.profiles.removed"));
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["llm-profiles"] }),
        queryClient.invalidateQueries({ queryKey: ["audit"] }),
      ]);
    },
    onError: (error) => notify("error", errorText(error, t, "agentPage.profiles.error")),
  });

  const createRun = useMutation({
    mutationFn: () =>
      agentApi.create({
        engagement_id: engagementId,
        goal: goal.trim(),
        planner_profile: plannerProfile,
        ...(reporterProfile ? { reporter_profile: reporterProfile } : {}),
        budget: {
          max_steps: Number(maxSteps),
          max_tool_calls: Number(maxToolCalls),
          max_tokens: Number(maxTokens),
          max_cost_usd: Number(maxCost),
          max_wall_seconds: Number(maxWall),
        },
      }),
    onSuccess: async (created) => {
      setRunError(null);
      setGoal("");
      notify("success", t("agentPage.form.started"));
      queryClient.setQueryData<AgentRunDetail>(["agent-run", created.id], created);
      setSelectedRunId(created.id);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["agent-runs"] }),
        queryClient.invalidateQueries({ queryKey: ["audit"] }),
      ]);
    },
    onError: (error) => setRunError(errorText(error, t, "agentPage.form.error")),
  });

  const cancelRun = useMutation({
    mutationFn: (id: string) => agentApi.cancel(id),
    onSuccess: async (updated) => {
      notify("success", t("agentPage.detail.cancelRequested"));
      queryClient.setQueryData<AgentRunDetail>(["agent-run", updated.id], updated);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["agent-runs"] }),
        queryClient.invalidateQueries({ queryKey: ["agent-run", updated.id] }),
        queryClient.invalidateQueries({ queryKey: ["audit"] }),
      ]);
    },
    onError: (error) => notify("error", errorText(error, t, "agentPage.error.cancel")),
  });

  const submitProfile = () => {
    setProfileError(null);
    if (!profileName.trim() || !profileModel.trim()) {
      setProfileError(t("agentPage.profiles.errorRequired"));
      return;
    }
    createProfile.mutate();
  };

  const submitRun = () => {
    setRunError(null);
    if (!engagementId) {
      setRunError(t("agentPage.form.needEngagement"));
      return;
    }
    if (enabledProfiles.length === 0) {
      setRunError(t("agentPage.form.needProfiles"));
      return;
    }
    if (!goal.trim()) {
      setRunError(t("agentPage.form.needGoal"));
      return;
    }
    createRun.mutate();
  };

  const confirmRemove = (profile: LLMProfile) => {
    if (window.confirm(t("agentPage.profiles.confirmRemove", { name: profile.name }))) {
      removeProfile.mutate(profile);
    }
  };

  const confirmCancel = (runId: string) => {
    if (window.confirm(t("agentPage.confirm.cancel"))) {
      cancelRun.mutate(runId);
    }
  };

  const run = detail.data ?? null;
  const runIsActive = isActiveRun(run?.status);
  const pendingApprovals = (run?.approvals ?? []).filter((item) => item.status === "pending");
  const usage = run?.usage;
  const budget = run?.budget;

  return (
    <>
      <PageHeader
        title={t("agentPage.title")}
        subtitle={t("agentPage.subtitle")}
        actions={
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => {
              void profiles.refetch();
              void runs.refetch();
              if (selectedRunId) {
                void detail.refetch();
              }
            }}
            disabled={runs.isFetching}
            aria-label={t("common.refresh")}
          >
            <RefreshCw size={15} aria-hidden="true" className={runs.isFetching ? "spin" : ""} />
            {t("common.refresh")}
          </button>
        }
      />

      <div className="agent-columns">
        <section className="panel" aria-label={t("agentPage.profiles.title")}>
          <div className="panel-head">
            <h2>
              <KeyRound size={17} aria-hidden="true" />
              {t("agentPage.profiles.title")}
            </h2>
            <button
              type="button"
              className="btn btn-sm btn-secondary"
              onClick={() => setShowProfileForm((open) => !open)}
              aria-expanded={showProfileForm}
            >
              <Plus size={14} aria-hidden="true" />
              {showProfileForm ? t("agentPage.profiles.cancel") : t("agentPage.profiles.add")}
            </button>
          </div>
          <p className="hint profile-hint">{t("agentPage.profiles.subtitle")}</p>

          {profiles.isError && (
            <div className="note note-error" role="alert">
              <AlertTriangle size={16} aria-hidden="true" />
              <span>{errorText(profiles.error, t, "agentPage.profiles.loadError")}</span>
            </div>
          )}

          {showProfileForm && (
            <div className="profile-form">
              <div className="field-grid two">
                <div className="field">
                  <label htmlFor="profile-name">{t("agentPage.profiles.name")}</label>
                  <input
                    id="profile-name"
                    type="text"
                    value={profileName}
                    placeholder={t("agentPage.profiles.namePlaceholder")}
                    onChange={(event) => setProfileName(event.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="profile-provider">{t("agentPage.profiles.provider")}</label>
                  <select
                    id="profile-provider"
                    value={profileProvider}
                    onChange={(event) => {
                      const next = event.target.value;
                      setProfileProvider(next);
                      if (next === "mock" && !profileModel.trim()) {
                        setProfileModel("mock-planner");
                      }
                    }}
                  >
                    {PROVIDERS.map((provider) => (
                      <option key={provider} value={provider}>
                        {t(`agentPage.providers.${provider}`)}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="field">
                  <label htmlFor="profile-model">{t("agentPage.profiles.model")}</label>
                  <input
                    id="profile-model"
                    type="text"
                    value={profileModel}
                    placeholder={t("agentPage.profiles.modelPlaceholder")}
                    onChange={(event) => setProfileModel(event.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="profile-priority">{t("agentPage.profiles.priority")}</label>
                  <input
                    id="profile-priority"
                    type="number"
                    min={0}
                    max={10000}
                    value={profilePriority}
                    onChange={(event) => setProfilePriority(event.target.value)}
                  />
                </div>
              </div>
              {profileProvider !== "mock" && (
                <div className="field-grid two">
                  <div className="field">
                    <label htmlFor="profile-base-url">{t("agentPage.profiles.baseUrl")}</label>
                    <input
                      id="profile-base-url"
                      type="text"
                      value={profileBaseUrl}
                      placeholder={t("agentPage.profiles.baseUrlPlaceholder")}
                      onChange={(event) => setProfileBaseUrl(event.target.value)}
                    />
                  </div>
                  {profileProvider !== "ollama" && (
                    <div className="field">
                      <label htmlFor="profile-api-key">{t("agentPage.profiles.apiKey")}</label>
                      <input
                        id="profile-api-key"
                        type="password"
                        autoComplete="off"
                        value={profileApiKey}
                        placeholder={t("agentPage.profiles.apiKeyPlaceholder")}
                        onChange={(event) => setProfileApiKey(event.target.value)}
                      />
                    </div>
                  )}
                </div>
              )}
              <span className="hint">{t("agentPage.profiles.mockHint")}</span>
              {profileError && (
                <div className="form-error" role="alert">
                  <AlertTriangle size={15} aria-hidden="true" />
                  <span>{profileError}</span>
                </div>
              )}
              <div className="form-actions">
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={createProfile.isPending}
                  onClick={submitProfile}
                >
                  {createProfile.isPending ? t("agentPage.profiles.saving") : t("agentPage.profiles.save")}
                </button>
              </div>
            </div>
          )}

          {profiles.isLoading && (
            <div className="empty-inline" aria-busy="true">
              <p>{t("common.loading")}</p>
            </div>
          )}
          {profiles.isSuccess && profileItems.length === 0 && !showProfileForm && (
            <div className="empty-inline">
              <p>{t("agentPage.profiles.empty")}</p>
            </div>
          )}
          {profileItems.length > 0 && (
            <ul className="profile-list">
              {profileItems.map((profile) => (
                <li className={`profile-row${profile.enabled ? "" : " disabled"}`} key={profile.id}>
                  <div className="profile-main">
                    <div className="profile-name-row">
                      <strong>{profile.name}</strong>
                      <span className="badge-soft">{t(`agentPage.providers.${profile.provider}`, { defaultValue: profile.provider })}</span>
                      <span className={`status-badge ${profile.enabled ? "astatus-ok" : "astatus-muted"}`}>
                        {profile.enabled ? t("agentPage.profiles.enabled") : t("agentPage.profiles.disabled")}
                      </span>
                    </div>
                    <span className="detail-sub">
                      {profile.model} · {t("agentPage.profiles.priority")}: {profile.priority}
                      {profile.base_url ? ` · ${profile.base_url}` : ""}
                    </span>
                    <span className="detail-sub">
                      {profile.has_api_key
                        ? `${t("agentPage.profiles.keySet")} (${profile.api_key_hint ?? "…"})`
                        : t("agentPage.profiles.keyMissing")}
                    </span>
                  </div>
                  <div className="profile-actions">
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      disabled={toggleProfile.isPending}
                      onClick={() => toggleProfile.mutate(profile)}
                    >
                      {profile.enabled ? t("agentPage.profiles.disable") : t("agentPage.profiles.enable")}
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-danger-ghost"
                      disabled={removeProfile.isPending}
                      onClick={() => confirmRemove(profile)}
                      aria-label={t("agentPage.profiles.removeTitle", { name: profile.name })}
                    >
                      <Trash2 size={14} aria-hidden="true" />
                    </button>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="panel" aria-label={t("agentPage.form.title")}>
          <div className="panel-head">
            <h2>
              <Bot size={17} aria-hidden="true" />
              {t("agentPage.form.title")}
            </h2>
            <span className="panel-sub">{t("agentPage.form.subtitle")}</span>
          </div>
          {profiles.isSuccess && enabledProfiles.length === 0 && (
            <div className="note" role="status">
              <AlertTriangle size={16} aria-hidden="true" />
              <span>{t("agentPage.form.needProfiles")}</span>
            </div>
          )}
          <div className="agent-form">
            <div className="field-grid two">
              <div className="field">
                <label htmlFor="agent-engagement">{t("agentPage.form.engagement")}</label>
                <select
                  id="agent-engagement"
                  value={engagementId}
                  onChange={(event) => setEngagementId(event.target.value)}
                >
                  <option value="">{t("agentPage.form.engagementPlaceholder")}</option>
                  {engagementItems.map((item) => (
                    <option key={item.id} value={item.id} disabled={item.status !== "active"}>
                      {item.name} · {t(`status.${item.status}`)}
                    </option>
                  ))}
                </select>
                {engagements.isSuccess && activeEngagements.length === 0 && (
                  <span className="hint">{t("agentPage.form.noActive")}</span>
                )}
              </div>
              <div className="field">
                <label htmlFor="agent-planner">{t("agentPage.form.planner")}</label>
                <select
                  id="agent-planner"
                  value={plannerProfile}
                  onChange={(event) => setPlannerProfile(event.target.value)}
                  disabled={enabledProfiles.length === 0}
                >
                  {enabledProfiles.length === 0 && <option value="">{t("agentPage.form.noProfilesOption")}</option>}
                  {enabledProfiles.map((profile) => (
                    <option key={profile.id} value={profile.name}>
                      {profile.name} ({profile.provider} / {profile.model})
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label htmlFor="agent-reporter">{t("agentPage.form.reporter")}</label>
                <select
                  id="agent-reporter"
                  value={reporterProfile}
                  onChange={(event) => setReporterProfile(event.target.value)}
                  disabled={enabledProfiles.length === 0}
                >
                  <option value="">{t("agentPage.form.sameAsPlanner")}</option>
                  {enabledProfiles.map((profile) => (
                    <option key={profile.id} value={profile.name}>
                      {profile.name} ({profile.provider} / {profile.model})
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <span className="field-label">{t("agentPage.form.pathLabel")}</span>
                <div className="agent-path">
                  <span>1 · {t("agentPage.form.pathPlan")}</span>
                  <span>2 · {t("agentPage.form.pathPolicy")}</span>
                  <span>3 · {t("agentPage.form.pathRun")}</span>
                  <span>4 · {t("agentPage.form.pathReport")}</span>
                </div>
              </div>
            </div>
            <div className="field">
              <label htmlFor="agent-goal">{t("agentPage.form.goal")}</label>
              <textarea
                id="agent-goal"
                rows={3}
                value={goal}
                placeholder={t("agentPage.form.goalPlaceholder")}
                onChange={(event) => setGoal(event.target.value)}
              />
              <span className="hint">{t("agentPage.form.goalHint")}</span>
            </div>
            <div className="field">
              <span className="field-label">{t("agentPage.form.budgetTitle")}</span>
              <div className="budget-grid">
                <div className="field">
                  <label htmlFor="budget-steps">{t("agentPage.form.maxSteps")}</label>
                  <input id="budget-steps" type="number" min={1} max={20} value={maxSteps} onChange={(event) => setMaxSteps(event.target.value)} />
                </div>
                <div className="field">
                  <label htmlFor="budget-tools">{t("agentPage.form.maxToolCalls")}</label>
                  <input id="budget-tools" type="number" min={1} max={50} value={maxToolCalls} onChange={(event) => setMaxToolCalls(event.target.value)} />
                </div>
                <div className="field">
                  <label htmlFor="budget-tokens">{t("agentPage.form.maxTokens")}</label>
                  <input id="budget-tokens" type="number" min={100} step={100} value={maxTokens} onChange={(event) => setMaxTokens(event.target.value)} />
                </div>
                <div className="field">
                  <label htmlFor="budget-cost">{t("agentPage.form.maxCost")}</label>
                  <input id="budget-cost" type="number" min={0} step={0.1} value={maxCost} onChange={(event) => setMaxCost(event.target.value)} />
                </div>
                <div className="field">
                  <label htmlFor="budget-wall">{t("agentPage.form.maxWall")}</label>
                  <input id="budget-wall" type="number" min={5} max={7200} value={maxWall} onChange={(event) => setMaxWall(event.target.value)} />
                </div>
              </div>
            </div>
            {runError && (
              <div className="form-error" role="alert">
                <AlertTriangle size={15} aria-hidden="true" />
                <span>{runError}</span>
              </div>
            )}
            <div className="form-actions">
              <button
                type="button"
                className="btn btn-primary"
                onClick={submitRun}
                disabled={createRun.isPending || enabledProfiles.length === 0}
              >
                <Play size={15} aria-hidden="true" />
                {createRun.isPending ? t("agentPage.form.starting") : t("agentPage.form.start")}
              </button>
            </div>
          </div>
        </section>
      </div>

      <div className="runs-columns">
        <section className="panel runs-list-panel" aria-label={t("agentPage.list.title")}>
          <div className="panel-head">
            <h2>{t("agentPage.list.title")}</h2>
            {runs.data && <span className="panel-sub">{t("agentPage.list.total", { count: runs.data.total })}</span>}
          </div>
          {runs.isError && (
            <div className="note note-error" role="alert">
              <AlertTriangle size={16} aria-hidden="true" />
              <span>{errorText(runs.error, t, "agentPage.error.load")}</span>
            </div>
          )}
          {runs.isLoading && (
            <div className="empty-inline" aria-busy="true">
              <p>{t("common.loading")}</p>
            </div>
          )}
          {runs.isSuccess && runItems.length === 0 && (
            <div className="empty-inline">
              <h3>{t("agentPage.list.empty")}</h3>
              <p>{t("agentPage.list.emptyText")}</p>
            </div>
          )}
          {runItems.length > 0 && (
            <ul className="run-list">
              {runItems.map((item) => {
                const active = item.id === selectedRunId;
                return (
                  <li key={item.id}>
                    <button
                      type="button"
                      className={`run-row${active ? " active" : ""}`}
                      aria-pressed={active}
                      aria-label={t("agentPage.list.select", { goal: item.goal.slice(0, 60) })}
                      onClick={() => setSelectedRunId(item.id)}
                    >
                      <span className="run-row-head">
                        <span className={`status-badge ${agentStatusClass(item.status)}`}>
                          <span className="status-dot" aria-hidden="true" />
                          {t(`agentPage.status.${item.status}`)}
                        </span>
                        <span className="run-row-id">#{item.id.slice(0, 8)}</span>
                        <span className="run-row-time">{formatDateTime(item.created_at, language)}</span>
                      </span>
                      <span className="agent-row-goal">{item.goal}</span>
                      <span className="run-row-counts">
                        {t("agentPage.list.steps", {
                          done: item.usage.steps_executed ?? 0,
                          total: item.usage.steps_total ?? 0,
                        })}
                        {" · "}
                        {t("agentPage.list.tokens", { tokens: item.usage.total_tokens ?? 0 })}
                        {" · "}
                        {item.planner_profile ?? "—"}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        <section className="panel run-detail-panel" aria-label={t("agentPage.detail.title")}>
          <div className="panel-head">
            <h2>
              <Bot size={17} aria-hidden="true" />
              {t("agentPage.detail.title")}
            </h2>
            {run && (
              <button
                type="button"
                className="btn btn-sm btn-danger-ghost"
                disabled={!runIsActive || cancelRun.isPending}
                onClick={() => confirmCancel(run.id)}
              >
                <Square size={13} aria-hidden="true" />
                {cancelRun.isPending ? t("agentPage.detail.cancelling") : t("agentPage.detail.cancel")}
              </button>
            )}
          </div>
          {!selectedRunId && (
            <div className="empty-inline">
              <p>{t("agentPage.detail.empty")}</p>
            </div>
          )}
          {selectedRunId && detail.isLoading && (
            <div className="empty-inline" aria-busy="true">
              <p>{t("common.loading")}</p>
            </div>
          )}
          {selectedRunId && detail.isError && (
            <div className="note note-error" role="alert">
              <AlertTriangle size={16} aria-hidden="true" />
              <span>{errorText(detail.error, t, "agentPage.error.loadDetail")}</span>
            </div>
          )}

          {run && usage && budget && (
            <>
              <div className="run-head">
                <span className={`status-badge ${agentStatusClass(run.status)}`}>
                  <span className="status-dot" aria-hidden="true" />
                  {t(`agentPage.status.${run.status}`)}
                </span>
                <span className="run-detail-id">#{run.id.slice(0, 8)}</span>
                {run.cancel_requested && runIsActive && (
                  <span className="detail-sub">{t("agentPage.detail.cancelRequested")}</span>
                )}
              </div>
              <p className="agent-goal">{run.goal}</p>
              <div className="run-meta">
                <span>
                  {t("agentPage.detail.planner")}: {run.planner_profile ?? "—"}
                </span>
                <span>
                  {t("agentPage.detail.reporter")}: {run.reporter_profile ?? "—"}
                </span>
                <span>
                  {t("agentPage.detail.createdBy")}: {run.created_by || "—"} ·{" "}
                  {formatDateTime(run.created_at, language)}
                </span>
              </div>
              {run.error && (
                <div className="note note-error" role="alert">
                  <AlertTriangle size={16} aria-hidden="true" />
                  <span>{run.error}</span>
                </div>
              )}

              <h4 className="run-section-title">{t("agentPage.detail.usage")}</h4>
              <dl className="agent-stats">
                <div>
                  <dt>{t("agentPage.detail.tokens")}</dt>
                  <dd>
                    {usage.total_tokens} / {budget.max_tokens}
                  </dd>
                </div>
                <div>
                  <dt>{t("agentPage.detail.cost")}</dt>
                  <dd>
                    ${Number(usage.cost_usd).toFixed(4)} / ${budget.max_cost_usd}
                  </dd>
                </div>
                <div>
                  <dt>{t("agentPage.detail.toolCalls")}</dt>
                  <dd>
                    {usage.tool_calls} / {budget.max_tool_calls}
                  </dd>
                </div>
                <div>
                  <dt>{t("agentPage.detail.llmCalls")}</dt>
                  <dd>{usage.llm_calls}</dd>
                </div>
                <div>
                  <dt>{t("agentPage.detail.wall")}</dt>
                  <dd>
                    {formatSeconds(usage.elapsed_ms)} / {budget.max_wall_seconds} s
                  </dd>
                </div>
                <div>
                  <dt>{t("agentPage.detail.steps")}</dt>
                  <dd>
                    {t("agentPage.detail.stepsSummary", {
                      done: usage.steps_executed,
                      failed: usage.steps_failed,
                      denied: usage.steps_denied,
                    })}
                  </dd>
                </div>
              </dl>

              {pendingApprovals.length > 0 && (
                <div className="approval-list">
                  <h4 className="run-section-title">{t("agentPage.detail.approvalsTitle")}</h4>
                  {pendingApprovals.map((approval) => (
                    <ApprovalCard key={approval.id} approval={approval} runId={run.id} />
                  ))}
                </div>
              )}

              <h4 className="run-section-title">{t("agentPage.detail.stepsTitle")}</h4>
              {run.steps.length === 0 ? (
                <p className="hint">{t("agentPage.detail.noSteps")}</p>
              ) : (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>{t("agentPage.detail.table.index")}</th>
                        <th>{t("agentPage.detail.table.tool")}</th>
                        <th>{t("agentPage.detail.table.target")}</th>
                        <th>{t("agentPage.detail.table.decision")}</th>
                        <th>{t("agentPage.detail.table.status")}</th>
                        <th>{t("agentPage.detail.table.run")}</th>
                        <th>{t("agentPage.detail.table.error")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {run.steps.map((step) => (
                        <tr key={step.id}>
                          <td className="mono-cell">{step.position + 1}</td>
                          <td>{step.tool}</td>
                          <td className="mono-cell target-cell">{step.target}</td>
                          <td>
                            <div className="decision-cell">
                              <VerdictBadge verdict={verdictOf(step.decision_verdict)} />
                              <span className="detail-sub mono-line">{step.decision_rule}</span>
                              {step.approval_required && (
                                <span className="badge-soft">{t("agentPage.detail.approvalRequired")}</span>
                              )}
                            </div>
                          </td>
                          <td>
                            <span className={`status-badge ${stepStatusClass(step.status)}`}>
                              {t(`agentPage.stepStatus.${step.status}`)}
                            </span>
                          </td>
                          <td className="mono-cell">{step.run_id ? `#${step.run_id.slice(0, 8)}` : "—"}</td>
                          <td className="step-error-cell">{step.error ?? "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              <h4 className="run-section-title">{t("agentPage.detail.resultTitle")}</h4>
              {run.result && run.result.summary ? (
                <div className="agent-result">
                  <p className="pre-line" data-testid="agent-result-summary">
                    {run.result.summary}
                  </p>
                  <span className="detail-sub">
                    {t("agentPage.detail.resultMeta", {
                      profile: run.result.reporter_profile ?? "—",
                      model: run.result.reporter_model ?? "—",
                    })}
                  </span>
                </div>
              ) : (
                <p className="hint">{t("agentPage.detail.noResult")}</p>
              )}

              <h4 className="run-section-title">{t("agentPage.detail.timelineTitle")}</h4>
              <ol className="timeline-list">
                {run.events.map((event) => (
                  <li key={event.id} className="timeline-item">
                    <span className="mono-cell timeline-time">{formatDateTime(event.ts, language)}</span>
                    <span className="badge-soft">{t(`agentPage.eventKind.${event.kind}`, { defaultValue: event.kind })}</span>
                    <span className="timeline-message">{event.message}</span>
                  </li>
                ))}
              </ol>
            </>
          )}
        </section>
      </div>
    </>
  );
}
