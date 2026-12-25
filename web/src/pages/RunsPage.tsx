import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  Ban,
  Bug,
  Play,
  Radar,
  RefreshCw,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import { useToast } from "../components/Toast";
import { PageHeader, StatusBadge } from "../components/ui";
import { engagementsApi, runsApi, toolsApi } from "../lib/endpoints";
import { errorText } from "../lib/errors";
import { formatDateTime, parseList } from "../lib/format";
import { useLanguage } from "../lib/hooks";
import type {
  EgressDecision,
  Run,
  RunCounts,
  RunDetail,
  RunStatus,
  TaskOutput,
} from "../lib/types";

type EgressFilter = "all" | "allow" | "deny";

function isActiveRun(status: RunStatus | undefined): boolean {
  return status === "queued" || status === "running";
}

function durationText(ms: number | undefined): string {
  if (ms === undefined || ms === null) {
    return "—";
  }
  if (ms < 1000) {
    return `${ms} ms`;
  }
  return `${(ms / 1000).toFixed(1)} s`;
}

function runCounts(run: Run | RunDetail): Required<Pick<RunCounts, "tasks_total" | "tasks_done" | "egress_allowed" | "egress_denied">> {
  const summary = run.summary ?? {};
  return {
    tasks_total: summary.tasks_total ?? 0,
    tasks_done: summary.tasks_done ?? 0,
    egress_allowed: summary.egress_allowed ?? 0,
    egress_denied: summary.egress_denied ?? 0,
  };
}

function targetLabel(row: EgressDecision): string {
  if (!row.host) {
    return "—";
  }
  const port = row.port ? `:${row.port}` : "";
  const path = row.path && row.path !== "/" ? row.path : "";
  return `${row.host}${port}${path}`;
}

function TaskOutputPanel({ output }: { output: TaskOutput }) {
  const { t } = useTranslation();
  const parsed = output.summary.result ?? output.summary;
  return (
    <div className="task-output" data-testid="task-output">
      <div className="output-grid">
        <div>
          <h4>{t("runsPage.output.stdout")}</h4>
          <pre className="output-pre">{output.stdout || t("runsPage.output.empty")}</pre>
        </div>
        <div>
          <h4>{t("runsPage.output.stderr")}</h4>
          <pre className="output-pre">{output.stderr || t("runsPage.output.empty")}</pre>
        </div>
      </div>
      <h4>{t("runsPage.output.parsed")}</h4>
      <pre className="output-pre">{JSON.stringify(parsed, null, 2)}</pre>
    </div>
  );
}

export function RunsPage({
  initialEngagementId = null,
  onOpenFindings,
}: {
  initialEngagementId?: string | null;
  onOpenFindings?: (engagementId: string) => void;
}) {
  const { t } = useTranslation();
  const { language } = useLanguage();
  const { notify } = useToast();
  const queryClient = useQueryClient();

  const [engagementId, setEngagementId] = useState<string>(initialEngagementId ?? "");
  const [selectedTools, setSelectedTools] = useState<string[]>([]);
  const [selectionTouched, setSelectionTouched] = useState(false);
  const [targetsText, setTargetsText] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [openTaskId, setOpenTaskId] = useState<string | null>(null);
  const [egressFilter, setEgressFilter] = useState<EgressFilter>("all");

  const engagements = useQuery({ queryKey: ["engagements"], queryFn: engagementsApi.list });
  const catalog = useQuery({ queryKey: ["tools"], queryFn: toolsApi.list });

  const runs = useQuery({
    queryKey: ["runs", engagementId],
    queryFn: () => runsApi.list({ engagement_id: engagementId || undefined, limit: 50 }),
    refetchInterval: (query) =>
      query.state.data?.items.some((item) => isActiveRun(item.status)) ? 1500 : false,
  });

  const detail = useQuery({
    queryKey: ["run", selectedRunId],
    queryFn: () => runsApi.get(selectedRunId as string),
    enabled: Boolean(selectedRunId),
    refetchInterval: (query) => (isActiveRun(query.state.data?.status) ? 1000 : false),
  });

  const egress = useQuery({
    queryKey: ["run-egress", selectedRunId, egressFilter],
    queryFn: () => runsApi.egress(selectedRunId as string, egressFilter),
    enabled: Boolean(selectedRunId),
    refetchInterval: () => (isActiveRun(detail.data?.status) ? 2000 : false),
  });

  const output = useQuery({
    queryKey: ["task-output", selectedRunId, openTaskId],
    queryFn: () => runsApi.taskOutput(selectedRunId as string, openTaskId as string),
    enabled: Boolean(selectedRunId && openTaskId),
    retry: false,
    staleTime: 0,
    gcTime: 0,
  });

  const engagementItems = useMemo(() => engagements.data?.items ?? [], [engagements.data]);
  const activeEngagements = useMemo(
    () => engagementItems.filter((item) => item.status === "active"),
    [engagementItems],
  );
  const selectedEngagement = useMemo(
    () => engagementItems.find((item) => item.id === engagementId) ?? null,
    [engagementItems, engagementId],
  );
  const toolItems = useMemo(() => catalog.data?.items ?? [], [catalog.data]);
  const allowedTools = useMemo(
    () => new Set(selectedEngagement?.allowed_tools ?? []),
    [selectedEngagement],
  );
  const runItems = useMemo(() => runs.data?.items ?? [], [runs.data]);
  const targets = useMemo(() => parseList(targetsText), [targetsText]);

  // Reset run-scoped state whenever the engagement changes and pre-select the tools that are
  // enabled in the engagement (intersected with the sandbox tool catalog once it is loaded).
  useEffect(() => {
    setSelectedRunId(null);
    setOpenTaskId(null);
    setEgressFilter("all");
    setFormError(null);
    setSelectionTouched(false);
  }, [engagementId]);

  useEffect(() => {
    if (!selectionTouched) {
      setSelectedTools(toolItems.filter((item) => allowedTools.has(item.name)).map((item) => item.name));
    }
  }, [toolItems, allowedTools, selectionTouched]);

  // Auto-select the newest run once the list arrives.
  useEffect(() => {
    if (!selectedRunId && runItems.length > 0) {
      setSelectedRunId(runItems[0].id);
    }
  }, [runItems, selectedRunId]);

  const createRun = useMutation({
    mutationFn: () =>
      runsApi.create({
        engagement_id: engagementId,
        tools: selectedTools,
        targets: parseList(targetsText),
      }),
    onSuccess: async (created) => {
      notify("success", t("runsPage.toast.started"));
      queryClient.setQueryData<RunDetail>(["run", created.id], created);
      setSelectedRunId(created.id);
      setOpenTaskId(null);
      setFormError(null);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["runs"] }),
        queryClient.invalidateQueries({ queryKey: ["audit"] }),
        queryClient.invalidateQueries({ queryKey: ["dashboard"] }),
      ]);
    },
    onError: (error) => setFormError(errorText(error, t, "runsPage.form.error")),
  });

  const cancelRun = useMutation({
    mutationFn: (id: string) => runsApi.cancel(id),
    onSuccess: async (updated) => {
      notify("success", t("runsPage.toast.cancelled"));
      queryClient.setQueryData<RunDetail>(["run", updated.id], updated);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["runs"] }),
        queryClient.invalidateQueries({ queryKey: ["run", updated.id] }),
        queryClient.invalidateQueries({ queryKey: ["run-egress", updated.id] }),
        queryClient.invalidateQueries({ queryKey: ["audit"] }),
      ]);
    },
    onError: (error) => notify("error", errorText(error, t, "runsPage.error.cancel")),
  });

  const toggleTool = (name: string) => {
    setSelectionTouched(true);
    setSelectedTools((current) =>
      current.includes(name) ? current.filter((item) => item !== name) : [...current, name],
    );
  };

  const submitRun = () => {
    setFormError(null);
    if (!selectedEngagement || selectedEngagement.status !== "active") {
      setFormError(t("runsPage.form.engagementRequired"));
      return;
    }
    if (selectedTools.length === 0) {
      setFormError(t("runsPage.form.toolsRequired"));
      return;
    }
    if (targets.length === 0) {
      setFormError(t("runsPage.form.targetsRequired"));
      return;
    }
    createRun.mutate();
  };

  const confirmCancel = (runId: string) => {
    if (!window.confirm(t("runsPage.confirm.cancel"))) {
      return;
    }
    cancelRun.mutate(runId);
  };

  const run = detail.data ?? null;
  const runIsActive = isActiveRun(run?.status);
  const egressData = egress.data;
  const summary = run ? runCounts(run) : null;

  return (
    <>
      <PageHeader
        title={t("runsPage.title")}
        subtitle={t("runsPage.subtitle")}
        actions={
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => {
              void runs.refetch();
              if (selectedRunId) {
                void detail.refetch();
                void egress.refetch();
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

      <section className="panel form-panel" aria-label={t("runsPage.newRun")}>
        <div className="panel-head">
          <h2>
            <Radar size={17} aria-hidden="true" />
            {t("runsPage.newRun")}
          </h2>
          <span className="panel-sub">{t("runsPage.form.subtitle")}</span>
        </div>

        {engagements.isSuccess && activeEngagements.length === 0 && (
          <div className="note" role="status">
            <AlertTriangle size={16} aria-hidden="true" />
            <span>
              <strong>{t("runsPage.form.noActive")}</strong> {t("runsPage.form.noActiveHint")}
            </span>
          </div>
        )}

        <div className="run-form">
          <div className="field">
            <label htmlFor="run-engagement">{t("runsPage.form.engagement")}</label>
            <select
              id="run-engagement"
              value={engagementId}
              onChange={(event) => setEngagementId(event.target.value)}
            >
              <option value="">{t("runsPage.form.engagementPlaceholder")}</option>
              {engagementItems.map((item) => (
                <option key={item.id} value={item.id} disabled={item.status !== "active"}>
                  {item.name} · {t(`status.${item.status}`)}
                </option>
              ))}
            </select>
            <span className="hint">{t("runsPage.form.engagementHint")}</span>
          </div>

          {selectedEngagement && (
            <div className="run-scope">
              <span className="detail-label">
                <ShieldCheck size={13} aria-hidden="true" />
                {t("runsPage.form.scope")}
              </span>
              <div className="scope-chips">
                {selectedEngagement.in_scope_domains.map((domain) => (
                  <span className="chip chip-domain" key={`d-${domain}`}>
                    {domain}
                  </span>
                ))}
                {selectedEngagement.in_scope_ips.map((ip) => (
                  <span className="chip chip-ip" key={`i-${ip}`}>
                    {ip}
                  </span>
                ))}
                {selectedEngagement.allowed_ports.map((port) => (
                  <span className="chip chip-port" key={`p-${port}`}>
                    :{port}
                  </span>
                ))}
              </div>
              <span className="detail-sub">
                {t("runsPage.form.rateLimit", { value: selectedEngagement.rate_limit_rps })}
              </span>
            </div>
          )}

          <div className="field run-tools-field">
            <span className="field-label">{t("runsPage.form.tools")}</span>
            {catalog.isLoading && <span className="hint">{t("runsPage.form.toolsLoading")}</span>}
            {catalog.isError && (
              <span className="hint">{errorText(catalog.error, t, "runsPage.form.toolsError")}</span>
            )}
            <div className="tool-grid">
              {toolItems.map((item) => {
                const enabled = Boolean(selectedEngagement) && allowedTools.has(item.name);
                const checked = selectedTools.includes(item.name);
                return (
                  <label
                    key={item.name}
                    className={`tool-option${checked ? " selected" : ""}${enabled ? "" : " disabled"}`}
                    title={enabled ? item.description : t("runsPage.form.toolsDisabledHint")}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={!enabled}
                      onChange={() => toggleTool(item.name)}
                    />
                    <span className="tool-option-body">
                      <span className="tool-option-name">
                        {item.name}
                        <span className="tool-option-class">{t(`class.${item.action_class}`)}</span>
                      </span>
                      <span className="tool-option-title">{item.title}</span>
                    </span>
                  </label>
                );
              })}
            </div>
            {!selectedEngagement && (
              <span className="hint">{t("runsPage.form.toolsNeedEngagement")}</span>
            )}
          </div>

          <div className="field">
            <label htmlFor="run-targets">{t("runsPage.form.targets")}</label>
            <textarea
              id="run-targets"
              rows={3}
              value={targetsText}
              placeholder={t("runsPage.form.targetsPlaceholder")}
              onChange={(event) => setTargetsText(event.target.value)}
            />
            <span className="hint">{t("runsPage.form.targetsHint")}</span>
          </div>

          {formError && (
            <div className="form-error" role="alert">
              <AlertTriangle size={15} aria-hidden="true" />
              <span>{formError}</span>
            </div>
          )}

          <div className="form-actions">
            <button
              type="button"
              className="btn btn-primary"
              onClick={submitRun}
              disabled={createRun.isPending || activeEngagements.length === 0}
            >
              <Play size={15} aria-hidden="true" />
              {createRun.isPending ? t("runsPage.form.submitting") : t("runsPage.form.submit")}
            </button>
          </div>
        </div>
      </section>

      <div className="runs-columns">
        <section className="panel runs-list-panel" aria-label={t("runsPage.list.title")}>
          <div className="panel-head">
            <h2>{t("runsPage.list.title")}</h2>
            {runs.data && <span className="panel-sub">{t("runsPage.list.total", { count: runs.data.total })}</span>}
          </div>

          {runs.isError && (
            <div className="note note-error" role="alert">
              <AlertTriangle size={16} aria-hidden="true" />
              <span>{errorText(runs.error, t, "runsPage.error.load")}</span>
            </div>
          )}
          {runs.isLoading && (
            <div className="empty-inline" aria-busy="true">
              <p>{t("common.loading")}</p>
            </div>
          )}
          {runs.isSuccess && runItems.length === 0 && (
            <div className="empty-inline">
              <h3>{t("runsPage.list.empty")}</h3>
              <p>{t("runsPage.list.emptyText")}</p>
            </div>
          )}
          {runItems.length > 0 && (
            <ul className="run-list">
              {runItems.map((item) => {
                const counts = runCounts(item);
                const active = item.id === selectedRunId;
                return (
                  <li key={item.id}>
                    <button
                      type="button"
                      className={`run-row${active ? " active" : ""}`}
                      aria-pressed={active}
                      aria-label={t("runsPage.list.select", { id: item.id })}
                      onClick={() => {
                        setSelectedRunId(item.id);
                        setOpenTaskId(null);
                        setEgressFilter("all");
                      }}
                    >
                      <span className="run-row-head">
                        <StatusBadge status={item.status} />
                        <span className="run-row-id">#{item.id.slice(0, 8)}</span>
                        <span className="run-row-time">
                          {formatDateTime(item.created_at, language)}
                        </span>
                      </span>
                      <span className="run-row-meta">
                        {item.tools.join(", ")} → {item.targets.join(", ")}
                      </span>
                      <span className="run-row-counts">
                        {t("runsPage.list.tasks", {
                          done: counts.tasks_done,
                          total: counts.tasks_total,
                        })}
                        {" · "}
                        {t("runsPage.list.egress", {
                          allowed: counts.egress_allowed,
                          denied: counts.egress_denied,
                        })}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        <section className="panel run-detail-panel" aria-label={t("runsPage.detail.title")}>
          <div className="panel-head">
            <h2>
              <Terminal size={17} aria-hidden="true" />
              {t("runsPage.detail.title")}
            </h2>
            {run && (
              <button
                type="button"
                className="btn btn-sm btn-danger-ghost"
                onClick={() => confirmCancel(run.id)}
                disabled={!runIsActive || cancelRun.isPending}
              >
                <Ban size={14} aria-hidden="true" />
                {cancelRun.isPending ? t("runsPage.detail.cancelling") : t("runsPage.detail.cancel")}
              </button>
            )}
          </div>

          {!selectedRunId && (
            <div className="empty-inline">
              <p>{t("runsPage.detail.empty")}</p>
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
              <span>{errorText(detail.error, t, "runsPage.error.loadDetail")}</span>
            </div>
          )}

          {run && summary && (
            <>
              <div className="run-head">
                <span className="run-detail-id">{run.id}</span>
                <StatusBadge status={run.status} />
                {run.cancel_requested && runIsActive && (
                  <span className="detail-sub">{t("runsPage.detail.cancelRequested")}</span>
                )}
              </div>
              <div className="run-meta">
                <span>
                  {t("runsPage.detail.tools")}: {run.tools.join(", ")}
                </span>
                <span>
                  {t("runsPage.detail.targets")}: {run.targets.join(", ")}
                </span>
                <span>
                  {t("runsPage.detail.createdBy")}: {run.created_by || "—"} ·{" "}
                  {formatDateTime(run.created_at, language)}
                </span>
              </div>
              {onOpenFindings &&
                ((run.summary.evidence_count ?? 0) > 0 || (run.summary.findings_new ?? 0) > 0) && (
                  <div className="run-links">
                    <button
                      type="button"
                      className="btn btn-sm btn-secondary"
                      onClick={() => onOpenFindings(run.engagement_id)}
                    >
                      <Bug size={14} aria-hidden="true" />
                      {t("runsPage.detail.openFindings")}
                    </button>
                  </div>
                )}

              {run.error && (
                <div className="note note-error" role="alert">
                  <AlertTriangle size={16} aria-hidden="true" />
                  <span>{run.error}</span>
                </div>
              )}

              <dl className="run-stats">
                <div>
                  <dt>{t("runsPage.detail.tasksDone")}</dt>
                  <dd>
                    {summary.tasks_done}/{summary.tasks_total}
                  </dd>
                </div>
                <div>
                  <dt>{t("runsPage.detail.tasksFailed")}</dt>
                  <dd>{run.summary.tasks_failed ?? 0}</dd>
                </div>
                <div>
                  <dt>{t("runsPage.detail.tasksSkipped")}</dt>
                  <dd>{run.summary.tasks_skipped ?? 0}</dd>
                </div>
                <div>
                  <dt>{t("runsPage.detail.egressAllowed")}</dt>
                  <dd>{summary.egress_allowed}</dd>
                </div>
                <div>
                  <dt>{t("runsPage.detail.egressDenied")}</dt>
                  <dd>{summary.egress_denied}</dd>
                </div>
                <div>
                  <dt>{t("runsPage.detail.evidenceCount")}</dt>
                  <dd>{run.summary.evidence_count ?? 0}</dd>
                </div>
                <div>
                  <dt>{t("runsPage.detail.findingsNew")}</dt>
                  <dd>{run.summary.findings_new ?? 0}</dd>
                </div>
                <div>
                  <dt>{t("runsPage.detail.duration")}</dt>
                  <dd>{durationText(run.summary.duration_ms)}</dd>
                </div>
              </dl>

              <h3 className="run-section-title">{t("runsPage.detail.tasksTitle")}</h3>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>{t("runsPage.detail.table.index")}</th>
                      <th>{t("runsPage.detail.table.tool")}</th>
                      <th>{t("runsPage.detail.table.target")}</th>
                      <th>{t("runsPage.detail.table.status")}</th>
                      <th>{t("runsPage.detail.table.exit")}</th>
                      <th>{t("runsPage.detail.table.actions")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {run.tasks.map((task) => (
                      <TaskRow
                        key={task.id}
                        task={task}
                        open={openTaskId === task.id}
                        onToggle={() => setOpenTaskId((current) => (current === task.id ? null : task.id))}
                      />
                    ))}
                  </tbody>
                </table>
              </div>

              {openTaskId && (
                <div className="output-wrap">
                  <h3 className="run-section-title">{t("runsPage.output.title")}</h3>
                  {output.isLoading && <p className="hint">{t("runsPage.output.loading")}</p>}
                  {output.isError && (
                    <div className="note note-error" role="alert">
                      <span>{errorText(output.error, t, "runsPage.output.loadError")}</span>
                    </div>
                  )}
                  {output.data && <TaskOutputPanel output={output.data} />}
                </div>
              )}
            </>
          )}
        </section>
      </div>

      {selectedRunId && (
        <section className="panel egress-panel" aria-label={t("runsPage.egress.title")}>
          <div className="panel-head">
            <h2>{t("runsPage.egress.title")}</h2>
            <span className="panel-sub">{t("runsPage.egress.subtitle")}</span>
          </div>

          <div className="filter-tabs" role="tablist" aria-label={t("runsPage.egress.title")}>
            {(
              [
                ["all", t("runsPage.egress.filterAll"), egressData ? egressData.allowed + egressData.denied : 0],
                ["allow", t("runsPage.egress.filterAllow"), egressData?.allowed ?? 0],
                ["deny", t("runsPage.egress.filterDeny"), egressData?.denied ?? 0],
              ] as Array<[EgressFilter, string, number]>
            ).map(([key, label, count]) => (
              <button
                key={key}
                type="button"
                role="tab"
                aria-selected={egressFilter === key}
                className={`filter-tab${egressFilter === key ? " active" : ""}`}
                onClick={() => setEgressFilter(key)}
              >
                {label}
                <span className="filter-count">{count}</span>
              </button>
            ))}
          </div>

          {egress.isError && (
            <div className="note note-error" role="alert">
              <AlertTriangle size={16} aria-hidden="true" />
              <span>{errorText(egress.error, t, "runsPage.error.egress")}</span>
            </div>
          )}

          {egress.isSuccess && (egressData?.items.length ?? 0) === 0 && (
            <div className="empty-inline">
              <p>
                {runIsActive ? t("runsPage.egress.pendingHint") : t("runsPage.egress.empty")}
              </p>
            </div>
          )}

          {(egressData?.items.length ?? 0) > 0 && (
            <div className="table-wrap">
              <table className="data-table egress-table">
                <thead>
                  <tr>
                    <th>{t("runsPage.egress.table.time")}</th>
                    <th>{t("runsPage.egress.table.decision")}</th>
                    <th>{t("runsPage.egress.table.kind")}</th>
                    <th>{t("runsPage.egress.table.target")}</th>
                    <th>{t("runsPage.egress.table.rule")}</th>
                    <th>{t("runsPage.egress.table.detail")}</th>
                  </tr>
                </thead>
                <tbody>
                  {egressData?.items.map((row) => (
                    <tr key={row.id} title={row.reason}>
                      <td className="mono-cell">{formatDateTime(row.ts, language)}</td>
                      <td>
                        <span className={`verdict-badge verdict-${row.decision}`}>
                          {t(`verdict.${row.decision}`)}
                        </span>
                      </td>
                      <td>{row.kind}</td>
                      <td className="mono-cell">{targetLabel(row)}</td>
                      <td className="mono-cell">{row.rule_id}</td>
                      <td className="egress-detail-cell">
                        <span>{row.reason}</span>
                        {row.resolved_ips.length > 0 && (
                          <span className="detail-sub">{row.resolved_ips.join(", ")}</span>
                        )}
                        {row.status_code ? (
                          <span className="detail-sub">HTTP {row.status_code}</span>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </>
  );
}

function TaskRow({
  task,
  open,
  onToggle,
}: {
  task: RunDetail["tasks"][number];
  open: boolean;
  onToggle: () => void;
}) {
  const { t } = useTranslation();
  const exitLabel =
    task.exit_code !== null
      ? t("runsPage.detail.exitCode", { code: task.exit_code })
      : task.timed_out
        ? t("runsPage.detail.timedOut")
        : "—";
  return (
    <tr className={open ? "selected-row" : undefined}>
      <td className="mono-cell">{task.position + 1}</td>
      <td>{task.tool}</td>
      <td className="mono-cell target-cell">{task.target}</td>
      <td>
        <StatusBadge status={task.status} />
      </td>
      <td className="mono-cell">{exitLabel}</td>
      <td>
        <button type="button" className="btn btn-sm btn-ghost" onClick={onToggle}>
          {open ? t("runsPage.detail.hideOutput") : t("runsPage.detail.output")}
        </button>
        {task.error && <span className="task-error">{task.error}</span>}
      </td>
    </tr>
  );
}
