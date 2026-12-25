import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  Bug,
  CheckCircle2,
  FileText,
  ListChecks,
  RefreshCw,
  RotateCw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import { useToast } from "../components/Toast";
import { PageHeader } from "../components/ui";
import {
  coverageApi,
  engagementsApi,
  evidenceApi,
  findingsApi,
  reportsApi,
} from "../lib/endpoints";
import { errorText } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import { useLanguage } from "../lib/hooks";
import type {
  EvidenceVerification,
  FindingDetail,
  FindingSeverity,
  FindingStatus,
} from "../lib/types";

const SEVERITIES: FindingSeverity[] = ["critical", "high", "medium", "low", "info"];
const STATUSES: FindingStatus[] = [
  "open",
  "verified",
  "needs_manual_verification",
  "false_positive",
  "accepted_risk",
  "fixed",
];
const TRIAGE_STATUSES: FindingStatus[] = ["false_positive", "accepted_risk", "fixed"];

function findingStatusClass(status: FindingStatus): string {
  switch (status) {
    case "verified":
      return "fstatus-verified";
    case "open":
      return "fstatus-open";
    case "needs_manual_verification":
      return "fstatus-manual";
    case "false_positive":
    case "accepted_risk":
    case "fixed":
      return "fstatus-triaged";
  }
}

function severityClass(severity: FindingSeverity): string {
  return `sev-badge sev-${severity}`;
}

function formatBytes(size: number): string {
  if (size < 1024) {
    return `${size} B`;
  }
  return `${(size / 1024).toFixed(1)} kB`;
}

export function FindingsPage({ initialEngagementId = null }: { initialEngagementId?: string | null }) {
  const { t } = useTranslation();
  const { language } = useLanguage();
  const { notify } = useToast();
  const queryClient = useQueryClient();

  const [engagementId, setEngagementId] = useState(initialEngagementId ?? "");
  const [statusFilter, setStatusFilter] = useState<FindingStatus | "all">("all");
  const [severityFilter, setSeverityFilter] = useState<FindingSeverity | "all">("all");
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [openEvidenceId, setOpenEvidenceId] = useState<string | null>(null);
  const [triageNote, setTriageNote] = useState("");
  const [verifyResults, setVerifyResults] = useState<Record<string, EvidenceVerification>>({});
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [specText, setSpecText] = useState("");
  const [specError, setSpecError] = useState<string | null>(null);

  const engagements = useQuery({ queryKey: ["engagements"], queryFn: engagementsApi.list });

  const findings = useQuery({
    queryKey: ["findings", engagementId, statusFilter, severityFilter],
    queryFn: () =>
      findingsApi.list({
        engagement_id: engagementId || undefined,
        status: statusFilter === "all" ? undefined : statusFilter,
        severity: severityFilter === "all" ? undefined : severityFilter,
      }),
  });

  const detail = useQuery({
    queryKey: ["finding", selectedFindingId],
    queryFn: () => findingsApi.get(selectedFindingId as string),
    enabled: Boolean(selectedFindingId),
  });

  const evidenceContent = useQuery({
    queryKey: ["evidence-content", openEvidenceId],
    queryFn: () => evidenceApi.content(openEvidenceId as string),
    enabled: Boolean(openEvidenceId),
    retry: false,
    staleTime: 0,
    gcTime: 0,
  });

  const reports = useQuery({
    queryKey: ["reports", engagementId],
    queryFn: () => reportsApi.list(engagementId || undefined),
  });

  const coverage = useQuery({
    queryKey: ["coverage", engagementId],
    queryFn: () => coverageApi.get(engagementId),
    enabled: Boolean(engagementId),
  });

  const engagementItems = useMemo(() => engagements.data?.items ?? [], [engagements.data]);
  const findingItems = useMemo(() => findings.data?.items ?? [], [findings.data]);

  useEffect(() => {
    setSelectedFindingId(null);
    setOpenEvidenceId(null);
    setTriageNote("");
    setActionError(null);
    setSpecText("");
    setSpecError(null);
  }, [engagementId]);

  useEffect(() => {
    if (!findings.data) {
      return;
    }
    const items = findings.data.items;
    if (items.length === 0) {
      if (selectedFindingId !== null) {
        setSelectedFindingId(null);
      }
      return;
    }
    if (!selectedFindingId || !items.some((item) => item.id === selectedFindingId)) {
      setSelectedFindingId(items[0].id);
    }
  }, [findings.data, selectedFindingId]);

  useEffect(() => {
    setOpenEvidenceId(null);
  }, [selectedFindingId]);

  const statusMutation = useMutation({
    mutationFn: ({ id, status, note }: { id: string; status: FindingStatus; note: string }) =>
      findingsApi.setStatus(id, { status, note: note || undefined }),
    onSuccess: async (updated) => {
      setActionError(null);
      setTriageNote("");
      queryClient.setQueryData<FindingDetail>(["finding", updated.id], updated);
      notify(
        "success",
        updated.status === "verified" && updated.events.some((event) => event.to_status === "verified" && event.actor !== "runtime")
          ? t("findingsPage.triage.verifiedToast")
          : t("findingsPage.triage.toast", { status: t(`findingStatus.${updated.status}`) }),
      );
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["findings"] }),
        queryClient.invalidateQueries({ queryKey: ["finding", updated.id] }),
        queryClient.invalidateQueries({ queryKey: ["audit"] }),
      ]);
    },
    onError: (error) => {
      const message = errorText(error, t, "findingsPage.triage.error");
      setActionError(message);
      notify("error", message);
    },
  });

  const retestMutation = useMutation({
    mutationFn: (findingId: string) => findingsApi.retest(findingId),
    onSuccess: async (run) => {
      setActionError(null);
      notify("success", t("findingsPage.triage.retestToast", { run: run.id.slice(0, 8) }));
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["finding", run.engagement_id] }),
        queryClient.invalidateQueries({ queryKey: ["findings"] }),
        queryClient.invalidateQueries({ queryKey: ["runs"] }),
        queryClient.invalidateQueries({ queryKey: ["coverage"] }),
        queryClient.invalidateQueries({ queryKey: ["audit"] }),
      ]);
    },
    onError: (error) => {
      const message = errorText(error, t, "findingsPage.triage.retestError");
      setActionError(message);
      notify("error", message);
    },
  });

  const importSpecMutation = useMutation({
    mutationFn: () => coverageApi.importSpec(engagementId, specText),
    onSuccess: async (result) => {
      setSpecError(null);
      setSpecText("");
      notify("success", t("findingsPage.coverage.imported", { count: result.imported }));
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["coverage", engagementId] }),
        queryClient.invalidateQueries({ queryKey: ["audit"] }),
      ]);
    },
    onError: (error) => setSpecError(errorText(error, t, "findingsPage.coverage.importError")),
  });

  const reportMutation = useMutation({
    mutationFn: (reportLanguage: "cs" | "en") =>
      reportsApi.create({ engagement_id: engagementId, language: reportLanguage }),
    onSuccess: async () => {
      notify("success", t("findingsPage.reports.created"));
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["reports"] }),
        queryClient.invalidateQueries({ queryKey: ["audit"] }),
      ]);
    },
    onError: (error) => notify("error", errorText(error, t, "findingsPage.reports.error")),
  });

  const changeStatus = (findingId: string, status: FindingStatus) => {
    statusMutation.mutate({ id: findingId, status, note: triageNote.trim() });
  };

  const verifyEvidence = async (evidenceId: string) => {
    setVerifyingId(evidenceId);
    try {
      const result = await evidenceApi.verify(evidenceId);
      setVerifyResults((current) => ({ ...current, [evidenceId]: result }));
    } catch (error) {
      notify("error", errorText(error, t, "findingsPage.evidence.verifyError"));
    } finally {
      setVerifyingId(null);
    }
  };

  const finding = detail.data ?? null;
  const countsByStatus = findings.data?.by_status ?? {};
  const countsBySeverity = findings.data?.by_severity ?? {};
  const totalStatus = Object.values(countsByStatus).reduce((sum, value) => sum + value, 0);
  const canVerify = Boolean(
    finding &&
      finding.status !== "verified" &&
      finding.evidence.some(
        (link) => link.relation === "proof" && link.kind === finding.proof_requirement,
      ),
  );
  const reportItems = useMemo(() => {
    const all = reports.data?.items ?? [];
    return engagementId ? all.filter((item) => item.engagement_id === engagementId) : all;
  }, [reports.data, engagementId]);

  return (
    <>
      <PageHeader
        title={t("findingsPage.title")}
        subtitle={t("findingsPage.subtitle")}
        actions={
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => {
              void findings.refetch();
              void reports.refetch();
              if (selectedFindingId) {
                void detail.refetch();
              }
            }}
            disabled={findings.isFetching}
            aria-label={t("common.refresh")}
          >
            <RefreshCw size={15} aria-hidden="true" className={findings.isFetching ? "spin" : ""} />
            {t("common.refresh")}
          </button>
        }
      />

      <section className="panel findings-controls" aria-label={t("findingsPage.filters.title")}>
        <div className="findings-filter-row">
          <div className="field">
            <label htmlFor="findings-engagement">{t("findingsPage.filters.engagement")}</label>
            <select
              id="findings-engagement"
              value={engagementId}
              onChange={(event) => setEngagementId(event.target.value)}
            >
              <option value="">{t("findingsPage.filters.allEngagements")}</option>
              {engagementItems.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="findings-severity">{t("findingsPage.filters.severity")}</label>
            <select
              id="findings-severity"
              value={severityFilter}
              onChange={(event) => setSeverityFilter(event.target.value as FindingSeverity | "all")}
            >
              <option value="all">{t("findingsPage.filters.allSeverities")}</option>
              {SEVERITIES.map((severity) => (
                <option key={severity} value={severity}>
                  {t(`severity.${severity}`)} ({countsBySeverity[severity] ?? 0})
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="filter-tabs" role="tablist" aria-label={t("findingsPage.filters.statusLabel")}>
          <button
            type="button"
            role="tab"
            aria-selected={statusFilter === "all"}
            className={`filter-tab${statusFilter === "all" ? " active" : ""}`}
            onClick={() => setStatusFilter("all")}
          >
            {t("findingsPage.filters.allStatuses")}
            <span className="filter-count">{totalStatus}</span>
          </button>
          {STATUSES.map((status) => (
            <button
              key={status}
              type="button"
              role="tab"
              aria-selected={statusFilter === status}
              className={`filter-tab${statusFilter === status ? " active" : ""}`}
              onClick={() => setStatusFilter(status)}
            >
              {t(`findingStatus.${status}`)}
              <span className="filter-count">{countsByStatus[status] ?? 0}</span>
            </button>
          ))}
        </div>
      </section>

      {findings.isError && (
        <div className="note note-error" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>{errorText(findings.error, t, "findingsPage.loadError")}</span>
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => void findings.refetch()}>
            {t("common.retry")}
          </button>
        </div>
      )}

      <div className="runs-columns">
        <section className="panel runs-list-panel" aria-label={t("findingsPage.list.title")}>
          <div className="panel-head">
            <h2>
              <Bug size={17} aria-hidden="true" />
              {t("findingsPage.list.title")}
            </h2>
            {findings.data && (
              <span className="panel-sub">
                {t("findingsPage.list.total", { count: findings.data.total })}
              </span>
            )}
          </div>

          {findings.isLoading && (
            <div className="empty-inline" aria-busy="true">
              <p>{t("common.loading")}</p>
            </div>
          )}
          {findings.isSuccess && findingItems.length === 0 && (
            <div className="empty-inline">
              <h3>{t("findingsPage.emptyTitle")}</h3>
              <p>{t("findingsPage.emptyText")}</p>
            </div>
          )}
          {findingItems.length > 0 && (
            <ul className="run-list">
              {findingItems.map((item) => {
                const active = item.id === selectedFindingId;
                return (
                  <li key={item.id}>
                    <button
                      type="button"
                      className={`run-row finding-row${active ? " active" : ""}`}
                      aria-pressed={active}
                      aria-label={t("findingsPage.list.select", { title: item.title })}
                      onClick={() => setSelectedFindingId(item.id)}
                    >
                      <span className="finding-row-top">
                        <span className={severityClass(item.severity)}>
                          {t(`severity.${item.severity}`)}
                        </span>
                        <span className="finding-row-title">{item.title}</span>
                      </span>
                      <span className="finding-row-meta">
                        <span className={`status-badge ${findingStatusClass(item.status)}`}>
                          {t(`findingStatus.${item.status}`)}
                        </span>
                        {item.cwe && <span className="mono-chip">{item.cwe}</span>}
                        {item.cvss_score !== null && (
                          <span className="mono-chip">CVSS {item.cvss_score}</span>
                        )}
                        {item.source_tool && <span className="mono-chip">{item.source_tool}</span>}
                      </span>
                      <span className="run-row-meta">{item.asset}</span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        <section className="panel run-detail-panel" aria-label={t("findingsPage.detail.title")}>
          <div className="panel-head">
            <h2>
              <ShieldAlert size={17} aria-hidden="true" />
              {t("findingsPage.detail.title")}
            </h2>
          </div>

          {!selectedFindingId && !findings.isLoading && (
            <div className="empty-inline">
              <p>{t("findingsPage.selectHint")}</p>
            </div>
          )}
          {selectedFindingId && detail.isLoading && (
            <div className="empty-inline" aria-busy="true">
              <p>{t("common.loading")}</p>
            </div>
          )}
          {selectedFindingId && detail.isError && (
            <div className="note note-error" role="alert">
              <AlertTriangle size={16} aria-hidden="true" />
              <span>{errorText(detail.error, t, "findingsPage.loadDetailError")}</span>
            </div>
          )}

          {finding && (
            <>
              <div className="finding-head-block">
                <h3>{finding.title}</h3>
                <div className="finding-head-badges">
                  <span className={severityClass(finding.severity)}>
                    {t(`severity.${finding.severity}`)}
                  </span>
                  <span className={`status-badge ${findingStatusClass(finding.status)}`}>
                    <span className="status-dot" aria-hidden="true" />
                    {t(`findingStatus.${finding.status}`)}
                  </span>
                </div>
              </div>

              <dl className="finding-facts">
                <div>
                  <dt>{t("findingsPage.detail.asset")}</dt>
                  <dd>
                    {finding.asset || "—"}
                    {finding.parameter ? ` (${finding.parameter})` : ""}
                  </dd>
                </div>
                <div>
                  <dt>{t("findingsPage.detail.cwe")}</dt>
                  <dd>{finding.cwe ?? "—"}</dd>
                </div>
                <div>
                  <dt>{t("findingsPage.detail.cvss")}</dt>
                  <dd>
                    {finding.cvss_score !== null ? finding.cvss_score : "—"}
                    {finding.cvss_vector ? <span className="fact-sub">{finding.cvss_vector}</span> : null}
                  </dd>
                </div>
                <div>
                  <dt>{t("findingsPage.detail.cvssV4")}</dt>
                  <dd>{finding.cvss_v4_vector ?? "—"}</dd>
                </div>
                <div>
                  <dt>{t("findingsPage.detail.category")}</dt>
                  <dd>{finding.category}</dd>
                </div>
                <div>
                  <dt>{t("findingsPage.detail.sourceTool")}</dt>
                  <dd>{finding.source_tool ?? "—"}</dd>
                </div>
                <div>
                  <dt>{t("findingsPage.detail.confidence")}</dt>
                  <dd>{t(`findingsPage.confidence.${finding.confidence}`, { defaultValue: finding.confidence })}</dd>
                </div>
                <div>
                  <dt>{t("findingsPage.detail.proofRequirement")}</dt>
                  <dd>{t(`evidenceKind.${finding.proof_requirement}`, { defaultValue: finding.proof_requirement })}</dd>
                </div>
                <div>
                  <dt>{t("findingsPage.detail.firstSeen")}</dt>
                  <dd>{formatDateTime(finding.first_seen_at, language)}</dd>
                </div>
                <div>
                  <dt>{t("findingsPage.detail.lastSeen")}</dt>
                  <dd>{formatDateTime(finding.last_seen_at, language)}</dd>
                </div>
                {finding.verified_at && (
                  <div>
                    <dt>{t("findingsPage.detail.verifiedAt")}</dt>
                    <dd>
                      {formatDateTime(finding.verified_at, language)} · {finding.verified_by ?? "—"}
                    </dd>
                  </div>
                )}
              </dl>

              <div className="verification-box">
                <h4>{t("findingsPage.detail.verification")}</h4>
                <p data-testid="verification-reason">{finding.verification_reason ?? "—"}</p>
              </div>

              <h4 className="run-section-title">{t("findingsPage.detail.description")}</h4>
              <p className="pre-line">{finding.description || "—"}</p>

              {finding.remediation && (
                <>
                  <h4 className="run-section-title">{t("findingsPage.detail.remediation")}</h4>
                  <p className="pre-line">{finding.remediation}</p>
                </>
              )}

              <div className="triage-box">
                <h4 className="run-section-title">{t("findingsPage.triage.title")}</h4>
                <div className="field">
                  <label htmlFor="triage-note">{t("findingsPage.triage.note")}</label>
                  <input
                    id="triage-note"
                    type="text"
                    value={triageNote}
                    placeholder={t("findingsPage.triage.notePlaceholder")}
                    onChange={(event) => setTriageNote(event.target.value)}
                  />
                </div>
                <div className="triage-actions">
                  {canVerify && (
                    <button
                      type="button"
                      className="btn btn-sm btn-primary"
                      disabled={statusMutation.isPending}
                      onClick={() => changeStatus(finding.id, "verified")}
                    >
                      <ShieldCheck size={14} aria-hidden="true" />
                      {t("findingsPage.triage.verify")}
                    </button>
                  )}
                  {!TRIAGE_STATUSES.includes(finding.status) &&
                    TRIAGE_STATUSES.map((target) => (
                      <button
                        key={target}
                        type="button"
                        className="btn btn-sm btn-secondary"
                        disabled={statusMutation.isPending}
                        onClick={() => changeStatus(finding.id, target)}
                      >
                        {t(`findingsPage.triage.${target}`)}
                      </button>
                    ))}
                  {TRIAGE_STATUSES.includes(finding.status) && (
                    <button
                      type="button"
                      className="btn btn-sm btn-secondary"
                      disabled={statusMutation.isPending}
                      onClick={() => changeStatus(finding.id, "open")}
                    >
                      {t("findingsPage.triage.reopen")}
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    disabled={retestMutation.isPending}
                    onClick={() => retestMutation.mutate(finding.id)}
                  >
                    <RotateCw size={14} aria-hidden="true" />
                    {retestMutation.isPending
                      ? t("findingsPage.triage.retestWorking")
                      : t("findingsPage.triage.retest")}
                  </button>
                  {statusMutation.isPending && (
                    <span className="working">{t("findingsPage.triage.working")}</span>
                  )}
                </div>
                {actionError && (
                  <div className="form-error" role="alert">
                    <AlertTriangle size={15} aria-hidden="true" />
                    <span>{actionError}</span>
                  </div>
                )}
              </div>

              <h3 className="run-section-title">{t("findingsPage.detail.evidenceTitle")}</h3>
              {finding.evidence.length === 0 && (
                <p className="hint">{t("findingsPage.evidence.empty")}</p>
              )}
              <div className="evidence-list">
                {finding.evidence.map((link) => {
                  const open = openEvidenceId === link.evidence_id;
                  const verification = verifyResults[link.evidence_id];
                  return (
                    <article className="evidence-card" key={link.evidence_id}>
                      <div className="evidence-card-head">
                        <strong>{link.title}</strong>
                        <span className="mono-chip">
                          {t(`evidenceKind.${link.kind}`, { defaultValue: link.kind })}
                        </span>
                        <span
                          className={`mono-chip relation-${link.relation}`}
                        >
                          {t(`findingsPage.evidence.${link.relation}`)}
                        </span>
                      </div>
                      <p className="detail-sub mono-line">
                        {t("findingsPage.evidence.sha")}: {link.sha256.slice(0, 16)}… ·{" "}
                        {t("findingsPage.evidence.size")}: {formatBytes(link.size_bytes)}
                        {link.redactions.length > 0
                          ? ` · ${t("findingsPage.evidence.redactions")}: ${link.redactions.join(", ")}`
                          : ""}
                      </p>
                      <div className="evidence-actions">
                        <button
                          type="button"
                          className="btn btn-sm btn-ghost"
                          onClick={() =>
                            setOpenEvidenceId((current) =>
                              current === link.evidence_id ? null : link.evidence_id,
                            )
                          }
                        >
                          <FileText size={14} aria-hidden="true" />
                          {open ? t("findingsPage.evidence.hide") : t("findingsPage.evidence.show")}
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-ghost"
                          disabled={verifyingId === link.evidence_id}
                          onClick={() => void verifyEvidence(link.evidence_id)}
                        >
                          <ShieldCheck size={14} aria-hidden="true" />
                          {verifyingId === link.evidence_id
                            ? t("findingsPage.evidence.verifying")
                            : t("findingsPage.evidence.verify")}
                        </button>
                        {verification && (
                          <span
                            className={`verify-result ${verification.valid ? "verify-ok-text" : "verify-bad-text"}`}
                            role="status"
                          >
                            {verification.valid ? (
                              <CheckCircle2 size={14} aria-hidden="true" />
                            ) : (
                              <XCircle size={14} aria-hidden="true" />
                            )}
                            {verification.valid
                              ? t("findingsPage.evidence.valid")
                              : t("findingsPage.evidence.invalid")}
                          </span>
                        )}
                      </div>
                      {open && (
                        <div className="evidence-content" data-testid="evidence-content">
                          {evidenceContent.isLoading && (
                            <p className="hint">{t("findingsPage.evidence.loading")}</p>
                          )}
                          {evidenceContent.isError && (
                            <p className="form-error" role="alert">
                              {errorText(evidenceContent.error, t, "findingsPage.evidence.loadError")}
                            </p>
                          )}
                          {evidenceContent.data && (
                            <pre className="output-pre">{evidenceContent.data.content}</pre>
                          )}
                        </div>
                      )}
                    </article>
                  );
                })}
              </div>

              <h3 className="run-section-title">{t("findingsPage.detail.historyTitle")}</h3>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>{t("findingsPage.history.time")}</th>
                      <th>{t("findingsPage.history.event")}</th>
                      <th>{t("findingsPage.history.actor")}</th>
                      <th>{t("findingsPage.history.change")}</th>
                      <th>{t("findingsPage.history.note")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {finding.events.map((event) => (
                      <tr key={event.id}>
                        <td className="mono-cell">{formatDateTime(event.ts, language)}</td>
                        <td>{t(`findingEvent.${event.event}`, { defaultValue: event.event })}</td>
                        <td>{event.actor}</td>
                        <td>
                          {event.from_status
                            ? t(`findingStatus.${event.from_status}`)
                            : "—"}{" "}
                          →{" "}
                          {event.to_status ? t(`findingStatus.${event.to_status}`) : "—"}
                        </td>
                        <td>{event.note || "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </section>
      </div>

      <section className="panel reports-panel" aria-label={t("findingsPage.reports.title")}>
        <div className="panel-head">
          <h2>
            <FileText size={17} aria-hidden="true" />
            {t("findingsPage.reports.title")}
          </h2>
          <span className="panel-sub">{t("findingsPage.reports.subtitle")}</span>
        </div>

        {engagementId ? (
          <div className="report-actions">
            <button
              type="button"
              className="btn btn-primary"
              disabled={reportMutation.isPending}
              onClick={() => reportMutation.mutate("cs")}
            >
              <FileText size={15} aria-hidden="true" />
              {reportMutation.isPending ? t("findingsPage.reports.generating") : t("findingsPage.reports.generateCs")}
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              disabled={reportMutation.isPending}
              onClick={() => reportMutation.mutate("en")}
            >
              <FileText size={15} aria-hidden="true" />
              {reportMutation.isPending ? t("findingsPage.reports.generating") : t("findingsPage.reports.generateEn")}
            </button>
          </div>
        ) : (
          <p className="hint">{t("findingsPage.reports.needEngagement")}</p>
        )}

        {reports.isError && (
          <div className="note note-error" role="alert">
            <AlertTriangle size={16} aria-hidden="true" />
            <span>{errorText(reports.error, t, "findingsPage.reports.loadError")}</span>
          </div>
        )}
        {reports.isSuccess && reportItems.length === 0 && (
          <p className="hint report-empty">{t("findingsPage.reports.empty")}</p>
        )}
        {reportItems.length > 0 && (
          <ul className="report-list">
            {reportItems.map((report) => (
              <li className="report-row" key={report.id}>
                <div className="report-info">
                  <div className="report-title-row">
                    <span className={`lang-chip lang-${report.language}`}>
                      {report.language.toUpperCase()}
                    </span>
                    <strong>{report.title}</strong>
                  </div>
                  <span className="detail-sub">
                    {formatDateTime(report.created_at, language)} ·{" "}
                    {t("findingsPage.reports.total", {
                      total: report.finding_count,
                      verified: report.verified_count,
                    })}{" "}
                    · {report.generated_by}
                  </span>
                </div>
                <div className="report-links">
                  <a
                    className="btn btn-sm btn-ghost"
                    href={reportsApi.downloadUrl(report.id, "html")}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {t("findingsPage.reports.openHtml")}
                  </a>
                  <a
                    className="btn btn-sm btn-ghost"
                    href={reportsApi.downloadUrl(report.id, "html", true)}
                    download
                  >
                    {t("findingsPage.reports.downloadHtml")}
                  </a>
                  <a
                    className="btn btn-sm btn-ghost"
                    href={reportsApi.downloadUrl(report.id, "json", true)}
                    download
                  >
                    {t("findingsPage.reports.downloadJson")}
                  </a>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="panel coverage-panel" aria-label={t("findingsPage.coverage.title")}>
        <div className="panel-head">
          <h2>
            <ListChecks size={17} aria-hidden="true" />
            {t("findingsPage.coverage.title")}
          </h2>
          <span className="panel-sub">{t("findingsPage.coverage.subtitle")}</span>
        </div>

        {!engagementId ? (
          <p className="hint">{t("findingsPage.coverage.needEngagement")}</p>
        ) : (
          <>
            {coverage.isError && (
              <div className="note note-error" role="alert">
                <AlertTriangle size={16} aria-hidden="true" />
                <span>{errorText(coverage.error, t, "findingsPage.coverage.loadError")}</span>
              </div>
            )}
            {coverage.isLoading && (
              <div className="empty-inline" aria-busy="true">
                <p>{t("common.loading")}</p>
              </div>
            )}
            {coverage.data && (
              <>
                <div className="coverage-totals">
                  <div className="coverage-stat">
                    <span>{t("findingsPage.coverage.totals.endpoints")}</span>
                    <strong>{coverage.data.totals.endpoints_total ?? 0}</strong>
                  </div>
                  <div className="coverage-stat coverage-ok">
                    <span>{t("findingsPage.coverage.totals.tested")}</span>
                    <strong>{coverage.data.totals.tested ?? 0}</strong>
                  </div>
                  <div className="coverage-stat coverage-gap">
                    <span>{t("findingsPage.coverage.totals.gaps")}</span>
                    <strong>{coverage.data.totals.gaps ?? 0}</strong>
                  </div>
                  <div className="coverage-stat">
                    <span>{t("findingsPage.coverage.totals.coverage")}</span>
                    <strong>{coverage.data.totals.coverage_percent ?? 0} %</strong>
                  </div>
                  <div className="coverage-stat">
                    <span>{t("findingsPage.coverage.totals.verified")}</span>
                    <strong>{coverage.data.totals.verified_total ?? 0}</strong>
                  </div>
                </div>

                <div className="coverage-import">
                  <div className="field">
                    <label htmlFor="coverage-spec">{t("findingsPage.coverage.specLabel")}</label>
                    <textarea
                      id="coverage-spec"
                      rows={3}
                      value={specText}
                      placeholder={t("findingsPage.coverage.specPlaceholder")}
                      onChange={(event) => setSpecText(event.target.value)}
                    />
                    <span className="hint">{t("findingsPage.coverage.specHint")}</span>
                  </div>
                  {specError && (
                    <div className="form-error" role="alert">
                      <AlertTriangle size={15} aria-hidden="true" />
                      <span>{specError}</span>
                    </div>
                  )}
                  <div className="form-actions">
                    <button
                      type="button"
                      className="btn btn-sm btn-secondary"
                      disabled={importSpecMutation.isPending || specText.trim().length === 0}
                      onClick={() => importSpecMutation.mutate()}
                    >
                      <ListChecks size={14} aria-hidden="true" />
                      {importSpecMutation.isPending
                        ? t("findingsPage.coverage.importing")
                        : t("findingsPage.coverage.import")}
                    </button>
                  </div>
                </div>

                {coverage.data.entries.length === 0 ? (
                  <p className="hint">{t("findingsPage.coverage.empty")}</p>
                ) : (
                  <div className="table-wrap">
                    <table className="data-table coverage-table">
                      <thead>
                        <tr>
                          <th>{t("findingsPage.coverage.table.status")}</th>
                          <th>{t("findingsPage.coverage.table.endpoint")}</th>
                          <th>{t("findingsPage.coverage.table.source")}</th>
                          <th>{t("findingsPage.coverage.table.evidence")}</th>
                          <th>{t("findingsPage.coverage.table.findings")}</th>
                          <th>{t("findingsPage.coverage.table.severity")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {coverage.data.entries.map((entry) => (
                          <tr key={`${entry.method}-${entry.path}`}>
                            <td>
                              <span
                                className={`status-badge ${entry.status === "tested" ? "astatus-ok" : "astatus-warn"}`}
                              >
                                {entry.status === "tested"
                                  ? t("findingsPage.coverage.statusTested")
                                  : t("findingsPage.coverage.statusGap")}
                              </span>
                            </td>
                            <td className="mono-cell coverage-endpoint">
                              <span className="method-chip">{entry.method}</span> {entry.path}
                              {entry.discovered && (
                                <span className="badge-soft coverage-discovered">
                                  {t("findingsPage.coverage.discovered")}
                                </span>
                              )}
                            </td>
                            <td>{entry.source}</td>
                            <td className="mono-cell">{entry.evidence_count}</td>
                            <td className="mono-cell">{entry.finding_count}</td>
                            <td>
                              {entry.max_severity ? (
                                <span className={`sev-badge sev-${entry.max_severity}`}>
                                  {t(`severity.${entry.max_severity}`)}
                                </span>
                              ) : (
                                "—"
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </>
            )}
          </>
        )}
      </section>
    </>
  );
}
