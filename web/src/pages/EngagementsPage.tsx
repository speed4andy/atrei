import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  Archive,
  Bug,
  CalendarClock,
  CheckCheck,
  KeyRound,
  Pause,
  Play,
  Plus,
  Radar,
  RefreshCw,
  ShieldCheck,
  StickyNote,
  Trash2,
} from "lucide-react";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import { EngagementNotes } from "../components/EngagementNotes";
import { useToast } from "../components/Toast";
import { PageHeader, StatusBadge } from "../components/ui";
import { useLanguage } from "../lib/hooks";
import { engagementsApi } from "../lib/endpoints";
import { errorText } from "../lib/errors";
import { formatDateTime, truncateList } from "../lib/format";
import type { Engagement, EngagementStatus } from "../lib/types";
import { EngagementForm } from "./EngagementForm";

const STATUS_FILTERS: Array<EngagementStatus | "all"> = [
  "all",
  "draft",
  "active",
  "paused",
  "completed",
  "archived",
];

interface StatusAction {
  next: EngagementStatus;
  labelKey: string;
  confirmKey: string;
  icon: typeof Play;
  variant: string;
}

function actionsFor(status: EngagementStatus): StatusAction[] {
  switch (status) {
    case "draft":
      return [
        {
          next: "active",
          labelKey: "engagements.actions.activate",
          confirmKey: "engagements.confirm.activate",
          icon: Play,
          variant: "btn-primary",
        },
      ];
    case "active":
      return [
        {
          next: "paused",
          labelKey: "engagements.actions.pause",
          confirmKey: "engagements.confirm.pause",
          icon: Pause,
          variant: "btn-secondary",
        },
        {
          next: "completed",
          labelKey: "engagements.actions.complete",
          confirmKey: "engagements.confirm.complete",
          icon: CheckCheck,
          variant: "btn-ghost",
        },
      ];
    case "paused":
      return [
        {
          next: "active",
          labelKey: "engagements.actions.resume",
          confirmKey: "engagements.confirm.resume",
          icon: Play,
          variant: "btn-primary",
        },
        {
          next: "completed",
          labelKey: "engagements.actions.complete",
          confirmKey: "engagements.confirm.complete",
          icon: CheckCheck,
          variant: "btn-ghost",
        },
        {
          next: "archived",
          labelKey: "engagements.actions.archive",
          confirmKey: "engagements.confirm.archive",
          icon: Archive,
          variant: "btn-ghost",
        },
      ];
    case "completed":
      return [
        {
          next: "archived",
          labelKey: "engagements.actions.archive",
          confirmKey: "engagements.confirm.archive",
          icon: Archive,
          variant: "btn-ghost",
        },
      ];
    case "archived":
      return [];
  }
}

function ScopeChips({ engagement }: { engagement: Engagement }) {
  const { t } = useTranslation();
  const domains = truncateList(engagement.in_scope_domains, 3);
  const ips = truncateList(engagement.in_scope_ips, 2);
  const hasScope =
    engagement.in_scope_domains.length > 0 ||
    engagement.in_scope_ips.length > 0 ||
    engagement.allowed_ports.length > 0;

  if (!hasScope) {
    return <span className="scope-empty">{t("engagements.noScope")}</span>;
  }
  return (
    <div className="scope-chips">
      {domains.visible.map((domain) => (
        <span className="chip chip-domain" key={`d-${domain}`}>
          {domain}
        </span>
      ))}
      {domains.more > 0 && (
        <span className="chip chip-more">{t("engagements.more", { count: domains.more })}</span>
      )}
      {ips.visible.map((ip) => (
        <span className="chip chip-ip" key={`i-${ip}`}>
          {ip}
        </span>
      ))}
      {ips.more > 0 && (
        <span className="chip chip-more">{t("engagements.more", { count: ips.more })}</span>
      )}
      {engagement.allowed_ports.map((port) => (
        <span className="chip chip-port" key={`p-${port}`}>
          :{port}
        </span>
      ))}
    </div>
  );
}

export function EngagementsPage({
  onStartRecon,
  onOpenFindings,
}: {
  onStartRecon?: (engagementId: string) => void;
  onOpenFindings?: (engagementId: string) => void;
}) {
  const { t } = useTranslation();
  const { language } = useLanguage();
  const { notify } = useToast();
  const queryClient = useQueryClient();
  const [showForm, setShowForm] = useState(false);
  const [filter, setFilter] = useState<EngagementStatus | "all">("all");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [notesId, setNotesId] = useState<string | null>(null);

  const list = useQuery({
    queryKey: ["engagements"],
    queryFn: engagementsApi.list,
  });

  const refreshRelated = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["engagements"] }),
      queryClient.invalidateQueries({ queryKey: ["dashboard"] }),
      queryClient.invalidateQueries({ queryKey: ["audit"] }),
    ]);
  };

  const updateStatus = useMutation({
    mutationFn: ({ id, status }: { id: string; status: EngagementStatus }) =>
      engagementsApi.update(id, { status }),
    onSuccess: async (updated) => {
      await refreshRelated();
      notify(
        "success",
        t("engagements.toast.updated", { status: t(`status.${updated.status}`) }),
      );
    },
    onError: (error) => notify("error", errorText(error, t, "engagements.error.action")),
    onSettled: () => setBusyId(null),
  });

  const remove = useMutation({
    mutationFn: (id: string) => engagementsApi.remove(id),
    onSuccess: async () => {
      await refreshRelated();
      notify("success", t("engagements.toast.deleted"));
    },
    onError: (error) => notify("error", errorText(error, t, "engagements.error.action")),
    onSettled: () => setBusyId(null),
  });

  const items = useMemo(() => {
    const all = list.data?.items ?? [];
    return filter === "all" ? all : all.filter((item) => item.status === filter);
  }, [filter, list.data]);

  const counts = useMemo(() => {
    const result: Record<string, number> = { all: list.data?.items.length ?? 0 };
    for (const item of list.data?.items ?? []) {
      result[item.status] = (result[item.status] ?? 0) + 1;
    }
    return result;
  }, [list.data]);

  const changeStatus = (engagement: Engagement, next: EngagementStatus, confirmKey: string) => {
    if (!window.confirm(t(confirmKey))) {
      return;
    }
    setBusyId(engagement.id);
    updateStatus.mutate({ id: engagement.id, status: next });
  };

  const deleteEngagement = (engagement: Engagement) => {
    if (!window.confirm(t("engagements.confirm.delete"))) {
      return;
    }
    setBusyId(engagement.id);
    remove.mutate(engagement.id);
  };

  return (
    <>
      <PageHeader
        title={t("engagements.title")}
        subtitle={t("engagements.subtitle")}
        actions={
          <>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => void list.refetch()}
              disabled={list.isFetching}
              aria-label={t("common.refresh")}
            >
              <RefreshCw size={15} aria-hidden="true" className={list.isFetching ? "spin" : ""} />
              {t("common.refresh")}
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => setShowForm((open) => !open)}
              aria-expanded={showForm}
            >
              <Plus size={16} aria-hidden="true" />
              {t("engagements.new")}
            </button>
          </>
        }
      />

      {showForm && (
        <EngagementForm
          onCancel={() => setShowForm(false)}
          onCreated={(created) => {
            setShowForm(false);
            notify("success", t("engagements.toast.created"));
            queryClient.setQueryData<{ items: Engagement[]; total: number }>(
              ["engagements"],
              (current) =>
                current
                  ? { items: [created, ...current.items], total: current.total + 1 }
                  : { items: [created], total: 1 },
            );
            void refreshRelated();
          }}
        />
      )}

      <div className="filter-tabs" role="tablist" aria-label={t("engagements.table.status")}>
        {STATUS_FILTERS.map((key) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={filter === key}
            className={`filter-tab${filter === key ? " active" : ""}`}
            onClick={() => setFilter(key)}
          >
            {key === "all" ? t("engagements.filter.all") : t(`status.${key}`)}
            <span className="filter-count">{counts[key] ?? 0}</span>
          </button>
        ))}
      </div>

      {list.isError && (
        <div className="note note-error" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>{errorText(list.error, t, "engagements.error.load")}</span>
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => void list.refetch()}>
            {t("common.retry")}
          </button>
        </div>
      )}

      {list.isLoading && (
        <div className="panel empty-state" aria-busy="true">
          <div className="skeleton-line short" />
          <div className="skeleton-line" />
          <p>{t("engagements.loading")}</p>
        </div>
      )}

      {list.isSuccess && list.data.items.length === 0 && (
        <div className="panel empty-state">
          <span className="empty-icon">
            <ShieldCheck size={26} aria-hidden="true" />
          </span>
          <h2>{t("engagements.emptyTitle")}</h2>
          <p>{t("engagements.emptyText")}</p>
          <button type="button" className="btn btn-primary" onClick={() => setShowForm(true)}>
            <Plus size={16} aria-hidden="true" />
            {t("engagements.new")}
          </button>
        </div>
      )}

      {list.isSuccess && list.data.items.length > 0 && items.length === 0 && (
        <div className="panel empty-state">
          <p>{t("engagements.emptyTitle")}</p>
        </div>
      )}

      {items.length > 0 && (
        <div className="engagement-list">
          {items.map((engagement) => {
            const busy = busyId === engagement.id;
            return (
              <article className="panel engagement-card" key={engagement.id}>
                <div className="engagement-head">
                  <div className="engagement-title">
                    <div className="engagement-name-row">
                      <h2>{engagement.name}</h2>
                      <StatusBadge status={engagement.status} />
                    </div>
                    <span className="engagement-client">
                      {engagement.client || t("engagements.noClient")}
                    </span>
                  </div>
                  <div className="engagement-actions">
                    {engagement.status === "active" && onStartRecon && (
                      <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        disabled={busy}
                        onClick={() => onStartRecon(engagement.id)}
                      >
                        <Radar size={14} aria-hidden="true" />
                        {t("engagements.actions.recon")}
                      </button>
                    )}
                    {onOpenFindings && (
                      <button
                        type="button"
                        className="btn btn-sm btn-ghost"
                        disabled={busy}
                        onClick={() => onOpenFindings(engagement.id)}
                      >
                        <Bug size={14} aria-hidden="true" />
                        {t("engagements.actions.findings")}
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      aria-expanded={notesId === engagement.id}
                      onClick={() =>
                        setNotesId((open) => (open === engagement.id ? null : engagement.id))
                      }
                    >
                      <StickyNote size={14} aria-hidden="true" />
                      {t("engagements.actions.notes")}
                    </button>
                    {actionsFor(engagement.status).map((action) => {
                      const Icon = action.icon;
                      return (
                        <button
                          key={action.next}
                          type="button"
                          className={`btn btn-sm ${action.variant}`}
                          disabled={busy}
                          onClick={() =>
                            changeStatus(engagement, action.next, action.confirmKey)
                          }
                        >
                          <Icon size={14} aria-hidden="true" />
                          {t(action.labelKey)}
                        </button>
                      );
                    })}
                    {(engagement.status === "draft" || engagement.status === "archived") && (
                      <button
                        type="button"
                        className="btn btn-sm btn-danger-ghost"
                        disabled={busy}
                        onClick={() => deleteEngagement(engagement)}
                      >
                        <Trash2 size={14} aria-hidden="true" />
                        {t("engagements.actions.delete")}
                      </button>
                    )}
                    {busy && <span className="working">{t("engagements.actions.busy")}</span>}
                  </div>
                </div>

                {engagement.description && (
                  <p className="engagement-desc">{engagement.description}</p>
                )}

                <div className="engagement-body">
                  <div className="engagement-detail">
                    <span className="detail-label">
                      <KeyRound size={13} aria-hidden="true" />
                      {t("engagements.table.authorization")}
                    </span>
                    <span className="detail-value">{engagement.authorization_ref}</span>
                    <span className="detail-sub">{engagement.authorized_by}</span>
                  </div>
                  <div className="engagement-detail">
                    <span className="detail-label">
                      <CalendarClock size={13} aria-hidden="true" />
                      {t("engagements.table.window")}
                    </span>
                    <span className="detail-value">
                      {formatDateTime(engagement.valid_from, language)} –{" "}
                      {formatDateTime(engagement.valid_until, language)}
                    </span>
                  </div>
                  <div className="engagement-detail">
                    <span className="detail-label">{t("engagements.table.scope")}</span>
                    <ScopeChips engagement={engagement} />
                    {engagement.allowed_tools.length > 0 && (
                      <span className="detail-sub">
                        {t("form.tools")}: {engagement.allowed_tools.join(", ")}
                      </span>
                    )}
                  </div>
                </div>

                <div className="engagement-foot">
                  <span
                    className={`flag ${engagement.allow_active_checks ? "flag-on" : "flag-off"}`}
                  >
                    {engagement.allow_active_checks
                      ? t("engagements.checksAllowed")
                      : t("engagements.checksManual")}
                  </span>
                  <span className="detail-sub">{t("engagements.deleteNote")}</span>
                </div>

                {notesId === engagement.id && <EngagementNotes engagementId={engagement.id} />}
              </article>
            );
          })}
        </div>
      )}
    </>
  );
}
