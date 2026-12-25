import { useQuery } from "@tanstack/react-query";
import {
  AlertTriangle,
  CheckCircle2,
  FileSearch,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";

import { PageHeader } from "../components/ui";
import { auditApi } from "../lib/endpoints";
import { errorText } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import { useLanguage } from "../lib/hooks";

export function AuditPage() {
  const { t } = useTranslation();
  const { language } = useLanguage();
  const [refreshing, setRefreshing] = useState(false);

  const list = useQuery({
    queryKey: ["audit", "list"],
    queryFn: () => auditApi.list(100),
  });

  const verification = useQuery({
    queryKey: ["audit", "verify"],
    queryFn: auditApi.verify,
    staleTime: 0,
  });

  const refreshAll = async () => {
    setRefreshing(true);
    try {
      await Promise.all([list.refetch(), verification.refetch()]);
    } finally {
      setRefreshing(false);
    }
  };

  const verify = verification.data;
  const busy = refreshing || verification.isFetching;

  return (
    <>
      <PageHeader
        title={t("auditPage.title")}
        subtitle={t("auditPage.subtitle")}
        actions={
          <>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => void refreshAll()}
              disabled={busy}
            >
              <RefreshCw size={15} aria-hidden="true" className={busy ? "spin" : ""} />
              {t("common.refresh")}
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void verification.refetch()}
              disabled={busy}
            >
              <ShieldCheck size={16} aria-hidden="true" />
              {verification.isFetching ? t("auditPage.verifying") : t("auditPage.verify")}
            </button>
          </>
        }
      />

      {verification.isError && (
        <div className="note note-error" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>{errorText(verification.error, t, "auditPage.loadError")}</span>
        </div>
      )}

      {verify && (
        <section
          className={`verify-banner ${verify.valid ? "verify-ok" : "verify-broken"}`}
          role="status"
          aria-live="polite"
        >
          <span className="verify-icon">
            {verify.valid ? (
              <CheckCircle2 size={22} aria-hidden="true" />
            ) : (
              <ShieldAlert size={22} aria-hidden="true" />
            )}
          </span>
          <div className="verify-body">
            <h2>{verify.valid ? t("auditPage.verifiedTitle") : t("auditPage.invalidTitle")}</h2>
            <p>
              {verify.valid
                ? t("auditPage.verifiedText", { count: verify.entries })
                : t("auditPage.invalidText", { id: verify.first_invalid_id ?? "?" })}
            </p>
          </div>
          <div className="verify-stats">
            <div>
              <span className="detail-label">{t("auditPage.entries")}</span>
              <strong>{verify.entries}</strong>
            </div>
            <div>
              <span className="detail-label">{t("auditPage.firstInvalid")}</span>
              <strong>{verify.first_invalid_id ?? "—"}</strong>
            </div>
          </div>
        </section>
      )}

      {list.isError && (
        <div className="note note-error" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>{errorText(list.error, t, "auditPage.loadError")}</span>
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => void list.refetch()}>
            {t("common.retry")}
          </button>
        </div>
      )}

      {list.isLoading && (
        <div className="panel empty-state" aria-busy="true">
          <p>{t("auditPage.loading")}</p>
        </div>
      )}

      {list.isSuccess && list.data.items.length === 0 && (
        <div className="panel empty-state">
          <span className="empty-icon">
            <FileSearch size={26} aria-hidden="true" />
          </span>
          <h2>{t("auditPage.emptyTitle")}</h2>
          <p>{t("auditPage.emptyText")}</p>
        </div>
      )}

      {list.isSuccess && list.data.items.length > 0 && (
        <section className="panel audit-panel">
          <div className="panel-head">
            <span className="audit-total">
              {t("auditPage.total", { count: list.data.total })}
            </span>
          </div>
          <div className="audit-list">
            {list.data.items.map((entry) => (
              <details className="audit-row" key={entry.id}>
                <summary>
                  <span className="audit-id">#{entry.id}</span>
                  <span className="audit-event">{entry.event}</span>
                  <span className="audit-actor">{entry.actor}</span>
                  <span className="audit-time">{formatDateTime(entry.ts, language)}</span>
                  <code className="audit-hash" title={entry.entry_hash}>
                    {entry.entry_hash.slice(0, 10)}
                  </code>
                </summary>
                <div className="audit-detail">
                  <div className="audit-detail-grid">
                    <div>
                      <span className="detail-label">{t("auditPage.table.subject")}</span>
                      <span>{entry.subject ?? "—"}</span>
                    </div>
                    <div>
                      <span className="detail-label">{t("auditPage.table.actor")}</span>
                      <span>{entry.actor}</span>
                    </div>
                    <div>
                      <span className="detail-label">{t("auditPage.table.time")}</span>
                      <span>{formatDateTime(entry.ts, language)}</span>
                    </div>
                  </div>
                  <div>
                    <span className="detail-label">{t("auditPage.table.details")}</span>
                    <pre>{JSON.stringify(entry.details, null, 2)}</pre>
                  </div>
                  <div className="audit-hashes">
                    <div>
                      <span className="detail-label">prev_hash</span>
                      <code>{entry.prev_hash}</code>
                    </div>
                    <div>
                      <span className="detail-label">entry_hash</span>
                      <code>{entry.entry_hash}</code>
                    </div>
                  </div>
                </div>
              </details>
            ))}
          </div>
        </section>
      )}
    </>
  );
}
