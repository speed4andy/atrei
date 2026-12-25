import { useTranslation } from "react-i18next";

import type { EngagementStatus, RunStatus, TaskStatus } from "../lib/types";

export type BadgeStatus = EngagementStatus | RunStatus | TaskStatus;

export function StatusBadge({ status }: { status: BadgeStatus }) {
  const { t } = useTranslation();
  return (
    <span className={`status-badge status-${status}`}>
      <span className="status-dot" aria-hidden="true" />
      {t(`status.${status}`)}
    </span>
  );
}

export function VerdictBadge({ verdict }: { verdict: "allow" | "ask" | "deny" }) {
  const { t } = useTranslation();
  return <span className={`verdict-badge verdict-${verdict}`}>{t(`verdict.${verdict}`)}</span>;
}

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
}) {
  return (
    <header className="page-head">
      <div>
        <h1>{title}</h1>
        {subtitle && <p>{subtitle}</p>}
      </div>
      {actions && <div className="page-head-actions">{actions}</div>}
    </header>
  );
}

export function ErrorNote({ message }: { message: string }) {
  const { t } = useTranslation();
  return (
    <div className="note note-error" role="alert">
      <span>{message}</span>
      <button type="button" className="btn btn-ghost btn-sm" onClick={() => window.location.reload()}>
        {t("common.retry")}
      </button>
    </div>
  );
}
