import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  BookLock,
  CheckCircle2,
  Database,
  FileSearch,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useTranslation } from "react-i18next";

import { PageHeader } from "../components/ui";
import { systemApi } from "../lib/endpoints";
import { errorText } from "../lib/errors";
import type { RouteName } from "../components/AppShell";

const SAFETY_ITEMS = [
  "dashboard.safety.item1",
  "dashboard.safety.item2",
  "dashboard.safety.item3",
  "dashboard.safety.item4",
  "dashboard.safety.item5",
  "dashboard.safety.item6",
];

export function DashboardPage({ onNavigate }: { onNavigate: (route: RouteName) => void }) {
  const { t } = useTranslation();
  const summary = useQuery({
    queryKey: ["dashboard", "summary"],
    queryFn: systemApi.summary,
  });

  const data = summary.data;
  const activeCount = data?.engagements_by_status.active ?? 0;
  const chainValid = data?.audit_chain_valid ?? true;

  return (
    <>
      <PageHeader title={t("dashboard.title")} subtitle={t("dashboard.subtitle")} />

      {summary.isError && (
        <div className="note note-error" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>{errorText(summary.error, t, "dashboard.loadError")}</span>
        </div>
      )}

      {summary.isLoading || !data ? (
        <div className="stat-grid" aria-busy="true">
          {[0, 1, 2, 3].map((index) => (
            <div className="stat-card skeleton" key={index}>
              <div className="skeleton-line short" />
              <div className="skeleton-line tall" />
              <div className="skeleton-line" />
            </div>
          ))}
        </div>
      ) : (
        <section className="stat-grid" aria-label={t("dashboard.title")}>
          <div className="stat-card">
            <div className="stat-icon">
              <ShieldCheck size={18} aria-hidden="true" />
            </div>
            <span className="stat-label">{t("dashboard.stats.engagements")}</span>
            <span className="stat-value">{data.engagements_total}</span>
            <span className="stat-hint">
              {t("dashboard.stats.active")}: <strong>{activeCount}</strong>
            </span>
          </div>

          <div className="stat-card">
            <div className="stat-icon">
              <BookLock size={18} aria-hidden="true" />
            </div>
            <span className="stat-label">{t("dashboard.stats.policyRules")}</span>
            <span className="stat-value">{data.policy_rules}</span>
            <span className="stat-hint">ALLOW · ASK · DENY</span>
          </div>

          <div className="stat-card">
            <div className="stat-icon">
              <ScrollText size={18} aria-hidden="true" />
            </div>
            <span className="stat-label">{t("dashboard.stats.auditEntries")}</span>
            <span className="stat-value">{data.audit_entries}</span>
            <span className="stat-hint">{t("brand.version", { version: data.version })}</span>
          </div>

          <div className={`stat-card${chainValid ? "" : " stat-card-danger"}`}>
            <div className="stat-icon">
              {chainValid ? (
                <CheckCircle2 size={18} aria-hidden="true" />
              ) : (
                <AlertTriangle size={18} aria-hidden="true" />
              )}
            </div>
            <span className="stat-label">
              {chainValid ? t("dashboard.stats.chainValid") : t("dashboard.stats.chainBroken")}
            </span>
            <span className="stat-badge">{chainValid ? "INTACT" : "BROKEN"}</span>
            <span className="stat-hint">
              {chainValid
                ? t("dashboard.stats.chainValidHint")
                : t("dashboard.stats.chainBrokenHint")}
            </span>
          </div>
        </section>
      )}

      <div className="dashboard-columns">
        <section className="panel">
          <div className="panel-head">
            <h2>{t("dashboard.quick.title")}</h2>
          </div>
          <div className="quick-grid">
            <button
              type="button"
              className="quick-card"
              onClick={() => onNavigate("engagements")}
            >
              <span className="quick-icon">
                <Database size={19} aria-hidden="true" />
              </span>
              <span className="quick-body">
                <strong>{t("dashboard.quick.engagements")}</strong>
                <span>{t("dashboard.quick.engagementsDesc")}</span>
              </span>
              <ArrowUpRight size={18} aria-hidden="true" className="quick-arrow" />
            </button>

            <button type="button" className="quick-card" onClick={() => onNavigate("policy")}>
              <span className="quick-icon">
                <Activity size={19} aria-hidden="true" />
              </span>
              <span className="quick-body">
                <strong>{t("dashboard.quick.policy")}</strong>
                <span>{t("dashboard.quick.policyDesc")}</span>
              </span>
              <ArrowUpRight size={18} aria-hidden="true" className="quick-arrow" />
            </button>

            <button type="button" className="quick-card" onClick={() => onNavigate("audit")}>
              <span className="quick-icon">
                <FileSearch size={19} aria-hidden="true" />
              </span>
              <span className="quick-body">
                <strong>{t("dashboard.quick.audit")}</strong>
                <span>{t("dashboard.quick.auditDesc")}</span>
              </span>
              <ArrowUpRight size={18} aria-hidden="true" className="quick-arrow" />
            </button>
          </div>
        </section>

        <section className="panel panel-safety">
          <div className="panel-head">
            <div>
              <h2>
                <ShieldAlert size={18} aria-hidden="true" />
                {t("dashboard.safety.title")}
              </h2>
              <p className="panel-sub">{t("dashboard.safety.subtitle")}</p>
            </div>
          </div>
          <ul className="safety-list">
            {SAFETY_ITEMS.map((key) => (
              <li key={key}>
                <CheckCircle2 size={15} aria-hidden="true" />
                <span>{t(key)}</span>
              </li>
            ))}
          </ul>
          <p className="safety-note">{t("dashboard.safety.note")}</p>
        </section>
      </div>
    </>
  );
}
