import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Copy, FileText, Plus, Radio } from "lucide-react";
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";

import { oastApi } from "../lib/endpoints";
import { errorText } from "../lib/errors";
import { formatDateTime, formatTime } from "../lib/format";
import { useLanguage } from "../lib/hooks";
import type { OastToken } from "../lib/types";
import { EvidenceContent } from "./EvidenceContent";
import { useToast } from "./Toast";

const TTL_HOURS = [1, 24, 72, 168];
const POLL_MS = 5000;

function TokenCard({ token }: { token: OastToken }) {
  const { t } = useTranslation();
  const { language } = useLanguage();
  const { notify } = useToast();
  const [openEvidenceId, setOpenEvidenceId] = useState<string | null>(null);
  const url = `${window.location.origin}${token.callback_url}`;
  const callbacks = [...token.callbacks].reverse();

  async function copyUrl() {
    try {
      await navigator.clipboard.writeText(url);
      notify("success", t("findingsPage.oast.copied"));
    } catch {
      notify("error", t("findingsPage.oast.copyError"));
    }
  }

  return (
    <li className="oast-token">
      <div className="oast-token-head">
        <strong>{token.description || t("findingsPage.oast.untitled")}</strong>
        <span className={`status-badge ${token.expired ? "astatus-muted" : "astatus-ok"}`}>
          {t(token.expired ? "findingsPage.oast.expired" : "findingsPage.oast.live")}
        </span>
      </div>

      <div className="oast-url">
        <code>{url}</code>
        <button type="button" className="btn btn-sm btn-ghost" onClick={() => void copyUrl()}>
          <Copy size={14} aria-hidden="true" />
          {t("findingsPage.oast.copy")}
        </button>
      </div>

      <p className="hint">
        {t("findingsPage.oast.meta", {
          expires: formatDateTime(token.expires_at, language),
          author: token.created_by || "-",
          total: token.callback_count,
        })}
      </p>

      {callbacks.length === 0 ? (
        <p className="hint">{t("findingsPage.oast.noCallbacks")}</p>
      ) : (
        <>
          {token.callback_count > callbacks.length && (
            <p className="hint">{t("findingsPage.oast.truncated", { shown: callbacks.length })}</p>
          )}
          <ul className="oast-callbacks">
            {callbacks.map((callback) => {
              const open = openEvidenceId === callback.evidence_id;
              return (
                <li key={callback.evidence_id}>
                  <div className="oast-callback">
                    <span className="method-chip">{callback.method}</span>
                    <span className="oast-callback-path">{callback.path}</span>
                    <span className="hint">
                      {formatTime(callback.ts, language)} · {callback.remote_ip}
                    </span>
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      aria-expanded={open}
                      onClick={() => setOpenEvidenceId(open ? null : callback.evidence_id)}
                    >
                      <FileText size={14} aria-hidden="true" />
                      {t(open ? "findingsPage.oast.hide" : "findingsPage.oast.view")}
                    </button>
                  </div>
                  {open && <EvidenceContent evidenceId={callback.evidence_id} />}
                </li>
              );
            })}
          </ul>
        </>
      )}
    </li>
  );
}

/** Mint OAST callback tokens for an engagement and watch the callbacks they receive. */
export function OastPanel({ engagementId }: { engagementId: string }) {
  const { t } = useTranslation();
  const { notify } = useToast();
  const queryClient = useQueryClient();
  const [description, setDescription] = useState("");
  const [ttlHours, setTtlHours] = useState(24);

  const tokens = useQuery({
    queryKey: ["oast-tokens", engagementId],
    queryFn: () => oastApi.list(engagementId),
    enabled: Boolean(engagementId),
    // Callbacks arrive from outside the console, so poll while any token can still receive one.
    refetchInterval: (query) =>
      query.state.data?.items.some((item) => !item.expired) ? POLL_MS : false,
  });

  const create = useMutation({
    mutationFn: () =>
      oastApi.create(engagementId, { description: description.trim(), ttl_hours: ttlHours }),
    onSuccess: async () => {
      setDescription("");
      notify("success", t("findingsPage.oast.created"));
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["oast-tokens", engagementId] }),
        queryClient.invalidateQueries({ queryKey: ["audit"] }),
      ]);
    },
  });

  function submit(event: FormEvent) {
    event.preventDefault();
    create.mutate();
  }

  return (
    <section className="panel oast-panel" aria-label={t("findingsPage.oast.title")}>
      <div className="panel-head">
        <h2>
          <Radio size={17} aria-hidden="true" />
          {t("findingsPage.oast.title")}
        </h2>
        <span className="panel-sub">{t("findingsPage.oast.subtitle")}</span>
      </div>

      {!engagementId ? (
        <p className="hint">{t("findingsPage.oast.needEngagement")}</p>
      ) : (
        <>
          <form className="oast-form" onSubmit={submit}>
            <div className="field">
              <label htmlFor="oast-description">{t("findingsPage.oast.description")}</label>
              <input
                id="oast-description"
                value={description}
                maxLength={300}
                placeholder={t("findingsPage.oast.descriptionPlaceholder")}
                onChange={(event) => setDescription(event.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="oast-ttl">{t("findingsPage.oast.ttl")}</label>
              <select
                id="oast-ttl"
                value={ttlHours}
                onChange={(event) => setTtlHours(Number(event.target.value))}
              >
                {TTL_HOURS.map((hours) => (
                  <option key={hours} value={hours}>
                    {t("findingsPage.oast.hours", { count: hours })}
                  </option>
                ))}
              </select>
            </div>
            <button type="submit" className="btn btn-secondary" disabled={create.isPending}>
              <Plus size={14} aria-hidden="true" />
              {t("findingsPage.oast.create")}
            </button>
          </form>
          <p className="hint">{t("findingsPage.oast.relayHint")}</p>

          {create.isError && (
            <div className="form-error" role="alert">
              <AlertTriangle size={15} aria-hidden="true" />
              <span>{errorText(create.error, t, "findingsPage.oast.createError")}</span>
            </div>
          )}
          {tokens.isError && (
            <div className="note note-error" role="alert">
              <AlertTriangle size={16} aria-hidden="true" />
              <span>{errorText(tokens.error, t, "findingsPage.oast.loadError")}</span>
            </div>
          )}
          {tokens.isLoading && (
            <div className="empty-inline" aria-busy="true">
              <p>{t("common.loading")}</p>
            </div>
          )}
          {tokens.data &&
            (tokens.data.items.length === 0 ? (
              <p className="hint">{t("findingsPage.oast.empty")}</p>
            ) : (
              <ul className="oast-tokens">
                {tokens.data.items.map((token) => (
                  <TokenCard key={token.id} token={token} />
                ))}
              </ul>
            ))}
        </>
      )}
    </section>
  );
}
