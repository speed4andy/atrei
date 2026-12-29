import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";

import { memoryApi } from "../lib/endpoints";
import { errorText } from "../lib/errors";
import { formatDateTime } from "../lib/format";
import { useLanguage } from "../lib/hooks";
import type { MemoryCreate } from "../lib/types";
import { useToast } from "./Toast";

/** Operator notes (engagement memory) that the agent planner receives as context. */
export function EngagementNotes({ engagementId }: { engagementId: string }) {
  const { t } = useTranslation();
  const { language } = useLanguage();
  const { notify } = useToast();
  const queryClient = useQueryClient();
  const [title, setTitle] = useState("");
  const [content, setContent] = useState("");
  const [pinned, setPinned] = useState(false);
  const queryKey = ["memories", engagementId];
  const fieldId = (name: string) => `note-${name}-${engagementId}`;

  const list = useQuery({ queryKey, queryFn: () => memoryApi.list(engagementId) });

  const refresh = () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey }),
      queryClient.invalidateQueries({ queryKey: ["audit"] }),
      queryClient.invalidateQueries({ queryKey: ["dashboard"] }),
    ]);

  const create = useMutation({
    mutationFn: (payload: MemoryCreate) => memoryApi.create(engagementId, payload),
    onSuccess: async () => {
      setTitle("");
      setContent("");
      setPinned(false);
      await refresh();
      notify("success", t("memory.toast.created"));
    },
    onError: (error) => notify("error", errorText(error, t, "memory.error.save")),
  });

  const remove = useMutation({
    mutationFn: (id: string) => memoryApi.remove(id),
    onSuccess: async () => {
      await refresh();
      notify("success", t("memory.toast.deleted"));
    },
    onError: (error) => notify("error", errorText(error, t, "memory.error.delete")),
  });

  const canSubmit = title.trim() !== "" && content.trim() !== "" && !create.isPending;

  return (
    <section className="notes-panel" aria-label={t("memory.title")}>
      <div>
        <h3>{t("memory.title")}</h3>
        <p className="hint">{t("memory.hint")}</p>
      </div>

      {list.isLoading && <p className="hint">{t("memory.loading")}</p>}
      {list.isError && (
        <div className="note note-error" role="alert">
          <span>{errorText(list.error, t, "memory.error.load")}</span>
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => void list.refetch()}>
            {t("common.retry")}
          </button>
        </div>
      )}
      {list.isSuccess && list.data.items.length === 0 && (
        <p className="hint">{t("memory.empty")}</p>
      )}

      {list.isSuccess && list.data.items.length > 0 && (
        <ul className="notes-list">
          {list.data.items.map((item) => (
            <li className="notes-item" key={item.id}>
              <div className="notes-item-head">
                <strong>{item.title}</strong>
                {item.pinned && <span className="chip chip-domain">{t("memory.pinned")}</span>}
                <span className="detail-sub">
                  {item.created_by && `${item.created_by} · `}
                  {formatDateTime(item.created_at, language)}
                </span>
                <button
                  type="button"
                  className="btn btn-sm btn-danger-ghost"
                  aria-label={t("memory.deleteNamed", { title: item.title })}
                  disabled={remove.isPending}
                  onClick={() => {
                    if (window.confirm(t("memory.confirmDelete", { title: item.title }))) {
                      remove.mutate(item.id);
                    }
                  }}
                >
                  <Trash2 size={14} aria-hidden="true" />
                  {t("memory.delete")}
                </button>
              </div>
              <p>{item.content}</p>
            </li>
          ))}
        </ul>
      )}

      <form
        className="notes-form"
        onSubmit={(event) => {
          event.preventDefault();
          if (canSubmit) {
            create.mutate({ title, content, pinned });
          }
        }}
      >
        <div className="field">
          <label htmlFor={fieldId("title")}>{t("memory.noteTitle")}</label>
          <input
            id={fieldId("title")}
            value={title}
            maxLength={200}
            onChange={(event) => setTitle(event.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor={fieldId("content")}>{t("memory.content")}</label>
          <textarea
            id={fieldId("content")}
            value={content}
            rows={3}
            maxLength={4000}
            onChange={(event) => setContent(event.target.value)}
          />
        </div>
        <label className="checkbox-field" htmlFor={fieldId("pinned")}>
          <input
            id={fieldId("pinned")}
            type="checkbox"
            checked={pinned}
            onChange={(event) => setPinned(event.target.checked)}
          />
          <span>
            <strong>{t("memory.pin")}</strong>
            <span className="hint">{t("memory.pinHint")}</span>
          </span>
        </label>
        <button type="submit" className="btn btn-secondary btn-sm" disabled={!canSubmit}>
          <Plus size={14} aria-hidden="true" />
          {t("memory.add")}
        </button>
      </form>
    </section>
  );
}
