import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";

import { evidenceApi } from "../lib/endpoints";
import { errorText } from "../lib/errors";

export function EvidenceContent({ evidenceId }: { evidenceId: string }) {
  const { t } = useTranslation();
  const content = useQuery({
    queryKey: ["evidence-content", evidenceId],
    queryFn: () => evidenceApi.content(evidenceId),
    retry: false,
    staleTime: 0,
    gcTime: 0,
  });

  return (
    <div className="evidence-content" data-testid="evidence-content">
      {content.isLoading && <p className="hint">{t("findingsPage.evidence.loading")}</p>}
      {content.isError && (
        <p className="form-error" role="alert">
          {errorText(content.error, t, "findingsPage.evidence.loadError")}
        </p>
      )}
      {content.data && <pre className="output-pre">{content.data.content}</pre>}
    </div>
  );
}
