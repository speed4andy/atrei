import { AlertTriangle, ArrowRight, ChevronDown, ShieldCheck } from "lucide-react";
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";

import { engagementsApi } from "../lib/endpoints";
import { errorText } from "../lib/errors";
import { localInputToIso, parseList, parsePorts, toLocalInputValue } from "../lib/format";
import type { Engagement } from "../lib/types";

interface EngagementFormProps {
  onCreated: (engagement: Engagement) => void;
  onCancel: () => void;
}

function defaultStart(): string {
  return toLocalInputValue(new Date());
}

function defaultEnd(): string {
  return toLocalInputValue(new Date(Date.now() + 7 * 24 * 60 * 60 * 1000));
}

export function EngagementForm({ onCreated, onCancel }: EngagementFormProps) {
  const { t } = useTranslation();
  const [name, setName] = useState("");
  const [client, setClient] = useState("");
  const [description, setDescription] = useState("");
  const [authorizationRef, setAuthorizationRef] = useState("");
  const [authorizedBy, setAuthorizedBy] = useState("");
  const [validFrom, setValidFrom] = useState(defaultStart);
  const [validUntil, setValidUntil] = useState(defaultEnd);
  const [domains, setDomains] = useState("");
  const [ips, setIps] = useState("");
  const [ports, setPorts] = useState("80, 443");
  const [excludedDomains, setExcludedDomains] = useState("");
  const [excludedIps, setExcludedIps] = useState("");
  const [tools, setTools] = useState("");
  const [allowActive, setAllowActive] = useState(false);
  const [rateLimit, setRateLimit] = useState("2");
  const [advanced, setAdvanced] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);

    if (
      !name.trim() ||
      !authorizationRef.trim() ||
      !authorizedBy.trim() ||
      !validFrom ||
      !validUntil
    ) {
      setError(t("form.error.required"));
      return;
    }
    const fromIso = localInputToIso(validFrom);
    const untilIso = localInputToIso(validUntil);
    if (!fromIso || !untilIso || new Date(untilIso).getTime() <= new Date(fromIso).getTime()) {
      setError(t("form.error.window"));
      return;
    }
    const parsedPorts = parsePorts(ports);
    if (parsedPorts === null) {
      setError(t("form.error.ports"));
      return;
    }
    const parsedRate = Number(rateLimit);
    if (!Number.isFinite(parsedRate) || parsedRate < 0.1 || parsedRate > 50) {
      setError(t("form.error.rate"));
      return;
    }

    setSubmitting(true);
    try {
      const created = await engagementsApi.create({
        name: name.trim(),
        client: client.trim(),
        description: description.trim(),
        authorization_ref: authorizationRef.trim(),
        authorized_by: authorizedBy.trim(),
        valid_from: fromIso,
        valid_until: untilIso,
        allow_active_checks: allowActive,
        rate_limit_rps: parsedRate,
        in_scope_domains: parseList(domains),
        in_scope_ips: parseList(ips),
        allowed_ports: parsedPorts,
        excluded_domains: parseList(excludedDomains),
        excluded_ips: parseList(excludedIps),
        allowed_tools: parseList(tools),
      });
      onCreated(created);
    } catch (err) {
      setError(errorText(err, t, "form.error.request"));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section className="panel form-panel">
      <div className="panel-head">
        <div>
          <h2>{t("form.title")}</h2>
          <p className="panel-sub">{t("form.subtitle")}</p>
        </div>
      </div>

      <form className="form form-grid" onSubmit={submit} noValidate>
        <fieldset className="form-section">
          <legend>{t("form.sections.basics")}</legend>
          <div className="field">
            <label htmlFor="eng-name">
              {t("form.name")} <span className="req">*</span>
            </label>
            <input
              id="eng-name"
              value={name}
              onChange={(event) => setName(event.target.value)}
              placeholder={t("form.namePlaceholder")}
              maxLength={120}
              required
              autoFocus
            />
          </div>
          <div className="field-grid two">
            <div className="field">
              <label htmlFor="eng-client">{t("form.client")}</label>
              <input
                id="eng-client"
                value={client}
                onChange={(event) => setClient(event.target.value)}
                placeholder={t("form.clientPlaceholder")}
                maxLength={120}
              />
            </div>
            <div className="field">
              <label htmlFor="eng-rate">{t("form.rateLimit")}</label>
              <input
                id="eng-rate"
                type="number"
                min={0.1}
                max={50}
                step={0.1}
                value={rateLimit}
                onChange={(event) => setRateLimit(event.target.value)}
              />
              <p className="hint">{t("form.rateLimitHint")}</p>
            </div>
          </div>
          <div className="field">
            <label htmlFor="eng-description">{t("form.description")}</label>
            <textarea
              id="eng-description"
              rows={2}
              value={description}
              onChange={(event) => setDescription(event.target.value)}
              placeholder={t("form.descriptionPlaceholder")}
              maxLength={4000}
            />
          </div>
        </fieldset>

        <fieldset className="form-section">
          <legend>{t("form.sections.authorization")}</legend>
          <div className="field-grid two">
            <div className="field">
              <label htmlFor="eng-auth-ref">
                {t("form.authorizationRef")} <span className="req">*</span>
              </label>
              <input
                id="eng-auth-ref"
                value={authorizationRef}
                onChange={(event) => setAuthorizationRef(event.target.value)}
                placeholder={t("form.authorizationRefPlaceholder")}
                maxLength={200}
                required
              />
            </div>
            <div className="field">
              <label htmlFor="eng-auth-by">
                {t("form.authorizedBy")} <span className="req">*</span>
              </label>
              <input
                id="eng-auth-by"
                value={authorizedBy}
                onChange={(event) => setAuthorizedBy(event.target.value)}
                placeholder={t("form.authorizedByPlaceholder")}
                maxLength={160}
                required
              />
            </div>
            <div className="field">
              <label htmlFor="eng-valid-from">
                {t("form.validFrom")} <span className="req">*</span>
              </label>
              <input
                id="eng-valid-from"
                type="datetime-local"
                value={validFrom}
                onChange={(event) => setValidFrom(event.target.value)}
                required
              />
            </div>
            <div className="field">
              <label htmlFor="eng-valid-until">
                {t("form.validUntil")} <span className="req">*</span>
              </label>
              <input
                id="eng-valid-until"
                type="datetime-local"
                value={validUntil}
                onChange={(event) => setValidUntil(event.target.value)}
                required
              />
            </div>
          </div>
          <p className="hint">{t("form.timezoneHint")}</p>
        </fieldset>

        <fieldset className="form-section">
          <legend>{t("form.sections.scope")}</legend>
          <div className="field-grid two">
            <div className="field">
              <label htmlFor="eng-domains">{t("form.domains")}</label>
              <textarea
                id="eng-domains"
                rows={3}
                value={domains}
                onChange={(event) => setDomains(event.target.value)}
                placeholder={t("form.domainsPlaceholder")}
                spellCheck={false}
              />
              <p className="hint">{t("form.domainsHint")}</p>
            </div>
            <div className="field">
              <label htmlFor="eng-ips">{t("form.ips")}</label>
              <textarea
                id="eng-ips"
                rows={3}
                value={ips}
                onChange={(event) => setIps(event.target.value)}
                placeholder={t("form.ipsPlaceholder")}
                spellCheck={false}
              />
              <p className="hint">{t("form.ipsHint")}</p>
            </div>
          </div>
          <div className="field-grid two">
            <div className="field">
              <label htmlFor="eng-ports">{t("form.ports")}</label>
              <input
                id="eng-ports"
                value={ports}
                onChange={(event) => setPorts(event.target.value)}
                placeholder={t("form.portsPlaceholder")}
                spellCheck={false}
              />
              <p className="hint">{t("form.portsHint")}</p>
            </div>
            <label className="checkbox-field" htmlFor="eng-active">
              <input
                id="eng-active"
                type="checkbox"
                checked={allowActive}
                onChange={(event) => setAllowActive(event.target.checked)}
              />
              <span>
                <strong>{t("form.allowActive")}</strong>
                <span className="hint">{t("form.allowActiveHint")}</span>
              </span>
            </label>
          </div>
        </fieldset>

        <div className="form-advanced">
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            aria-expanded={advanced}
            onClick={() => setAdvanced((open) => !open)}
          >
            <ChevronDown size={15} aria-hidden="true" className={advanced ? "rotated" : ""} />
            {t("form.advancedToggle")}
          </button>
        </div>

        {advanced && (
          <fieldset className="form-section">
            <legend>{t("form.sections.advanced")}</legend>
            <div className="field-grid two">
              <div className="field">
                <label htmlFor="eng-excluded-domains">{t("form.excludedDomains")}</label>
                <textarea
                  id="eng-excluded-domains"
                  rows={2}
                  value={excludedDomains}
                  onChange={(event) => setExcludedDomains(event.target.value)}
                  placeholder={t("form.excludedDomainsPlaceholder")}
                  spellCheck={false}
                />
                <p className="hint">{t("form.excludedDomainsHint")}</p>
              </div>
              <div className="field">
                <label htmlFor="eng-excluded-ips">{t("form.excludedIps")}</label>
                <textarea
                  id="eng-excluded-ips"
                  rows={2}
                  value={excludedIps}
                  onChange={(event) => setExcludedIps(event.target.value)}
                  placeholder={t("form.excludedIpsPlaceholder")}
                  spellCheck={false}
                />
              </div>
              <div className="field">
                <label htmlFor="eng-tools">{t("form.tools")}</label>
                <input
                  id="eng-tools"
                  value={tools}
                  onChange={(event) => setTools(event.target.value)}
                  placeholder={t("form.toolsPlaceholder")}
                  spellCheck={false}
                />
                <p className="hint">{t("form.toolsHint")}</p>
              </div>
            </div>
          </fieldset>
        )}

        {error && (
          <div className="form-error" role="alert">
            <AlertTriangle size={15} aria-hidden="true" />
            {error}
          </div>
        )}

        <div className="form-actions">
          <button type="button" className="btn btn-ghost" onClick={onCancel} disabled={submitting}>
            {t("form.cancel")}
          </button>
          <button type="submit" className="btn btn-primary" disabled={submitting}>
            {!submitting && <ShieldCheck size={16} aria-hidden="true" />}
            {submitting ? t("form.submitting") : t("form.submit")}
            {!submitting && <ArrowRight size={15} aria-hidden="true" />}
          </button>
        </div>
      </form>
    </section>
  );
}
