import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  CheckCircle2,
  FlaskConical,
  Play,
  ShieldX,
  Sparkles,
  XCircle,
} from "lucide-react";
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";

import { PageHeader, VerdictBadge } from "../components/ui";
import { engagementsApi, policyApi } from "../lib/endpoints";
import { errorText } from "../lib/errors";
import { formatTime, parseList, parsePorts } from "../lib/format";
import { useLanguage } from "../lib/hooks";
import type { ActionClass, PolicyCheckRequest, PolicyDecision } from "../lib/types";

const ACTION_CLASSES: ActionClass[] = [
  "passive",
  "read_only_probe",
  "active_check",
  "state_changing",
  "prohibited",
];

const METHODS = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];

const RESULT_TITLE_KEYS = {
  allow: "policyPage.result.allowedTitle",
  ask: "policyPage.result.askTitle",
  deny: "policyPage.result.denyTitle",
} as const;

const RESULT_TEXT_KEYS = {
  allow: "policyPage.result.allowedText",
  ask: "policyPage.result.askText",
  deny: "policyPage.result.denyText",
} as const;

interface Preset {
  key: string;
  labelKey: string;
  tool: string;
  actionClass: ActionClass;
  target: string;
  method: string;
  tags: string;
}

const PRESETS: Preset[] = [
  {
    key: "readOnly",
    labelKey: "policyPage.presets.readOnly",
    tool: "curl",
    actionClass: "read_only_probe",
    target: "https://example.com/",
    method: "GET",
    tags: "",
  },
  {
    key: "active",
    labelKey: "policyPage.presets.active",
    tool: "nuclei",
    actionClass: "active_check",
    target: "https://example.com/",
    method: "GET",
    tags: "",
  },
  {
    key: "stateChanging",
    labelKey: "policyPage.presets.stateChanging",
    tool: "curl",
    actionClass: "read_only_probe",
    target: "https://example.com/api/settings",
    method: "POST",
    tags: "",
  },
  {
    key: "prohibitedTag",
    labelKey: "policyPage.presets.prohibitedTag",
    tool: "curl",
    actionClass: "active_check",
    target: "https://example.com/",
    method: "GET",
    tags: "persistence",
  },
  {
    key: "prohibitedTool",
    labelKey: "policyPage.presets.prohibitedTool",
    tool: "hydra",
    actionClass: "prohibited",
    target: "https://example.com/",
    method: "",
    tags: "brute_force",
  },
  {
    key: "metadata",
    labelKey: "policyPage.presets.metadata",
    tool: "curl",
    actionClass: "read_only_probe",
    target: "http://169.254.169.254/latest/meta-data/",
    method: "GET",
    tags: "",
  },
];

export function PolicyPage() {
  const { t } = useTranslation();
  const { language } = useLanguage();
  const queryClient = useQueryClient();

  const rules = useQuery({ queryKey: ["policy", "rules"], queryFn: policyApi.rules, staleTime: 60_000 });
  const engagements = useQuery({ queryKey: ["engagements"], queryFn: engagementsApi.list });

  const [engagementId, setEngagementId] = useState("");
  const [tool, setTool] = useState("curl");
  const [actionClass, setActionClass] = useState<ActionClass>("read_only_probe");
  const [target, setTarget] = useState("https://example.com/");
  const [method, setMethod] = useState("GET");
  const [riskTags, setRiskTags] = useState("");
  const [domains, setDomains] = useState("example.com");
  const [ips, setIps] = useState("");
  const [ports, setPorts] = useState("80, 443");
  const [allowActive, setAllowActive] = useState(true);
  const [engagementStatus, setEngagementStatus] = useState("active");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState<PolicyDecision | null>(null);
  const [resultAt, setResultAt] = useState("");

  const manual = engagementId === "";

  const applyPreset = (preset: Preset) => {
    setEngagementId("");
    setTool(preset.tool);
    setActionClass(preset.actionClass);
    setTarget(preset.target);
    setMethod(preset.method);
    setRiskTags(preset.tags);
    setDomains("example.com");
    setIps("");
    setPorts("80, 443");
    setAllowActive(true);
    setEngagementStatus("active");
    setError(null);
  };

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);
    if (!tool.trim()) {
      setError(t("policyPage.form.errorTool"));
      return;
    }
    const payload: PolicyCheckRequest = {
      action: {
        tool: tool.trim(),
        action_class: actionClass,
        target: target.trim() || undefined,
        method: method || undefined,
        risk_tags: parseList(riskTags),
      },
    };
    if (engagementId) {
      payload.engagement_id = engagementId;
    } else {
      const parsedPorts = parsePorts(ports);
      if (parsedPorts === null) {
        setError(t("policyPage.form.errorPorts"));
        return;
      }
      const parsedDomains = parseList(domains);
      const parsedIps = parseList(ips);
      if (parsedDomains.length === 0 && parsedIps.length === 0) {
        setError(t("policyPage.form.errorScope"));
        return;
      }
      payload.scope = {
        domains: parsedDomains,
        ips: parsedIps,
        ports: parsedPorts,
        excluded_domains: [],
        excluded_ips: [],
        allow_active_checks: allowActive,
      };
      payload.engagement_status = engagementStatus;
    }

    setSubmitting(true);
    try {
      const decision = await policyApi.check(payload);
      setResult(decision);
      setResultAt(new Date().toISOString());
      void queryClient.invalidateQueries({ queryKey: ["audit"] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
    } catch (err) {
      setError(errorText(err, t, "policyPage.checkError"));
    } finally {
      setSubmitting(false);
    }
  };

  const VerdictIcon =
    result?.verdict === "allow"
      ? CheckCircle2
      : result?.verdict === "ask"
        ? AlertTriangle
        : ShieldX;

  return (
    <>
      <PageHeader title={t("policyPage.title")} subtitle={t("policyPage.subtitle")} />

      <section className="preset-bar" aria-label={t("policyPage.presets.title")}>
        <span className="preset-label">
          <Sparkles size={14} aria-hidden="true" />
          {t("policyPage.presets.title")}
        </span>
        <div className="preset-buttons">
          {PRESETS.map((preset) => (
            <button
              key={preset.key}
              type="button"
              className="preset-chip"
              onClick={() => applyPreset(preset)}
            >
              {t(preset.labelKey)}
            </button>
          ))}
        </div>
      </section>

      <div className="policy-layout">
        <section className="panel">
          <div className="panel-head">
            <h2>
              <FlaskConical size={17} aria-hidden="true" />
              {t("policyPage.form.title")}
            </h2>
          </div>

          <form className="form" onSubmit={submit} noValidate>
            <div className="field">
              <label htmlFor="policy-engagement">{t("policyPage.form.engagement")}</label>
              <select
                id="policy-engagement"
                value={engagementId}
                onChange={(event) => setEngagementId(event.target.value)}
              >
                <option value="">{t("policyPage.form.noEngagement")}</option>
                {(engagements.data?.items ?? []).map((engagement) => (
                  <option key={engagement.id} value={engagement.id}>
                    {engagement.name} · {t(`status.${engagement.status}`)}
                  </option>
                ))}
              </select>
              <p className="hint">{t("policyPage.form.engagementHint")}</p>
            </div>

            <div className="field-grid two">
              <div className="field">
                <label htmlFor="policy-tool">{t("policyPage.form.tool")}</label>
                <input
                  id="policy-tool"
                  value={tool}
                  onChange={(event) => setTool(event.target.value)}
                  placeholder={t("policyPage.form.toolPlaceholder")}
                  spellCheck={false}
                />
              </div>
              <div className="field">
                <label htmlFor="policy-class">{t("policyPage.form.actionClass")}</label>
                <select
                  id="policy-class"
                  value={actionClass}
                  onChange={(event) => setActionClass(event.target.value as ActionClass)}
                >
                  {ACTION_CLASSES.map((item) => (
                    <option key={item} value={item}>
                      {t(`class.${item}`)} — {item}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="field">
              <label htmlFor="policy-target">{t("policyPage.form.target")}</label>
              <input
                id="policy-target"
                value={target}
                onChange={(event) => setTarget(event.target.value)}
                placeholder={t("policyPage.form.targetPlaceholder")}
                spellCheck={false}
              />
            </div>

            <div className="field-grid two">
              <div className="field">
                <label htmlFor="policy-method">{t("policyPage.form.method")}</label>
                <select
                  id="policy-method"
                  value={method}
                  onChange={(event) => setMethod(event.target.value)}
                >
                  <option value="">{t("policyPage.form.methodNone")}</option>
                  {METHODS.map((item) => (
                    <option key={item} value={item}>
                      {item}
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label htmlFor="policy-tags">{t("policyPage.form.tags")}</label>
                <input
                  id="policy-tags"
                  value={riskTags}
                  onChange={(event) => setRiskTags(event.target.value)}
                  placeholder={t("policyPage.form.tagsPlaceholder")}
                  spellCheck={false}
                />
              </div>
            </div>
            <p className="hint">{t("policyPage.form.tagsHint")}</p>

            {manual && (
              <fieldset className="form-section">
                <legend>{t("form.sections.scope")}</legend>
                <div className="field-grid two">
                  <div className="field">
                    <label htmlFor="policy-domains">{t("policyPage.form.domains")}</label>
                    <input
                      id="policy-domains"
                      value={domains}
                      onChange={(event) => setDomains(event.target.value)}
                      placeholder={t("policyPage.form.domainsPlaceholder")}
                      spellCheck={false}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="policy-ips">{t("policyPage.form.ips")}</label>
                    <input
                      id="policy-ips"
                      value={ips}
                      onChange={(event) => setIps(event.target.value)}
                      placeholder={t("policyPage.form.ipsPlaceholder")}
                      spellCheck={false}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="policy-ports">{t("policyPage.form.ports")}</label>
                    <input
                      id="policy-ports"
                      value={ports}
                      onChange={(event) => setPorts(event.target.value)}
                      placeholder={t("policyPage.form.portsPlaceholder")}
                      spellCheck={false}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="policy-status">{t("policyPage.form.status")}</label>
                    <select
                      id="policy-status"
                      value={engagementStatus}
                      onChange={(event) => setEngagementStatus(event.target.value)}
                    >
                      {["active", "draft", "paused", "completed", "archived"].map((item) => (
                        <option key={item} value={item}>
                          {t(`status.${item as "draft"}`)}
                        </option>
                      ))}
                    </select>
                    <p className="hint">{t("policyPage.form.statusHint")}</p>
                  </div>
                </div>
                <label className="checkbox-field" htmlFor="policy-active">
                  <input
                    id="policy-active"
                    type="checkbox"
                    checked={allowActive}
                    onChange={(event) => setAllowActive(event.target.checked)}
                  />
                  <span>{t("policyPage.form.activeChecks")}</span>
                </label>
              </fieldset>
            )}

            {error && (
              <div className="form-error" role="alert">
                <XCircle size={15} aria-hidden="true" />
                {error}
              </div>
            )}

            <button type="submit" className="btn btn-primary btn-block" disabled={submitting}>
              <Play size={15} aria-hidden="true" />
              {submitting ? t("policyPage.form.submitting") : t("policyPage.form.submit")}
            </button>
          </form>
        </section>

        <div className="policy-side">
          <section className={`panel result-panel${result ? ` result-${result.verdict}` : ""}`}>
            <div className="panel-head">
              <h2>{t("policyPage.result.title")}</h2>
            </div>

            {!result ? (
              <div className="empty-inline">
                <h3>{t("policyPage.result.emptyTitle")}</h3>
                <p>{t("policyPage.result.emptyText")}</p>
              </div>
            ) : (
              <div className="result-body" aria-live="polite">
                <div className="result-verdict-row">
                  <span className={`result-icon result-icon-${result.verdict}`}>
                    <VerdictIcon size={26} aria-hidden="true" />
                  </span>
                  <div>
                    <VerdictBadge verdict={result.verdict} />
                    <h3>{t(RESULT_TITLE_KEYS[result.verdict])}</h3>
                  </div>
                </div>
                <p className="result-text">{t(RESULT_TEXT_KEYS[result.verdict])}</p>

                <dl className="result-meta">
                  <div>
                    <dt>{t("policyPage.result.rule")}</dt>
                    <dd>
                      <code>{result.rule_id}</code>
                    </dd>
                  </div>
                  <div>
                    <dt>{t("policyPage.result.actionClass")}</dt>
                    <dd>
                      {t(`class.${result.action_class}`)}{" "}
                      <span className="muted">({result.action_class})</span>
                    </dd>
                  </div>
                  <div>
                    <dt>{t("policyPage.result.evaluatedAt")}</dt>
                    <dd>{formatTime(resultAt, language)}</dd>
                  </div>
                </dl>

                <p className="result-reason">{result.reason}</p>

                <div
                  className={`approval-note ${
                    result.requires_approval ? "approval-yes" : "approval-no"
                  }`}
                >
                  {result.requires_approval
                    ? t("policyPage.result.approvalRequired")
                    : t("policyPage.result.noApprovalNeeded")}
                </div>
              </div>
            )}
          </section>

          <section className="panel">
            <div className="panel-head">
              <div>
                <h2>{t("policyPage.rules.title")}</h2>
                <p className="panel-sub">{t("policyPage.rules.subtitle")}</p>
              </div>
            </div>

            {rules.isLoading && <p className="muted">{t("policyPage.rules.loading")}</p>}
            {rules.isError && (
              <div className="note note-error" role="alert">
                <AlertTriangle size={16} aria-hidden="true" />
                <span>{errorText(rules.error, t, "policyPage.loadError")}</span>
              </div>
            )}
            {rules.data && (
              <>
                <ul className="rules-list">
                  {rules.data.rules.map((rule) => (
                    <li key={rule.id}>
                      <VerdictBadge verdict={rule.verdict} />
                      <div>
                        <strong>{rule.title}</strong>
                        <span className="rule-id">{rule.id}</span>
                        <p>{rule.description}</p>
                      </div>
                    </li>
                  ))}
                </ul>
                <div className="rule-tags">
                  <div>
                    <span className="detail-label">{t("policyPage.rules.prohibitedTags")}</span>
                    <div className="tag-row">
                      {rules.data.prohibited_tags.map((tag) => (
                        <code className="tag tag-danger" key={tag}>
                          {tag}
                        </code>
                      ))}
                    </div>
                  </div>
                  <div>
                    <span className="detail-label">{t("policyPage.rules.prohibitedTools")}</span>
                    <div className="tag-row">
                      {rules.data.prohibited_tools.map((item) => (
                        <code className="tag tag-danger" key={item}>
                          {item}
                        </code>
                      ))}
                    </div>
                  </div>
                </div>
              </>
            )}
          </section>
        </div>
      </div>
    </>
  );
}
