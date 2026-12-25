import { ArrowRight, Eye, EyeOff, KeyRound, ShieldCheck } from "lucide-react";
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";

import { AuthLayout } from "../components/AuthLayout";
import { authApi } from "../lib/endpoints";
import { errorText } from "../lib/errors";
import type { AuthResponse } from "../lib/types";

const USERNAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$/;

export function SetupPage({ onSuccess }: { onSuccess: (response: AuthResponse) => void }) {
  const { t } = useTranslation();
  const [token, setToken] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);
    const trimmedToken = token.trim();
    const trimmedUser = username.trim();
    if (trimmedToken.length < 8) {
      setError(t("auth.setup.errors.token"));
      return;
    }
    if (!USERNAME_RE.test(trimmedUser)) {
      setError(t("auth.setup.errors.username"));
      return;
    }
    if (password.length < 12 || new Set(password).size < 5) {
      setError(t("auth.setup.errors.password"));
      return;
    }
    setSubmitting(true);
    try {
      const response = await authApi.setup({
        setup_token: trimmedToken,
        username: trimmedUser,
        password,
      });
      onSuccess(response);
    } catch (err) {
      setError(errorText(err, t, "auth.setup.error"));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthLayout eyebrow={t("auth.setup.eyebrow")} title={t("auth.setup.title")} subtitle={t("auth.setup.subtitle")}>
      <form className="form" onSubmit={submit} noValidate>
        <div className="field">
          <label htmlFor="setup-token">{t("auth.setup.token")}</label>
          <div className="input-icon">
            <KeyRound size={16} aria-hidden="true" />
            <input
              id="setup-token"
              name="setup_token"
              type="password"
              autoComplete="off"
              spellCheck={false}
              value={token}
              onChange={(event) => setToken(event.target.value)}
              placeholder="••••••••••••••••"
              autoFocus
              required
            />
          </div>
          <p className="hint">{t("auth.setup.tokenHint")}</p>
        </div>

        <div className="field">
          <label htmlFor="setup-username">{t("auth.setup.username")}</label>
          <input
            id="setup-username"
            name="username"
            type="text"
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            value={username}
            onChange={(event) => setUsername(event.target.value)}
            placeholder={t("setup.usernamePlaceholder")}
            required
          />
          <p className="hint">{t("auth.setup.usernameHint")}</p>
        </div>

        <div className="field">
          <label htmlFor="setup-password">{t("auth.setup.password")}</label>
          <div className="input-with-action">
            <input
              id="setup-password"
              name="password"
              type={showPassword ? "text" : "password"}
              autoComplete="new-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              placeholder={t("setup.passwordPlaceholder")}
              required
            />
            <button
              type="button"
              className="input-action"
              onClick={() => setShowPassword((shown) => !shown)}
              aria-label={showPassword ? t("setup.hidePassword") : t("setup.showPassword")}
              title={showPassword ? t("setup.hidePassword") : t("setup.showPassword")}
            >
              {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
            </button>
          </div>
          <p className="hint">{t("auth.setup.passwordHint")}</p>
        </div>

        {error && (
          <div className="form-error" role="alert">
            {error}
          </div>
        )}

        <button type="submit" className="btn btn-primary btn-block" disabled={submitting}>
          {submitting ? t("auth.setup.submitting") : t("auth.setup.submit")}
          {!submitting && <ArrowRight size={16} aria-hidden="true" />}
        </button>

        <p className="auth-note">
          <ShieldCheck size={14} aria-hidden="true" />
          {t("auth.setup.note")}
        </p>
      </form>
    </AuthLayout>
  );
}
