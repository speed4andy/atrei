import { ArrowRight, Eye, EyeOff, ShieldCheck } from "lucide-react";
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";

import { AuthLayout } from "../components/AuthLayout";
import { authApi } from "../lib/endpoints";
import { errorText } from "../lib/errors";
import type { AuthResponse } from "../lib/types";

export function LoginPage({ onSuccess }: { onSuccess: (response: AuthResponse) => void }) {
  const { t } = useTranslation();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);
    if (!username.trim() || !password) {
      setError(t("auth.login.error"));
      return;
    }
    setSubmitting(true);
    try {
      const response = await authApi.login({ username: username.trim(), password });
      onSuccess(response);
    } catch (err) {
      setError(errorText(err, t, "auth.login.error"));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthLayout eyebrow={t("auth.login.eyebrow")} title={t("auth.login.title")} subtitle={t("auth.login.subtitle")}>
      <form className="form" onSubmit={submit} noValidate>
        <div className="field">
          <label htmlFor="login-username">{t("auth.login.username")}</label>
          <input
            id="login-username"
            name="username"
            type="text"
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            value={username}
            onChange={(event) => setUsername(event.target.value)}
            autoFocus
            required
          />
        </div>

        <div className="field">
          <label htmlFor="login-password">{t("auth.login.password")}</label>
          <div className="input-with-action">
            <input
              id="login-password"
              name="password"
              type={showPassword ? "text" : "password"}
              autoComplete="current-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              required
            />
            <button
              type="button"
              className="input-action"
              onClick={() => setShowPassword((shown) => !shown)}
              aria-label={showPassword ? t("login.hidePassword") : t("login.showPassword")}
              title={showPassword ? t("login.hidePassword") : t("login.showPassword")}
            >
              {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
            </button>
          </div>
        </div>

        {error && (
          <div className="form-error" role="alert">
            {error}
          </div>
        )}

        <button type="submit" className="btn btn-primary btn-block" disabled={submitting}>
          {submitting ? t("auth.login.submitting") : t("auth.login.submit")}
          {!submitting && <ArrowRight size={16} aria-hidden="true" />}
        </button>

        <p className="auth-note">
          <ShieldCheck size={14} aria-hidden="true" />
          {t("login.note")}
        </p>
      </form>
    </AuthLayout>
  );
}
