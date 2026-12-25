import { CheckCircle2, LockKeyhole, ShieldCheck } from "lucide-react";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";

import { BrandLockup, BrandMark } from "./Brand";
import { LanguageSwitch } from "./LanguageSwitch";

interface AuthLayoutProps {
  eyebrow: string;
  title: string;
  subtitle: string;
  children: ReactNode;
}

export function AuthLayout({ eyebrow, title, subtitle, children }: AuthLayoutProps) {
  const { t } = useTranslation();
  const points = [
    t("dashboard.safety.item5"),
    t("dashboard.safety.item1"),
    t("dashboard.safety.item4"),
    t("dashboard.safety.item6"),
  ];

  return (
    <div className="auth-shell">
      <aside className="auth-hero">
        <div className="auth-hero-top">
          <BrandLockup />
        </div>
        <div className="auth-hero-main">
          <span className="auth-hero-badge">
            <ShieldCheck size={15} aria-hidden="true" />
            {t("nav.safety")}
          </span>
          <h2 className="hero-title">
            {t("brand.name")}
            <span>.</span>
          </h2>
          <p className="hero-copy">{t("brand.tagline")}</p>
          <div className="hero-points">
            {points.map((point) => (
              <div className="hero-point" key={point}>
                <CheckCircle2 size={17} aria-hidden="true" />
                <span>{point}</span>
              </div>
            ))}
          </div>
        </div>
        <div className="auth-hero-foot">
          <span className="hero-foot-chip">
            <LockKeyhole size={13} aria-hidden="true" />
            {t("brand.localOnly")} · 127.0.0.1
          </span>
          <span>MIT License</span>
        </div>
      </aside>

      <main className="auth-panel">
        <div className="auth-lang">
          <LanguageSwitch />
        </div>
        <div className="auth-card-wrap">
          <div className="auth-mobile-brand">
            <BrandMark size={36} />
            <span>ATREI</span>
          </div>
          <div className="auth-card">
            <span className="eyebrow">{eyebrow}</span>
            <h1>{title}</h1>
            <p className="subtitle">{subtitle}</p>
            {children}
          </div>
          <p className="auth-foot">{t("auth.footer")}</p>
        </div>
      </main>
    </div>
  );
}
