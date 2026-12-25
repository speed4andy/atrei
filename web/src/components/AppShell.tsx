import {
  Activity,
  BookLock,
  Bot,
  Bug,
  ChevronRight,
  LogOut,
  Menu,
  Radar,
  ShieldCheck,
} from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";

import { BrandLockup, BrandMark } from "./Brand";
import { LanguageSwitch } from "./LanguageSwitch";
import { systemApi } from "../lib/endpoints";
import type { AuthUser } from "../lib/types";

export type RouteName =
  | "dashboard"
  | "engagements"
  | "runs"
  | "findings"
  | "agent"
  | "policy"
  | "audit";

const NAV: Array<{ route: RouteName; labelKey: string; icon: typeof Activity }> = [
  { route: "dashboard", labelKey: "nav.dashboard", icon: Activity },
  { route: "engagements", labelKey: "nav.engagements", icon: ShieldCheck },
  { route: "runs", labelKey: "nav.runs", icon: Radar },
  { route: "findings", labelKey: "nav.findings", icon: Bug },
  { route: "agent", labelKey: "nav.agent", icon: Bot },
  { route: "policy", labelKey: "nav.policy", icon: BookLock },
  { route: "audit", labelKey: "nav.audit", icon: ChevronRight },
];

interface AppShellProps {
  user: AuthUser;
  route: RouteName;
  loggingOut: boolean;
  onNavigate: (route: RouteName) => void;
  onLogout: () => void;
  children: ReactNode;
}

export function AppShell({
  user,
  route,
  loggingOut,
  onNavigate,
  onLogout,
  children,
}: AppShellProps) {
  const { t } = useTranslation();
  const [menuOpen, setMenuOpen] = useState(false);
  const health = useQuery({
    queryKey: ["health"],
    queryFn: systemApi.health,
    staleTime: Infinity,
  });
  const version = health.data?.version ?? "0.1.0";

  const go = (next: RouteName) => {
    setMenuOpen(false);
    onNavigate(next);
  };

  return (
    <div className="app-shell">
      <button
        type="button"
        className="mobile-menu-button"
        aria-label={t("nav.workspace")}
        aria-expanded={menuOpen}
        onClick={() => setMenuOpen((open) => !open)}
      >
        <Menu size={20} aria-hidden="true" />
        <BrandMark size={26} />
        <span>ATREI</span>
      </button>

      <aside className={`sidebar${menuOpen ? " open" : ""}`}>
        <div className="sidebar-brand">
          <BrandLockup />
        </div>

        <nav className="sidebar-nav" aria-label={t("nav.workspace")}>
          <span className="nav-label">{t("nav.workspace")}</span>
          {NAV.map(({ route: itemRoute, labelKey, icon: Icon }) => (
            <button
              key={itemRoute}
              type="button"
              className={`nav-item${route === itemRoute ? " active" : ""}`}
              aria-current={route === itemRoute ? "page" : undefined}
              onClick={() => go(itemRoute)}
            >
              <Icon size={17} aria-hidden="true" />
              <span>{t(labelKey)}</span>
            </button>
          ))}
        </nav>

        <div className="sidebar-safety">
          <div className="sidebar-safety-head">
            <ShieldCheck size={15} aria-hidden="true" />
            <span>{t("nav.safety")}</span>
          </div>
          <p>{t("dashboard.safety.note")}</p>
        </div>

        <div className="sidebar-foot">
          <div className="user-card">
            <span className="user-avatar" aria-hidden="true">
              {user.username.slice(0, 1).toUpperCase()}
            </span>
            <div className="user-meta">
              <span className="user-caption">{t("nav.signedInAs")}</span>
              <span className="user-name">{user.username}</span>
            </div>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-block"
            onClick={onLogout}
            disabled={loggingOut}
          >
            <LogOut size={15} aria-hidden="true" />
            {t("nav.logout")}
          </button>
          <div className="sidebar-foot-row">
            <span className="version-chip">{t("brand.version", { version })}</span>
            <LanguageSwitch />
          </div>
        </div>
      </aside>

      {menuOpen && (
        <div
          className="sidebar-backdrop"
          role="presentation"
          onClick={() => setMenuOpen(false)}
        />
      )}

      <main className="content">
        <div className="content-inner">{children}</div>
      </main>
    </div>
  );
}
