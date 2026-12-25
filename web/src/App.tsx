import { useQuery, useQueryClient, type Query } from "@tanstack/react-query";
import { AlertTriangle, RefreshCw, ServerCrash } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import { AppShell, type RouteName } from "./components/AppShell";
import { BrandMark } from "./components/Brand";
import { useToast } from "./components/Toast";
import { ApiError } from "./lib/api";
import { authApi } from "./lib/endpoints";
import { errorText } from "./lib/errors";
import type { AuthResponse, AuthStatus } from "./lib/types";
import { AgentPage } from "./pages/AgentPage";
import { AuditPage } from "./pages/AuditPage";
import { DashboardPage } from "./pages/DashboardPage";
import { EngagementsPage } from "./pages/EngagementsPage";
import { FindingsPage } from "./pages/FindingsPage";
import { LoginPage } from "./pages/LoginPage";
import { PolicyPage } from "./pages/PolicyPage";
import { RunsPage } from "./pages/RunsPage";
import { SetupPage } from "./pages/SetupPage";

const ROUTES: RouteName[] = [
  "dashboard",
  "engagements",
  "runs",
  "findings",
  "agent",
  "policy",
  "audit",
];

function parseRoute(hash: string): RouteName {
  const cleaned = hash.replace(/^#\/?/, "").split(/[?/]/)[0] ?? "";
  return ROUTES.includes(cleaned as RouteName) ? (cleaned as RouteName) : "dashboard";
}

function navigate(route: RouteName): void {
  if (window.location.hash !== `#/${route}`) {
    window.location.hash = `#/${route}`;
  }
}

function isAuthQuery(query: Query): boolean {
  return query.queryKey[0] === "auth";
}

export function App() {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const { notify } = useToast();
  const [route, setRoute] = useState<RouteName>(() => parseRoute(window.location.hash));
  const [runsEngagementId, setRunsEngagementId] = useState<string | null>(null);
  const [findingsEngagementId, setFindingsEngagementId] = useState<string | null>(null);
  const [loggingOut, setLoggingOut] = useState(false);

  const auth = useQuery({
    queryKey: ["auth", "status"],
    queryFn: authApi.status,
    retry: false,
    staleTime: 0,
    refetchOnWindowFocus: true,
  });

  useEffect(() => {
    const onHashChange = () => setRoute(parseRoute(window.location.hash));
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  useEffect(() => {
    const onUnauthorized = () => {
      queryClient.removeQueries({ predicate: (query) => !isAuthQuery(query) });
      queryClient.setQueryData<AuthStatus>(["auth", "status"], (current) => ({
        initialized: current?.initialized ?? true,
        authenticated: false,
        user: null,
      }));
    };
    window.addEventListener("atrei:unauthorized", onUnauthorized);
    return () => window.removeEventListener("atrei:unauthorized", onUnauthorized);
  }, [queryClient]);

  const go = useCallback((next: RouteName, engagementId?: string) => {
    if (next === "runs") {
      setRunsEngagementId(engagementId ?? null);
    }
    if (next === "findings") {
      setFindingsEngagementId(engagementId ?? null);
    }
    setRoute(next);
    navigate(next);
  }, []);

  const handleAuthed = useCallback(
    (response: AuthResponse) => {
      queryClient.removeQueries({ predicate: (query) => !isAuthQuery(query) });
      queryClient.setQueryData<AuthStatus>(["auth", "status"], {
        initialized: true,
        authenticated: true,
        user: response.user,
      });
      go("dashboard");
    },
    [go, queryClient],
  );

  const handleLogout = async () => {
    setLoggingOut(true);
    try {
      await authApi.logout();
    } catch (error) {
      if (!(error instanceof ApiError && error.status === 401)) {
        notify("error", errorText(error, t, "errors.network"));
        setLoggingOut(false);
        return;
      }
    }
    setLoggingOut(false);
    queryClient.removeQueries({ predicate: (query) => !isAuthQuery(query) });
    queryClient.setQueryData<AuthStatus>(["auth", "status"], {
      initialized: true,
      authenticated: false,
      user: null,
    });
    window.location.hash = "";
  };

  if (auth.isPending) {
    return (
      <div className="splash" role="status" aria-live="polite">
        <BrandMark size={54} />
        <span className="splash-name">ATREI</span>
        <span className="splash-text">{t("auth.loading")}</span>
        <span className="splash-bar" aria-hidden="true" />
      </div>
    );
  }

  if (auth.isError) {
    return (
      <div className="splash">
        <div className="splash-card" role="alert">
          <span className="splash-icon">
            <ServerCrash size={26} aria-hidden="true" />
          </span>
          <h1>{t("auth.connectionTitle")}</h1>
          <p>{errorText(auth.error, t, "auth.connectionText")}</p>
          <p className="hint">{t("auth.connectionText")}</p>
          <button type="button" className="btn btn-primary" onClick={() => void auth.refetch()}>
            <RefreshCw size={15} aria-hidden="true" />
            {t("auth.retry")}
          </button>
        </div>
      </div>
    );
  }

  const status = auth.data;
  if (!status) {
    return null;
  }

  if (!status.authenticated || !status.user) {
    if (!status.initialized) {
      return <SetupPage onSuccess={handleAuthed} />;
    }
    return <LoginPage onSuccess={handleAuthed} />;
  }

  return (
    <AppShell
      user={status.user}
      route={route}
      loggingOut={loggingOut}
      onNavigate={go}
      onLogout={() => void handleLogout()}
    >
      {route === "dashboard" && <DashboardPage onNavigate={go} />}
      {route === "engagements" && (
        <EngagementsPage
          onStartRecon={(engagementId) => go("runs", engagementId)}
          onOpenFindings={(engagementId) => go("findings", engagementId)}
        />
      )}
      {route === "runs" && (
        <RunsPage
          initialEngagementId={runsEngagementId}
          onOpenFindings={(engagementId) => go("findings", engagementId)}
        />
      )}
      {route === "findings" && <FindingsPage initialEngagementId={findingsEngagementId} />}
      {route === "agent" && <AgentPage />}
      {route === "policy" && <PolicyPage />}
      {route === "audit" && <AuditPage />}
      {auth.isFetching && !auth.isStale && (
        <span className="sr-only" role="status">
          <AlertTriangle size={12} aria-hidden="true" />
        </span>
      )}
    </AppShell>
  );
}
