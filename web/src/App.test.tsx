import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import i18n from "./i18n";
import {
  adminUser,
  askDecisionFixture,
  auditEntriesFixture,
  auditVerifyFixture,
  agentApprovalFixture,
  agentDetailFixture,
  agentEventFixture,
  agentRunFixture,
  authedStatus,
  coverageEntryFixture,
  coverageReportFixture,
  egressListFixture,
  engagementFixture,
  evidenceContentFixture,
  evidenceVerificationFixture,
  findingDetailFixture,
  findingFixture,
  findingListFixture,
  llmProfileFixture,
  mockFetch,
  policyRulesFixture,
  renderApp,
  reportFixture,
  runDetailFixture,
  runFixture,
  runTaskFixture,
  summaryFixture,
  taskOutputFixture,
  toolCatalogFixture,
  type ApiHandler,
} from "./test/utils";
import type {
  AgentApproval,
  AgentEvent,
  AgentRunDetail,
  FindingEvent,
  FindingStatus,
  LLMProfile,
  ReportOut,
} from "./lib/types";

const HEALTH = {
  status: "ok",
  version: "1.0.0",
  database_backend: "sqlite",
  initialized: true,
};

function baseHandlers(overrides: Partial<Record<string, ApiHandler>> = {}): ApiHandler {
  return (call) => {
    const key = `${call.method} ${call.path.split("?")[0]}`;
    const override = overrides[key];
    if (override) {
      const reply = override(call);
      if (reply !== undefined) {
        return reply;
      }
    }
    if (call.method === "GET" && call.path === "/api/v1/health") {
      return { body: HEALTH };
    }
    if (call.method === "GET" && call.path === "/api/v1/auth/status") {
      return { body: authedStatus };
    }
    if (call.method === "GET" && call.path === "/api/v1/dashboard/summary") {
      return { body: summaryFixture };
    }
    if (call.method === "GET" && call.path === "/api/v1/engagements?limit=200") {
      return { body: { items: [], total: 0 } };
    }
    return undefined;
  };
}

beforeEach(async () => {
  await i18n.changeLanguage("en");
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("first-run setup", () => {
  it("validates input client-side before calling the API", async () => {
    const user = userEvent.setup();
    mockFetch((call) => {
      if (call.method === "GET" && call.path === "/api/v1/auth/status") {
        return { body: { initialized: false, authenticated: false, user: null } };
      }
      return undefined;
    });

    renderApp();
    expect(await screen.findByRole("heading", { name: "Welcome to ATREI" })).toBeInTheDocument();

    await user.type(screen.getByLabelText("Setup token"), "setup-token-123");
    await user.type(screen.getByLabelText("Username"), "operator");
    await user.type(screen.getByLabelText("Password"), "short");
    await user.click(screen.getByRole("button", { name: "Create account and sign in" }));

    expect(
      screen.getByText("Password must be at least 12 characters with at least 5 distinct characters."),
    ).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Welcome to ATREI" })).toBeInTheDocument();
  });

  it("creates the admin account, stores cookies and lands on the dashboard", async () => {
    const user = userEvent.setup();
    let setupCalled = false;
    let setupBody: unknown = null;
    mockFetch((call) => {
      if (call.method === "GET" && call.path === "/api/v1/auth/status") {
        return {
          body: setupCalled
            ? { initialized: true, authenticated: true, user: adminUser }
            : { initialized: false, authenticated: false, user: null },
        };
      }
      if (call.method === "POST" && call.path === "/api/v1/auth/setup") {
        setupCalled = true;
        setupBody = call.body;
        document.cookie = "atrei_csrf=csrf-token-1";
        return { status: 201, body: { user: adminUser, csrf_token: "csrf-token-1" } };
      }
      if (call.method === "GET" && call.path === "/api/v1/health") {
        return { body: HEALTH };
      }
      if (call.method === "GET" && call.path === "/api/v1/dashboard/summary") {
        return { body: summaryFixture };
      }
      return undefined;
    });

    renderApp();
    await screen.findByRole("heading", { name: "Welcome to ATREI" });

    await user.type(screen.getByLabelText("Setup token"), "token-from-terminal-123");
    await user.type(screen.getByLabelText("Username"), "operator");
    await user.type(screen.getByLabelText("Password"), "correct-horse-battery");
    await user.click(screen.getByRole("button", { name: "Create account and sign in" }));

    expect(await screen.findByRole("heading", { level: 1, name: "Dashboard" })).toBeInTheDocument();
    expect(setupBody).toEqual({
      setup_token: "token-from-terminal-123",
      username: "operator",
      password: "correct-horse-battery",
    });
    expect(await screen.findByText("Audit chain is intact")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Engagements" })).toBeInTheDocument();
  });
});

describe("login", () => {
  it("shows the API error on bad credentials and signs in on success", async () => {
    const user = userEvent.setup();
    let attempts = 0;
    const calls = mockFetch((call) => {
      if (call.method === "GET" && call.path === "/api/v1/auth/status") {
        return { body: { initialized: true, authenticated: false, user: null } };
      }
      if (call.method === "POST" && call.path === "/api/v1/auth/login") {
        attempts += 1;
        const body = call.body as { username: string; password: string };
        if (body.password !== "correct-horse-battery") {
          return { status: 401, body: { detail: "Invalid username or password" } };
        }
        document.cookie = "atrei_csrf=csrf-token-2";
        return { body: { user: adminUser, csrf_token: "csrf-token-2" } };
      }
      if (call.method === "GET" && call.path === "/api/v1/health") {
        return { body: HEALTH };
      }
      if (call.method === "GET" && call.path === "/api/v1/dashboard/summary") {
        return { body: summaryFixture };
      }
      return undefined;
    });

    renderApp();
    expect(await screen.findByRole("heading", { name: "Welcome back" })).toBeInTheDocument();

    await user.type(screen.getByLabelText("Username"), "operator");
    await user.type(screen.getByLabelText("Password"), "wrong-password-12345");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Invalid username or password");
    expect(attempts).toBe(1);

    const password = screen.getByLabelText("Password");
    await user.clear(password);
    await user.type(password, "correct-horse-battery");
    await user.click(screen.getByRole("button", { name: "Sign in" }));

    expect(await screen.findByRole("heading", { level: 1, name: "Dashboard" })).toBeInTheDocument();
    expect(attempts).toBe(2);
    const loginCall = calls.find((call) => call.path === "/api/v1/auth/login");
    expect(loginCall?.headers.get("X-CSRF-Token")).toBeNull();
  });

  it("offers a retry when the API is unreachable", async () => {
    const user = userEvent.setup();
    let online = false;
    mockFetch((call) => {
      if (!online) {
        return undefined;
      }
      if (call.method === "GET" && call.path === "/api/v1/auth/status") {
        return { body: { initialized: true, authenticated: false, user: null } };
      }
      return undefined;
    });

    renderApp();
    expect(
      await screen.findByRole("heading", { name: "The console cannot reach the API" }),
    ).toBeInTheDocument();

    online = true;
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("heading", { name: "Welcome back" })).toBeInTheDocument();
  });
});

describe("authenticated console", () => {
  it("renders dashboard summary, navigates to engagements and switches language", async () => {
    const user = userEvent.setup();
    window.location.hash = "#/engagements";
    mockFetch(baseHandlers());

    renderApp();
    expect(await screen.findByRole("heading", { level: 1, name: "Engagements" })).toBeInTheDocument();
    expect(
      await screen.findByText("Create your first engagement with an authorization record and a precise scope."),
    ).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Dashboard" }));
    expect(await screen.findByRole("heading", { level: 1, name: "Dashboard" })).toBeInTheDocument();
    expect(await screen.findByText("Boundaries that cannot be disabled")).toBeInTheDocument();
    expect(screen.getAllByText("15").length).toBeGreaterThan(0);
    expect(screen.getByText("INTACT")).toBeInTheDocument();
    expect(window.location.hash).toBe("#/dashboard");

    await user.click(screen.getByRole("button", { name: "CS" }));
    expect(
      await screen.findByText("Přehled engagementů, politiky a integrity auditu."),
    ).toBeInTheDocument();
    await waitFor(() => expect(document.documentElement.lang).toBe("cs"));
  });

  it("shows engagement details and only valid lifecycle actions", async () => {
    window.location.hash = "#/engagements";
    mockFetch(
      baseHandlers({
        "GET /api/v1/engagements": () => ({
          body: {
            items: [
              engagementFixture({ status: "active", name: "Active target" }),
              engagementFixture({
                id: "eng-2",
                status: "draft",
                name: "Draft target",
                in_scope_domains: [],
                in_scope_ips: [],
                allowed_ports: [],
                allow_active_checks: false,
              }),
            ],
            total: 2,
          },
        }),
      }),
    );

    renderApp();
    expect(await screen.findByText("Active target")).toBeInTheDocument();
    const activeCard = screen.getByText("Active target").closest("article");
    expect(activeCard).not.toBeNull();
    const active = within(activeCard as HTMLElement);
    expect(active.getByText("Active")).toBeInTheDocument();
    expect(active.getByText("example.com")).toBeInTheDocument();
    expect(active.getByText("10.20.0.0/24")).toBeInTheDocument();
    expect(active.getByText("AUTH-2026-014")).toBeInTheDocument();
    expect(active.getByRole("button", { name: "Pause" })).toBeInTheDocument();
    expect(active.getByRole("button", { name: "Complete" })).toBeInTheDocument();
    expect(active.queryByRole("button", { name: "Delete" })).toBeNull();

    const draftCard = screen.getByText("Draft target").closest("article") as HTMLElement;
    const draft = within(draftCard);
    expect(draft.getByText("Draft")).toBeInTheDocument();
    expect(draft.getByText("No scope yet")).toBeInTheDocument();
    expect(draft.getByRole("button", { name: "Activate" })).toBeInTheDocument();
    expect(draft.getByRole("button", { name: "Delete" })).toBeInTheDocument();
    expect(draft.queryByRole("button", { name: "Pause" })).toBeNull();
    expect(draft.getByText("Active scans need approval")).toBeInTheDocument();
  });

  it("creates an engagement, activates it and deletes nothing while active", async () => {
    const user = userEvent.setup();
    window.location.hash = "#/engagements";
    vi.spyOn(window, "confirm").mockReturnValue(true);

    let created: ReturnType<typeof engagementFixture> | null = null;
    let postBody: unknown = null;
    const calls = mockFetch((call) => {
      if (call.method === "GET" && call.path === "/api/v1/auth/status") {
        return { body: authedStatus };
      }
      if (call.method === "GET" && call.path === "/api/v1/health") {
        return { body: HEALTH };
      }
      if (call.method === "GET" && call.path === "/api/v1/engagements?limit=200") {
        return { body: { items: created ? [created] : [], total: created ? 1 : 0 } };
      }
      if (call.method === "POST" && call.path === "/api/v1/engagements") {
        postBody = call.body;
        const body = call.body as {
          name: string;
          client: string;
          description: string;
          authorization_ref: string;
          authorized_by: string;
          valid_from: string;
          valid_until: string;
        };
        created = engagementFixture({
          id: "eng-new",
          status: "draft",
          name: body.name,
          client: body.client,
          description: body.description,
          authorization_ref: body.authorization_ref,
          authorized_by: body.authorized_by,
          valid_from: body.valid_from,
          valid_until: body.valid_until,
          allow_active_checks: false,
          in_scope_domains: ["example.com"],
          in_scope_ips: [],
          allowed_ports: [80, 443],
        });
        return { status: 201, body: created };
      }
      if (call.method === "PATCH" && call.path === "/api/v1/engagements/eng-new") {
        const body = call.body as { status: string };
        created = { ...(created as ReturnType<typeof engagementFixture>), status: body.status as "active" };
        return { body: created };
      }
      return undefined;
    });

    renderApp();
    expect(await screen.findByText("No engagements yet")).toBeInTheDocument();
    await user.click(screen.getAllByRole("button", { name: "New engagement" })[0]);
    expect(screen.getByRole("heading", { name: "New engagement" })).toBeInTheDocument();

    await user.type(screen.getByLabelText(/Engagement name/), "New engagement test");
    await user.type(screen.getByLabelText(/Authorization reference/), "AUTH-9");
    await user.type(screen.getByLabelText(/Authorized by/), "CISO");
    await user.type(screen.getByLabelText("In-scope domains"), "example.com");
    await user.type(screen.getByLabelText("Client"), "Acme");
    await user.click(screen.getByRole("button", { name: "Create engagement" }));

    await waitFor(() => expect(postBody).not.toBeNull());
    expect(postBody).toMatchObject({
      name: "New engagement test",
      client: "Acme",
      authorization_ref: "AUTH-9",
      authorized_by: "CISO",
      in_scope_domains: ["example.com"],
      in_scope_ips: [],
      allowed_ports: [80, 443],
      allow_active_checks: false,
      rate_limit_rps: 2,
    });
    expect((postBody as { valid_until: string }).valid_until).toMatch(/Z$/);

    expect(await screen.findByText("Engagement created as a draft.")).toBeInTheDocument();
    const createdCard = (await screen.findByText("New engagement test")).closest("article");
    expect(createdCard).not.toBeNull();
    expect(within(createdCard as HTMLElement).getByText("Draft")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Activate" }));
    expect(await screen.findByText("Engagement status changed to “Active”.")).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Pause" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete" })).toBeNull();
    const patch = calls.find((call) => call.method === "PATCH");
    expect(patch?.body).toEqual({ status: "active" });
    expect(patch?.headers.get("X-CSRF-Token")).toBeNull();
  });

  it("evaluates a policy test preset and renders the decision", async () => {
    const user = userEvent.setup();
    window.location.hash = "#/policy";
    let checkBody: unknown = null;
    mockFetch(
      baseHandlers({
        "GET /api/v1/policy/rules": () => ({ body: policyRulesFixture }),
        "POST /api/v1/policy/check": (call) => {
          checkBody = call.body;
          return { body: askDecisionFixture };
        },
      }),
    );

    renderApp();
    expect(await screen.findByRole("heading", { level: 1, name: "Policy Tester" })).toBeInTheDocument();
    expect(await screen.findByText("safety.prohibited_tool")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "POST / state change" }));
    await user.click(screen.getByRole("button", { name: "Evaluate action" }));

    const approvalTitle = await screen.findByText("Operator approval required");
    const resultPanel = approvalTitle.closest("section") as HTMLElement;
    expect(within(resultPanel).getByText("ASK")).toBeInTheDocument();
    expect(within(resultPanel).getByText("action.state_changing")).toBeInTheDocument();
    expect(screen.getAllByText("action.state_changing").length).toBe(2);
    expect(
      screen.getByText("This action requires explicit operator approval. It will not run without it."),
    ).toBeInTheDocument();
    expect(checkBody).toMatchObject({
      action: {
        tool: "curl",
        action_class: "read_only_probe",
        target: "https://example.com/api/settings",
        method: "POST",
        risk_tags: [],
      },
      scope: {
        domains: ["example.com"],
        ports: [80, 443],
        allow_active_checks: true,
      },
      engagement_status: "active",
    });
  });

  it("uses an engagement id instead of a manual scope when one is selected", async () => {
    const user = userEvent.setup();
    window.location.hash = "#/policy";
    let checkBody: unknown = null;
    mockFetch(
      baseHandlers({
        "GET /api/v1/engagements": () => ({
          body: { items: [engagementFixture()], total: 1 },
        }),
        "GET /api/v1/policy/rules": () => ({ body: policyRulesFixture }),
        "POST /api/v1/policy/check": (call) => {
          checkBody = call.body;
          return {
            body: {
              verdict: "allow",
              rule_id: "action.read_only",
              reason: "read-only probe in scope",
              action_class: "read_only_probe",
              requires_approval: false,
              metadata: {},
            },
          };
        },
      }),
    );

    renderApp();
    await screen.findByRole("heading", { level: 1, name: "Policy Tester" });
    await screen.findByRole("option", { name: /Acme external/ });
    await user.selectOptions(screen.getByLabelText("Engagement"), "eng-1");
    await user.click(screen.getByRole("button", { name: "Evaluate action" }));

    expect(await screen.findByText("The action may proceed")).toBeInTheDocument();
    expect(screen.getByText("ALLOW")).toBeInTheDocument();
    expect(checkBody).toEqual({
      action: {
        tool: "curl",
        action_class: "read_only_probe",
        target: "https://example.com/",
        method: "GET",
        risk_tags: [],
      },
      engagement_id: "eng-1",
    });
  });

  it("shows a broken audit chain, expands entries and re-runs verification", async () => {
    const user = userEvent.setup();
    window.location.hash = "#/audit";
    let verifyCalls = 0;
    const calls = mockFetch(
      baseHandlers({
        "GET /api/v1/audit": () => ({ body: { items: auditEntriesFixture, total: 2 } }),
        "GET /api/v1/audit/verify": () => {
          verifyCalls += 1;
          return {
            body: {
              valid: false,
              entries: 2,
              first_invalid_id: 2,
              message: "entry_hash mismatch",
            },
          };
        },
      }),
    );

    renderApp();
    expect(await screen.findByRole("heading", { level: 1, name: "Audit log" })).toBeInTheDocument();
    expect(await screen.findByText("Chain is broken")).toBeInTheDocument();
    expect(
      screen.getByText(
        "The first invalid entry has ID 2. Entries from that point on cannot be trusted.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("engagement.created")).toBeInTheDocument();
    expect(screen.getByText("auth.setup_completed")).toBeInTheDocument();
    expect(screen.getByText("2 entries in total")).toBeInTheDocument();

    const summary = screen.getByText("engagement.created").closest("summary");
    expect(summary).not.toBeNull();
    await user.click(summary as HTMLElement);
    expect(await screen.findByText(/"name": "Acme external"/)).toBeInTheDocument();
    expect(screen.getByText("b".repeat(64))).toBeInTheDocument();

    const before = verifyCalls;
    await user.click(screen.getByRole("button", { name: "Verify chain" }));
    await waitFor(() => expect(verifyCalls).toBeGreaterThan(before));
    expect(calls.filter((call) => call.path === "/api/v1/audit/verify").length).toBeGreaterThan(1);
  });

  it("verifies an intact chain and shows the success banner", async () => {
    window.location.hash = "#/audit";
    mockFetch(
      baseHandlers({
        "GET /api/v1/audit": () => ({ body: { items: auditEntriesFixture, total: 2 } }),
        "GET /api/v1/audit/verify": () => ({ body: auditVerifyFixture }),
      }),
    );

    renderApp();
    expect(await screen.findByText("Chain is intact")).toBeInTheDocument();
    expect(screen.getByText("All 2 entries are correctly linked.")).toBeInTheDocument();
  });

  it("signs out, clears cached data and returns to the login page", async () => {
    const user = userEvent.setup();
    let loggedOut = false;
    const calls = mockFetch((call) => {
      if (call.method === "GET" && call.path === "/api/v1/auth/status") {
        return {
          body: loggedOut ? { initialized: true, authenticated: false, user: null } : authedStatus,
        };
      }
      if (call.method === "POST" && call.path === "/api/v1/auth/logout") {
        loggedOut = true;
        return { status: 204 };
      }
      if (call.method === "GET" && call.path === "/api/v1/health") {
        return { body: HEALTH };
      }
      if (call.method === "GET" && call.path === "/api/v1/dashboard/summary") {
        return { body: summaryFixture };
      }
      return undefined;
    });

    renderApp();
    await screen.findByRole("heading", { level: 1, name: "Dashboard" });
    await user.click(screen.getByRole("button", { name: "Sign out" }));

    expect(await screen.findByRole("heading", { name: "Welcome back" })).toBeInTheDocument();
    const logout = calls.find((call) => call.path === "/api/v1/auth/logout");
    expect(logout?.method).toBe("POST");
  });
});

describe("engagement notes", () => {
  const note = {
    id: "mem-1",
    engagement_id: "eng-1",
    title: "Known false positive",
    content: "The /health banner is expected.",
    pinned: true,
    created_by: "admin",
    created_at: "2026-07-01T10:00:00Z",
    updated_at: "2026-07-01T10:00:00Z",
  };

  it("lists, adds and deletes notes for an engagement", async () => {
    const user = userEvent.setup();
    window.location.hash = "#/engagements";
    vi.spyOn(window, "confirm").mockReturnValue(true);
    let notes = [note];
    const calls = mockFetch(
      baseHandlers({
        "GET /api/v1/engagements": () => ({
          body: { items: [engagementFixture({ id: "eng-1" })], total: 1 },
        }),
        "GET /api/v1/engagements/eng-1/memories": () => ({
          body: { items: notes, total: notes.length },
        }),
        "POST /api/v1/engagements/eng-1/memories": (call) => {
          const created = { ...note, id: "mem-2", ...(call.body as object) };
          notes = [...notes, created];
          return { status: 201, body: created };
        },
        "DELETE /api/v1/memories/mem-1": () => {
          notes = notes.filter((item) => item.id !== "mem-1");
          return { status: 204 };
        },
      }),
    );

    renderApp();
    await user.click(await screen.findByRole("button", { name: "Notes" }));
    const panel = within(await screen.findByRole("region", { name: "Engagement notes" }));
    expect(await panel.findByText("The /health banner is expected.")).toBeInTheDocument();
    expect(panel.getByText("Pinned")).toBeInTheDocument();

    const add = panel.getByRole("button", { name: "Add note" });
    expect(add).toBeDisabled();
    await user.type(panel.getByLabelText("Title"), "Contact");
    await user.type(panel.getByLabelText("Note"), "Call the on-call before scanning.");
    await user.click(add);
    expect(await panel.findByText("Call the on-call before scanning.")).toBeInTheDocument();
    expect(panel.getByLabelText("Title")).toHaveValue("");
    expect(calls.find((call) => call.method === "POST")?.body).toEqual({
      title: "Contact",
      content: "Call the on-call before scanning.",
      pinned: false,
    });

    await user.click(panel.getByRole("button", { name: "Delete note “Known false positive”" }));
    await waitFor(() =>
      expect(panel.queryByText("The /health banner is expected.")).not.toBeInTheDocument(),
    );
  });
});

describe("recon runs", () => {
  it("starts a recon run from an engagement and shows output and egress decisions", async () => {
    const user = userEvent.setup();
    window.location.hash = "#/engagements";

    let created: ReturnType<typeof runDetailFixture> | null = null;
    let postBody: unknown = null;
    let deniedRequests = 0;
    const calls = mockFetch(
      baseHandlers({
        "GET /api/v1/engagements": () => ({
          body: {
            items: [engagementFixture({ allowed_tools: ["curl", "dig"] })],
            total: 1,
          },
        }),
        "GET /api/v1/tools": () => ({ body: toolCatalogFixture }),
        "GET /api/v1/runs": () => ({
          body: { items: created ? [created] : [], total: created ? 1 : 0 },
        }),
        "POST /api/v1/runs": (call) => {
          postBody = call.body;
          created = runDetailFixture({ tools: ["curl", "dig"], targets: ["example.com", "api.example.com"] });
          return { status: 201, body: created };
        },
        "GET /api/v1/runs/run-12345678": () => ({ body: created }),
        "GET /api/v1/runs/run-12345678/egress": (call) => {
          if (call.path.includes("decision=deny")) {
            deniedRequests += 1;
            const full = egressListFixture();
            return {
              body: {
                items: full.items.filter((item) => item.decision === "deny"),
                total: 1,
                allowed: 1,
                denied: 1,
              },
            };
          }
          return { body: egressListFixture() };
        },
        "GET /api/v1/runs/run-12345678/tasks/task-1/output": () => ({ body: taskOutputFixture() }),
      }),
    );

    renderApp();
    expect(await screen.findByText("Acme external")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Start recon" }));

    expect(await screen.findByRole("heading", { level: 1, name: "Recon runs" })).toBeInTheDocument();
    expect(window.location.hash).toBe("#/runs");

    // Tools enabled in the engagement are pre-selected; other sandbox tools are disabled.
    const curl = await screen.findByRole("checkbox", { name: /curl/ });
    const dig = screen.getByRole("checkbox", { name: /dig/ });
    const nmap = screen.getByRole("checkbox", { name: /nmap/ });
    await waitFor(() => expect(curl).toBeChecked());
    expect(dig).toBeChecked();
    expect(nmap).not.toBeChecked();
    expect(nmap).toBeDisabled();

    await user.type(screen.getByLabelText("Targets"), "example.com\napi.example.com");
    await user.click(screen.getByRole("button", { name: "Start run" }));

    expect(await screen.findByText("Run started.")).toBeInTheDocument();
    expect(postBody).toEqual({
      engagement_id: "eng-1",
      tools: ["curl", "dig"],
      targets: ["example.com", "api.example.com"],
    });

    // Run detail: status, summary, tasks and egress table.
    expect(await screen.findByText("run-12345678")).toBeInTheDocument();
    expect(screen.getByText("1/1")).toBeInTheDocument();
    expect(screen.getByText("1.5 s")).toBeInTheDocument();
    expect(screen.getAllByText("Succeeded").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText("Done")).toBeInTheDocument();

    expect(await screen.findByText("gateway.allowed")).toBeInTheDocument();
    expect(screen.getByText("gateway.always_blocked")).toBeInTheDocument();
    expect(screen.getByText("metadata.lab.test:80/latest/meta-data/")).toBeInTheDocument();
    expect(screen.getByText("169.254.169.254")).toBeInTheDocument();

    // Filter to denied decisions only.
    await user.click(screen.getByRole("tab", { name: /Denied/ }));
    await waitFor(() => expect(deniedRequests).toBeGreaterThan(0));
    await waitFor(() => expect(calls.some((call) => call.path === "/api/v1/runs/run-12345678/egress?decision=deny&limit=200")).toBe(true));
    await waitFor(() => expect(screen.queryByText("gateway.allowed")).toBeNull());
    expect(screen.getByText("gateway.always_blocked")).toBeInTheDocument();

    // Task output with parsed result.
    await user.click(screen.getByRole("button", { name: "Output" }));
    const output = await screen.findByTestId("task-output");
    expect(within(output).getByText(/HTTP\/1\.1 200 OK/)).toBeInTheDocument();
    expect(within(output).getByText(/"status_code": 200/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Hide output" }));
    expect(screen.queryByTestId("task-output")).toBeNull();
  });

  it("validates the run form, surfaces API errors and cancels a running run", async () => {
    const user = userEvent.setup();
    window.location.hash = "#/runs";
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(true);

    let cancelled = false;
    let postAttempts = 0;
    const calls = mockFetch(
      baseHandlers({
        "GET /api/v1/engagements": () => ({
          body: { items: [engagementFixture({ allowed_tools: ["curl"] })], total: 1 },
        }),
        "GET /api/v1/tools": () => ({ body: toolCatalogFixture }),
        "GET /api/v1/runs": () => ({
          body: {
            items: [
              runFixture({
                status: cancelled ? "cancelled" : "running",
                cancel_requested: cancelled,
              }),
            ],
            total: 1,
          },
        }),
        "GET /api/v1/runs/run-12345678": () => ({
          body: runDetailFixture({
            status: cancelled ? "cancelled" : "running",
            cancel_requested: cancelled,
            tasks: [
              runTaskFixture({
                status: cancelled ? "failed" : "running",
                exit_code: null,
                error: cancelled ? "run cancelled" : null,
              }),
            ],
          }),
        }),
        "GET /api/v1/runs/run-12345678/egress": () => ({
          body: egressListFixture({ items: [], total: 0, allowed: 0, denied: 0 }),
        }),
        "POST /api/v1/runs/run-12345678/cancel": () => {
          cancelled = true;
          return { body: runDetailFixture({ status: "cancelled", cancel_requested: true }) };
        },
        "POST /api/v1/runs": () => {
          postAttempts += 1;
          return { status: 503, body: { detail: "Sandbox runtime images are not built" } };
        },
      }),
    );

    renderApp();
    expect(await screen.findByRole("heading", { level: 1, name: "Recon runs" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Recon runs" })).toBeInTheDocument();

    // The newest run is selected; while it is active egress decisions are pending.
    expect(await screen.findByText("run-12345678")).toBeInTheDocument();
    expect(screen.getAllByText("Running").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText("Decisions are imported when the run finishes.")).toBeInTheDocument();

    const cancelButton = screen.getByRole("button", { name: "Cancel run" });
    expect(cancelButton).toBeEnabled();
    await user.click(cancelButton);
    expect(confirmSpy).toHaveBeenCalled();

    expect(await screen.findByText("Run cancellation requested.")).toBeInTheDocument();
    await waitFor(() =>
      expect(calls.some((call) => call.method === "POST" && call.path === "/api/v1/runs/run-12345678/cancel")).toBe(true),
    );
    await waitFor(() => expect(screen.getAllByText("Cancelled").length).toBeGreaterThanOrEqual(2));
    expect(screen.getByRole("button", { name: "Cancel run" })).toBeDisabled();

    // Form validation: pick the engagement, then try to submit without targets / tools.
    const engagementSelect = await screen.findByLabelText("Engagement");
    await user.selectOptions(engagementSelect, "eng-1");
    const curl = await screen.findByRole("checkbox", { name: /curl/ });
    await waitFor(() => expect(curl).toBeChecked());
    expect(screen.getByRole("checkbox", { name: /nmap/ })).toBeDisabled();

    await user.click(screen.getByRole("button", { name: "Start run" }));
    expect(await screen.findByText("Enter at least one target.")).toBeInTheDocument();
    expect(postAttempts).toBe(0);

    await user.type(screen.getByLabelText("Targets"), "example.com");
    await user.click(curl);
    await user.click(screen.getByRole("button", { name: "Start run" }));
    expect(await screen.findByText("Select at least one tool.")).toBeInTheDocument();
    expect(postAttempts).toBe(0);

    await user.click(curl);
    await user.click(screen.getByRole("button", { name: "Start run" }));
    expect(await screen.findByText("Sandbox runtime images are not built")).toBeInTheDocument();
    expect(postAttempts).toBe(1);
    expect(calls.some((call) => call.method === "POST" && call.path === "/api/v1/runs")).toBe(true);
  });
});

describe("findings and reports", () => {
  it("shows evidence-backed findings, triage, evidence verification and report generation", async () => {
    const user = userEvent.setup();
    window.location.hash = "#/engagements";

    let status: FindingStatus = "verified";
    const events: FindingEvent[] = findingDetailFixture().events.map((event) => ({ ...event }));
    let reports: ReportOut[] = [];
    const statusPosts: unknown[] = [];
    const reportPosts: unknown[] = [];

    const countsFor = (current: FindingStatus) => ({
      by_severity: { critical: 0, high: 0, medium: 1, low: 0, info: 0 },
      by_status: {
        open: 0,
        verified: current === "verified" ? 1 : 0,
        needs_manual_verification: 0,
        false_positive: 0,
        accepted_risk: current === "accepted_risk" ? 1 : 0,
        fixed: 0,
      },
    });
    const detailFor = () =>
      findingDetailFixture({ status, events: events.map((event) => ({ ...event })) });

    const calls = mockFetch(
      baseHandlers({
        "GET /api/v1/engagements": () => ({
          body: { items: [engagementFixture({ allowed_tools: ["curl"] })], total: 1 },
        }),
        "GET /api/v1/engagements/eng-1/coverage": () => ({ body: coverageReportFixture() }),
        "GET /api/v1/findings": () => ({
          body: findingListFixture({ items: [findingFixture({ status })], ...countsFor(status) }),
        }),
        "GET /api/v1/findings/finding-1": () => ({ body: detailFor() }),
        "POST /api/v1/findings/finding-1/status": (call) => {
          const body = call.body as { status: FindingStatus; note?: string };
          statusPosts.push(call.body);
          const previous = status;
          status = body.status === "open" ? "verified" : body.status;
          events.push({
            id: events.length + 1,
            ts: "2026-01-02T10:20:00Z",
            event: status === "verified" ? "verified" : "status_changed",
            actor: "operator",
            from_status: previous,
            to_status: status,
            note: body.note ?? "",
          });
          return { body: detailFor() };
        },
        "GET /api/v1/evidence/ev-1/content": () => ({ body: evidenceContentFixture }),
        "GET /api/v1/evidence/ev-1/verify": () => ({ body: evidenceVerificationFixture }),
        "GET /api/v1/reports": () => ({ body: { items: reports, total: reports.length } }),
        "POST /api/v1/reports": (call) => {
          const body = call.body as { engagement_id: string; language: "cs" | "en" };
          reportPosts.push(call.body);
          const created = reportFixture({
            id: `rep-${reports.length + 1}`,
            language: body.language,
            title: body.language === "cs" ? "Bezpečnostní report - Acme external" : "Security report - Acme external",
          });
          reports = [created, ...reports];
          return { status: 201, body: created };
        },
      }),
    );

    renderApp();
    expect(await screen.findByText("Acme external")).toBeInTheDocument();
    const card = screen.getByText("Acme external").closest("article") as HTMLElement;
    expect(screen.getByRole("button", { name: "Recon runs" })).toBeInTheDocument();
    await user.click(within(card).getByRole("button", { name: "Findings" }));

    expect(await screen.findByRole("heading", { level: 1, name: "Findings" })).toBeInTheDocument();
    expect(window.location.hash).toBe("#/findings");
    await waitFor(() =>
      expect(screen.getAllByText("Missing Content-Security-Policy header").length).toBeGreaterThanOrEqual(2),
    );

    // Detail panel: CWE/CVSS metadata, verification reason, proof evidence and history.
    const detailPanel = screen.getByRole("region", { name: "Finding detail" });
    const detail = within(detailPanel);
    expect(detail.getByText("CWE-693")).toBeInTheDocument();
    expect(detail.getByText("CVSS v3.1")).toBeInTheDocument();
    expect(detail.getByText("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N")).toBeInTheDocument();
    expect(detail.getByText("Missing Content-Security-Policy header", { selector: "h3" })).toBeInTheDocument();
    expect(detail.getByTestId("verification-reason")).toHaveTextContent(
      "Backed by linked proof evidence (http_exchange)",
    );
    expect(detail.getByText("curl response — http://example.com/")).toBeInTheDocument();
    expect(detail.getByText("Proof")).toBeInTheDocument();
    expect(detail.getByText("Evidence linked")).toBeInTheDocument();
    expect(detail.getByText("Linked http_exchange evidence (proof).")).toBeInTheDocument();

    // Evidence content is fetched only on demand and shows the redacted blob.
    expect(calls.some((call) => call.path.includes("/content"))).toBe(false);
    await user.click(detail.getByRole("button", { name: "Show content" }));
    const content = await screen.findByTestId("evidence-content");
    expect(within(content).getByText(/Authorization: \[REDACTED\]/)).toBeInTheDocument();
    expect(within(content).getByText(/HTTP\/1\.1 200 OK/)).toBeInTheDocument();
    expect(calls.some((call) => call.method === "GET" && call.path === "/api/v1/evidence/ev-1/content")).toBe(true);
    await user.click(detail.getByRole("button", { name: "Hide content" }));
    expect(screen.queryByTestId("evidence-content")).toBeNull();

    // Integrity verification of the stored blob.
    await user.click(detail.getByRole("button", { name: "Verify integrity" }));
    expect(
      await detail.findByText("Integrity OK – hash and size match the stored blob."),
    ).toBeInTheDocument();
    expect(calls.some((call) => call.path === "/api/v1/evidence/ev-1/verify")).toBe(true);

    // Triage: accept risk with a note, then reopen -> status re-derives from evidence.
    const triageButtons = within(detailPanel);
    expect(triageButtons.queryByRole("button", { name: "Reopen" })).toBeNull();
    await user.type(screen.getByLabelText("Triage note"), "Compensating control");
    await user.click(screen.getByRole("button", { name: "Accept risk" }));
    expect(await screen.findByText('Finding status changed to "Accepted risk".')).toBeInTheDocument();
    expect(statusPosts).toEqual([{ status: "accepted_risk", note: "Compensating control" }]);
    await waitFor(() =>
      expect(within(detailPanel).getAllByText("Accepted risk").length).toBeGreaterThanOrEqual(1),
    );
    const findingRow = screen.getByRole("button", {
      name: "Show finding detail Missing Content-Security-Policy header",
    });
    expect(findingRow).toHaveTextContent("Accepted risk");
    expect(screen.getByRole("button", { name: "Reopen" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "False positive" })).toBeNull();
    expect(within(detailPanel).getByText("Compensating control")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Reopen" }));
    expect(statusPosts).toEqual([
      { status: "accepted_risk", note: "Compensating control" },
      { status: "open" },
    ]);
    await waitFor(() => expect(screen.queryByRole("button", { name: "Reopen" })).toBeNull());
    expect(screen.getAllByText("Verified").length).toBeGreaterThanOrEqual(2);

    // Reports: generate Czech and English snapshots; download links point at the API.
    expect(await screen.findByText("No reports generated yet.")).toBeInTheDocument();
    expect(calls.some((call) => call.path === "/api/v1/reports?limit=50&engagement_id=eng-1")).toBe(true);

    await user.click(screen.getByRole("button", { name: "Generate report (CS)" }));
    expect(await screen.findByText("Report generated.")).toBeInTheDocument();
    expect(reportPosts).toEqual([{ engagement_id: "eng-1", language: "cs" }]);
    const openLink = await screen.findByRole("link", { name: "Open HTML" });
    expect(openLink).toHaveAttribute("href", "/api/v1/reports/rep-1/download?format=html");
    expect(openLink).toHaveAttribute("target", "_blank");
    expect(screen.getByRole("link", { name: "Download HTML" })).toHaveAttribute(
      "href",
      "/api/v1/reports/rep-1/download?format=html&download=true",
    );
    expect(screen.getByRole("link", { name: "JSON" })).toHaveAttribute(
      "href",
      "/api/v1/reports/rep-1/download?format=json&download=true",
    );
    expect(screen.getByText(/Findings 1 · verified 1/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Generate report (EN)" }));
    await waitFor(() => expect(reportPosts).toHaveLength(2));
    expect(reportPosts[1]).toEqual({ engagement_id: "eng-1", language: "en" });
    await waitFor(() => expect(screen.getAllByRole("link", { name: "Open HTML" })).toHaveLength(2));
    expect(screen.getByText("Security report - Acme external")).toBeInTheDocument();
    expect(calls.some((call) => call.method === "POST" && call.path === "/api/v1/reports")).toBe(true);
  });

  it("filters findings by engagement, status and severity", async () => {
    const user = userEvent.setup();
    window.location.hash = "#/findings";

    const first = findingFixture();
    const second = findingFixture({
      id: "finding-2",
      title: "Exposed environment file",
      severity: "critical",
      status: "open",
      category: "exposure",
      asset: "http://example.com/.env",
      parameter: null,
      cwe_id: 538,
      cwe: "CWE-538",
      cvss_score: 7.5,
      source_tool: "nuclei",
    });
    const calls = mockFetch(
      baseHandlers({
        "GET /api/v1/engagements": () => ({
          body: { items: [engagementFixture()], total: 1 },
        }),
        "GET /api/v1/engagements/eng-1/coverage": () => ({ body: coverageReportFixture() }),
        "GET /api/v1/findings": (call) => {
          const url = new URL(call.path, "http://localhost");
          const engagementId = url.searchParams.get("engagement_id");
          const status = url.searchParams.get("status");
          const severity = url.searchParams.get("severity");
          let items = engagementId ? [first, second] : [second, first];
          if (status) {
            items = items.filter((item) => item.status === status);
          }
          if (severity) {
            items = items.filter((item) => item.severity === severity);
          }
          return {
            body: {
              items,
              total: items.length,
              by_severity: { critical: 1, high: 0, medium: 1, low: 0, info: 0 },
              by_status: {
                open: 1,
                verified: 1,
                needs_manual_verification: 0,
                false_positive: 0,
                accepted_risk: 0,
                fixed: 0,
              },
            },
          };
        },
        "GET /api/v1/findings/finding-1": () => ({ body: findingDetailFixture() }),
        "GET /api/v1/findings/finding-2": () => ({
          body: findingDetailFixture({ ...second, evidence: [], events: [] }),
        }),
        "GET /api/v1/reports": () => ({ body: { items: [], total: 0 } }),
      }),
    );

    renderApp();
    expect(await screen.findByRole("heading", { level: 1, name: "Findings" })).toBeInTheDocument();
    expect((await screen.findAllByText("Exposed environment file")).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByRole("tab", { name: /Open/ })).toHaveTextContent("1");
    expect(screen.getByRole("tab", { name: /Verified/ })).toHaveTextContent("1");
    expect(screen.getByRole("option", { name: "Critical (1)" })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: "Medium (1)" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Generate report (CS)" })).toBeNull();
    expect(screen.getByText("Select an engagement to generate a report.")).toBeInTheDocument();

    await user.selectOptions(await screen.findByLabelText("Engagement"), "eng-1");
    await waitFor(() =>
      expect(
        calls.some(
          (call) =>
            call.method === "GET" &&
            call.path === "/api/v1/findings?engagement_id=eng-1&limit=200",
        ),
      ).toBe(true),
    );
    await waitFor(() =>
      expect(
        calls.some(
          (call) => call.method === "GET" && call.path === "/api/v1/reports?limit=50&engagement_id=eng-1",
        ),
      ).toBe(true),
    );
    expect(await screen.findByRole("button", { name: "Generate report (CS)" })).toBeInTheDocument();

    // Status tab filters server-side.
    await user.click(screen.getByRole("tab", { name: /Open/ }));
    await waitFor(() =>
      expect(
        calls.some(
          (call) =>
            call.path === "/api/v1/findings?engagement_id=eng-1&status=open&limit=200",
        ),
      ).toBe(true),
    );
    await waitFor(() =>
      expect(screen.queryByText("Missing Content-Security-Policy header")).toBeNull(),
    );
    expect((await screen.findAllByText("Exposed environment file")).length).toBeGreaterThanOrEqual(1);

    // Severity select combines with the status filter (only the critical open finding remains).
    await user.selectOptions(screen.getByLabelText("Severity"), "critical");
    await waitFor(() =>
      expect(
        calls.some(
          (call) =>
            call.path ===
            "/api/v1/findings?engagement_id=eng-1&status=open&severity=critical&limit=200",
        ),
      ).toBe(true),
    );
    expect(screen.getByRole("option", { name: "Critical (1)" })).toBeInTheDocument();

    // A status with no matching findings shows the empty state and clears the detail panel.
    await user.click(screen.getByRole("tab", { name: /Fixed/ }));
    await waitFor(() =>
      expect(
        calls.some(
          (call) =>
            call.path ===
            "/api/v1/findings?engagement_id=eng-1&status=fixed&severity=critical&limit=200",
        ),
      ).toBe(true),
    );
    expect(await screen.findByText("No findings yet")).toBeInTheDocument();
    expect(screen.queryByText("Exposed environment file")).toBeNull();
    expect(screen.getByText("Select a finding from the list.")).toBeInTheDocument();
  });
});

describe("agent runtime", () => {
  it("adds a mock LLM profile, starts an agent run, approves the pending step and shows the report", async () => {
    const user = userEvent.setup();
    window.location.hash = "#/agent";

    let profiles: LLMProfile[] = [];
    let run: AgentRunDetail | null = null;
    const profilePosts: unknown[] = [];
    const runPosts: unknown[] = [];
    const decisions: unknown[] = [];

    const calls = mockFetch(
      baseHandlers({
        "GET /api/v1/llm/profiles": () => ({
          body: { items: profiles, total: profiles.length },
        }),
        "POST /api/v1/llm/profiles": (call) => {
          const body = call.body as {
            name: string;
            provider: string;
            model: string;
            priority?: number;
            api_key?: string;
          };
          profilePosts.push(call.body);
          const profile = llmProfileFixture({
            id: `prof-${profiles.length + 1}`,
            name: body.name,
            provider: body.provider,
            model: body.model,
            priority: body.priority ?? 100,
            has_api_key: Boolean(body.api_key),
            api_key_hint: body.api_key ? "…9999" : null,
          });
          profiles = [...profiles, profile];
          return { status: 201, body: profile };
        },
        "GET /api/v1/engagements": () => ({
          body: { items: [engagementFixture({ allowed_tools: ["curl", "nmap"] })], total: 1 },
        }),
        "GET /api/v1/agent-runs": () => ({
          body: { items: run ? [agentRunFixture(run)] : [], total: run ? 1 : 0 },
        }),
        "GET /api/v1/agent-runs/run-agent-1": () => ({ body: run }),
        "POST /api/v1/agent-runs": (call) => {
          const body = call.body as { goal: string; engagement_id: string };
          runPosts.push(call.body);
          run = agentDetailFixture({ goal: body.goal, engagement_id: body.engagement_id });
          return { status: 201, body: run };
        },
        "POST /api/v1/approvals/approval-1/decision": (call) => {
          const body = call.body as { decision: "approve" | "deny"; note?: string };
          decisions.push(call.body);
          const events: AgentEvent[] = [...(run?.events ?? [])];
          const addEvent = (kind: string, message: string) => {
            events.push(agentEventFixture({ id: events.length + 1, kind, message }));
          };
          addEvent("approval.approved", "Operator operator approved step 1: nmap -> 10.20.0.5");
          addEvent("step.finished", "Step 0 finished: curl -> http://example.com/");
          addEvent("step.finished", "Step 1 finished: nmap -> 10.20.0.5");
          addEvent("llm.called", "LLM call (reporter) via profile 'mock' (mock-planner)");
          addEvent("run.finished", "Agent run finished with status 'succeeded'");
          const approval: AgentApproval = agentApprovalFixture({
            status: "approved",
            decided_by: "operator",
            decided_at: "2026-01-02T10:05:00Z",
            note: body.note ?? "",
          });
          run = {
            ...(run as AgentRunDetail),
            status: "succeeded",
            finished_at: "2026-01-02T10:05:02Z",
            approvals: [approval],
            steps: (run as AgentRunDetail).steps.map((step) =>
              step.tool === "nmap"
                ? { ...step, status: "done", run_id: "run-nmap", task_id: "task-nmap" }
                : { ...step, status: "done", run_id: "run-curl", task_id: "task-curl" },
            ),
            result: {
              summary: "Mock provider summary: steps executed.",
              reporter_profile: "mock",
              reporter_model: "mock-planner",
              statistics: { done: 2, failed: 0, denied: 0 },
            },
            usage: {
              ...(run as AgentRunDetail).usage,
              tool_calls: 2,
              llm_calls: 2,
              steps_executed: 2,
              total_tokens: 330,
              elapsed_ms: 4200,
            },
            events,
          };
          return { body: approval };
        },
      }),
    );

    renderApp();
    expect(await screen.findByRole("heading", { level: 1, name: "Agent" })).toBeInTheDocument();
    expect(await screen.findByText(/No LLM profiles yet/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Start agent" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Start agent" }).closest("section")).toHaveTextContent(
      "Add and enable at least one LLM profile first.",
    );

    // Add a mock profile through the UI (no secrets sent for mock).
    await user.click(screen.getByRole("button", { name: "Add profile" }));
    await user.type(screen.getByLabelText("Profile name"), "mock");
    expect(screen.getByLabelText("Model")).toHaveValue("mock-planner");
    await user.click(screen.getByRole("button", { name: "Save profile" }));
    expect(await screen.findByText("LLM profile created.")).toBeInTheDocument();
    expect(profilePosts).toEqual([
      { name: "mock", provider: "mock", model: "mock-planner", priority: 100 },
    ]);
    expect(calls.some((call) => call.method === "POST" && call.path === "/api/v1/llm/profiles")).toBe(
      true,
    );
    const profilesPanel = screen.getByRole("region", { name: "LLM profiles" });
    expect(within(profilesPanel).getByText("mock")).toBeInTheDocument();
    expect(within(profilesPanel).getByText("Mock (offline)")).toBeInTheDocument();
    expect(within(profilesPanel).getByText("No API key")).toBeInTheDocument();

    // Start an agent run: the engagement, planner and budgets are sent with the goal.
    const startButton = screen.getByRole("button", { name: "Start agent" });
    expect(startButton).toBeEnabled();
    await user.selectOptions(screen.getByLabelText("Engagement"), "eng-1");
    await user.type(screen.getByLabelText("Agent goal"), "Map the lab");
    await user.click(startButton);
    expect((await screen.findAllByText("Agent run started.")).length).toBeGreaterThanOrEqual(1);
    expect(runPosts).toEqual([
      {
        engagement_id: "eng-1",
        goal: "Map the lab",
        planner_profile: "mock",
        budget: {
          max_steps: 8,
          max_tool_calls: 8,
          max_tokens: 12000,
          max_cost_usd: 1,
          max_wall_seconds: 600,
        },
      },
    ]);

    // The run pauses awaiting approval; nothing is executed without the operator decision.
    const detailPanel = screen.getByRole("region", { name: "Run detail" });
    const detail = within(detailPanel);
    expect(await detail.findByTestId("approval-approval-1")).toBeInTheDocument();
    expect(detail.getByText("Map the lab", { selector: ".agent-goal" })).toBeInTheDocument();
    expect(detail.getByText("Waiting for operator approval")).toBeInTheDocument();
    const approvalCard = within(detail.getByTestId("approval-approval-1"));
    expect(approvalCard.getByText("nmap")).toBeInTheDocument();
    expect(approvalCard.getByText("10.20.0.5")).toBeInTheDocument();
    expect(approvalCard.getByText("Check the engagement's allowed ports.")).toBeInTheDocument();
    expect(approvalCard.getByRole("button", { name: "Approve" })).toBeEnabled();
    expect(approvalCard.getByRole("button", { name: "Deny" })).toBeEnabled();
    expect(detail.getByText("0 / 8")).toBeInTheDocument();
    expect(detail.getByText("The summary appears once the steps finish.")).toBeInTheDocument();

    await user.type(screen.getByLabelText("Approval note"), "Approved for lab");
    await user.click(approvalCard.getByRole("button", { name: "Approve" }));
    expect(await screen.findByText("Step approved, the agent continues.")).toBeInTheDocument();
    expect(decisions).toEqual([{ decision: "approve", note: "Approved for lab" }]);
    expect(calls.some((call) => call.path === "/api/v1/approvals/approval-1/decision")).toBe(true);

    expect(await screen.findByTestId("agent-result-summary")).toHaveTextContent(
      "Mock provider summary: steps executed.",
    );
    await waitFor(() => expect(detail.getByText("Succeeded")).toBeInTheDocument());
    expect(detail.getAllByText("2 / 8").length).toBeGreaterThanOrEqual(1);
    expect(detail.getByText("330 / 12000")).toBeInTheDocument();
    expect(detail.queryByTestId("approval-approval-1")).toBeNull();
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
    expect(
      detail.getByText("Operator operator approved step 1: nmap -> 10.20.0.5"),
    ).toBeInTheDocument();
    expect(detail.getByText("Run finished")).toBeInTheDocument();
    expect(detail.getByRole("button", { name: "Cancel run" })).toBeDisabled();
    expect(calls.some((call) => call.method === "POST" && call.path === "/api/v1/agent-runs")).toBe(
      true,
    );
  });

  it("cancels an awaiting run and manages LLM profiles", async () => {
    const user = userEvent.setup();
    window.location.hash = "#/agent";
    vi.spyOn(window, "confirm").mockReturnValue(true);

    let profiles: LLMProfile[] = [llmProfileFixture()];
    let run: AgentRunDetail = agentDetailFixture({
      id: "run-2",
      goal: "Cancel me",
      engagement_id: "eng-1",
    });
    const cancelledRuns: string[] = [];
    const profilePatches: unknown[] = [];
    const profileDeletes: string[] = [];

    const calls = mockFetch(
      baseHandlers({
        "GET /api/v1/llm/profiles": () => ({
          body: { items: profiles, total: profiles.length },
        }),
        "PATCH /api/v1/llm/profiles/prof-1": (call) => {
          profilePatches.push(call.body);
          const body = call.body as { enabled?: boolean };
          profiles = profiles.map((profile) =>
            profile.id === "prof-1" ? { ...profile, enabled: body.enabled ?? profile.enabled } : profile,
          );
          return { body: profiles[0] };
        },
        "DELETE /api/v1/llm/profiles/prof-1": () => {
          profileDeletes.push("prof-1");
          profiles = [];
          return { status: 204 };
        },
        "GET /api/v1/engagements": () => ({
          body: { items: [engagementFixture({ allowed_tools: ["curl", "nmap"] })], total: 1 },
        }),
        "GET /api/v1/agent-runs": () => ({
          body: { items: [agentRunFixture(run)], total: 1 },
        }),
        "GET /api/v1/agent-runs/run-2": () => ({ body: run }),
        "POST /api/v1/agent-runs/run-2/cancel": () => {
          cancelledRuns.push("run-2");
          run = {
            ...run,
            status: "cancelled",
            cancel_requested: true,
            finished_at: "2026-01-02T10:06:00Z",
            approvals: run.approvals.map((approval) => ({
              ...approval,
              status: "expired",
              note: "run ended with status 'cancelled' before a decision",
            })),
            steps: run.steps.map((step) =>
              step.id === "step-2"
                ? { ...step, status: "skipped", error: "approval not granted before the run ended" }
                : { ...step, status: "skipped", error: "not executed (cancelled)" },
            ),
            events: [
              ...run.events,
              agentEventFixture({
                id: run.events.length + 1,
                kind: "run.finished",
                message: "Agent run finished with status 'cancelled'",
              }),
            ],
          };
          return { body: run };
        },
      }),
    );

    renderApp();
    expect(await screen.findByRole("heading", { level: 1, name: "Agent" })).toBeInTheDocument();
    const detailPanel = screen.getByRole("region", { name: "Run detail" });
    const detail = within(detailPanel);
    expect(await detail.findByText("Cancel me", { selector: ".agent-goal" })).toBeInTheDocument();
    expect(detail.getByTestId("approval-approval-1")).toBeInTheDocument();

    const cancelButton = detail.getByRole("button", { name: "Cancel run" });
    expect(cancelButton).toBeEnabled();
    await user.click(cancelButton);
    expect(cancelledRuns).toEqual(["run-2"]);
    expect((await screen.findAllByText(/Cancellation requested/)).length).toBeGreaterThanOrEqual(1);
    expect(calls.some((call) => call.method === "POST" && call.path === "/api/v1/agent-runs/run-2/cancel")).toBe(true);
    await waitFor(() => expect(detail.getByText("Cancelled")).toBeInTheDocument());
    expect(detail.queryByTestId("approval-approval-1")).toBeNull();
    expect(detail.getByRole("button", { name: "Cancel run" })).toBeDisabled();
    expect(detail.getByText("Run finished")).toBeInTheDocument();

    // Disable the only enabled profile: the start button is disabled and a hint explains why.
    const profilesPanel = screen.getByRole("region", { name: "LLM profiles" });
    expect(await within(profilesPanel).findByText("Enabled")).toBeInTheDocument();
    await user.click(within(profilesPanel).getByRole("button", { name: "Disable" }));
    expect(profilePatches).toEqual([{ enabled: false }]);
    await waitFor(() => expect(within(profilesPanel).getByText("Disabled")).toBeInTheDocument());
    expect(within(profilesPanel).getByRole("button", { name: "Enable" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Start agent" })).toBeDisabled();
    expect(screen.getByText("Add and enable at least one LLM profile first.")).toBeInTheDocument();

    // Delete the profile: empty state returns.
    await user.click(within(profilesPanel).getByRole("button", { name: "Delete profile mock" }));
    expect(profileDeletes).toEqual(["prof-1"]);
    expect(await within(profilesPanel).findByText(/No LLM profiles yet/)).toBeInTheDocument();
    expect(calls.some((call) => call.method === "DELETE" && call.path === "/api/v1/llm/profiles/prof-1")).toBe(true);
  });
});

describe("coverage ledger and retest", () => {
  it("shows the coverage ledger, imports an OpenAPI spec and triggers a retest run", async () => {
    const user = userEvent.setup();
    window.location.hash = "#/engagements";

    let coverage = coverageReportFixture();
    const specPosts: unknown[] = [];
    let retestCalls = 0;

    const calls = mockFetch(
      baseHandlers({
        "GET /api/v1/engagements": () => ({
          body: { items: [engagementFixture({ allowed_tools: ["curl"] })], total: 1 },
        }),
        "GET /api/v1/findings": () => ({
          body: findingListFixture({ items: [findingFixture({ source_tool: "curl" })] }),
        }),
        "GET /api/v1/findings/finding-1": () => ({
          body: findingDetailFixture({ source_tool: "curl" }),
        }),
        "GET /api/v1/reports": () => ({ body: { items: [], total: 0 } }),
        "GET /api/v1/engagements/eng-1/coverage": () => ({ body: coverage }),
        "POST /api/v1/engagements/eng-1/api-spec": (call) => {
          specPosts.push(call.body);
          coverage = coverageReportFixture({
            entries: [...coverage.entries, coverageEntryFixture()],
            totals: {
              ...coverage.totals,
              endpoints_total: 3,
              spec_endpoints: 3,
              gaps: 2,
              coverage_percent: 33.3,
            },
          });
          return { status: 201, body: { imported: 1, endpoints_total: 3, spec_version: "3.0.3" } };
        },
        "POST /api/v1/findings/finding-1/retest": () => {
          retestCalls += 1;
          return {
            status: 201,
            body: runDetailFixture({
              id: "run-retest-1",
              tools: ["curl"],
              targets: ["http://example.com/"],
              created_by: "retest:operator",
            }),
          };
        },
      }),
    );

    renderApp();
    const card = (await screen.findByText("Acme external")).closest("article") as HTMLElement;
    await user.click(within(card).getByRole("button", { name: "Findings" }));
    expect(await screen.findByRole("heading", { level: 1, name: "Findings" })).toBeInTheDocument();
    await waitFor(() =>
      expect(
        calls.some(
          (call) => call.method === "GET" && call.path === "/api/v1/engagements/eng-1/coverage",
        ),
      ).toBe(true),
    );

    const panel = screen.getByRole("region", { name: "Coverage ledger" });
    const coverageView = within(panel);
    expect(await coverageView.findByText("/admin")).toBeInTheDocument();
    const gapRow = coverageView.getByText("/admin").closest("tr") as HTMLElement;
    expect(within(gapRow).getByText("Gap")).toBeInTheDocument();
    const homeRow = coverageView.getByText("/", { selector: "td" }).closest("tr") as HTMLElement;
    expect(within(homeRow).getByText("Tested")).toBeInTheDocument();
    expect(within(homeRow).getByText("observed")).toBeInTheDocument();
    expect(within(gapRow).getByText("POST")).toBeInTheDocument();
    expect(coverageView.getByText("Endpoints").closest(".coverage-stat")).toHaveTextContent("2");
    expect(coverageView.getByText("Coverage").closest(".coverage-stat")).toHaveTextContent("50 %");
    expect(coverageView.getByText("Verified findings").closest(".coverage-stat")).toHaveTextContent(
      "1",
    );

    // Import an OpenAPI document: posted as {content}, the ledger refreshes with the new gap.
    const spec = "openapi: 3.0.3\npaths:\n  /health:\n    get: {}";
    await user.click(screen.getByLabelText("OpenAPI spec (JSON or YAML)"));
    await user.paste(spec);
    await user.click(screen.getByRole("button", { name: "Import OpenAPI spec" }));
    expect(await screen.findByText("Imported 1 new endpoint(s).")).toBeInTheDocument();
    expect(specPosts).toEqual([{ content: spec }]);
    expect(await coverageView.findByText("/health")).toBeInTheDocument();
    expect(coverageView.getByText("Endpoints").closest(".coverage-stat")).toHaveTextContent("3");
    expect(coverageView.getByText("Coverage").closest(".coverage-stat")).toHaveTextContent("33.3 %");
    expect(screen.getByLabelText("OpenAPI spec (JSON or YAML)")).toHaveValue("");

    // Retest the finding in the sandbox: the API schedules a scoped run.
    expect(retestCalls).toBe(0);
    await user.click(screen.getByRole("button", { name: "Run retest" }));
    expect(
      await screen.findByText("Retest started as run #run-rete."),
    ).toBeInTheDocument();
    expect(retestCalls).toBe(1);
    expect(
      calls.some(
        (call) => call.method === "POST" && call.path === "/api/v1/findings/finding-1/retest",
      ),
    ).toBe(true);
    expect(
      calls.some(
        (call) =>
          call.method === "POST" && call.path === "/api/v1/engagements/eng-1/api-spec",
      ),
    ).toBe(true);
  });
});
