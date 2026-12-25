import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import i18n from "./i18n";
import {
  adminUser,
  askDecisionFixture,
  auditEntriesFixture,
  auditVerifyFixture,
  authedStatus,
  egressListFixture,
  engagementFixture,
  mockFetch,
  policyRulesFixture,
  renderApp,
  runDetailFixture,
  runFixture,
  runTaskFixture,
  summaryFixture,
  taskOutputFixture,
  toolCatalogFixture,
  type ApiHandler,
} from "./test/utils";

const HEALTH = {
  status: "ok",
  version: "0.1.0",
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
