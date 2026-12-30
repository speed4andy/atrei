import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";

import i18n from "../i18n";
import { createQueryClient } from "../lib/queryClient";
import type { OastToken } from "../lib/types";
import { mockFetch } from "../test/utils";
import { OastPanel } from "./OastPanel";
import { ToastProvider } from "./Toast";

function tokenFixture(overrides: Partial<OastToken> = {}): OastToken {
  return {
    id: "oast-1",
    engagement_id: "eng-1",
    token: "atrei0123456789abcdef0123",
    description: "SSRF in avatar import",
    created_by: "operator",
    created_at: "2026-01-02T10:00:00Z",
    expires_at: "2030-01-03T10:00:00Z",
    expired: false,
    callback_count: 0,
    first_callback_at: null,
    last_callback_at: null,
    callbacks: [],
    callback_url: "/api/v1/oast/callback/atrei0123456789abcdef0123",
    ...overrides,
  };
}

function renderPanel(engagementId: string) {
  return render(
    <QueryClientProvider client={createQueryClient()}>
      <ToastProvider>
        <OastPanel engagementId={engagementId} />
      </ToastProvider>
    </QueryClientProvider>,
  );
}

describe("OAST panel", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("en");
  });

  it("asks for an engagement before calling the API", () => {
    const calls = mockFetch(() => undefined);
    renderPanel("");

    expect(screen.getByText("Select an engagement to work with OAST tokens.")).toBeInTheDocument();
    expect(calls).toHaveLength(0);
  });

  it("creates a token and shows a received callback with its redacted evidence", async () => {
    const user = userEvent.setup();
    let items: OastToken[] = [];
    const calls = mockFetch((call) => {
      if (call.path === "/api/v1/engagements/eng-1/oast-tokens") {
        if (call.method === "GET") {
          return { body: { items, total: items.length } };
        }
        items = [
          tokenFixture({
            callback_count: 1,
            callbacks: [
              {
                ts: "2026-01-02T10:05:00Z",
                method: "GET",
                path: "/api/v1/oast/callback/atrei0123456789abcdef0123",
                remote_ip: "203.0.113.7",
                evidence_id: "ev-9",
              },
            ],
          }),
        ];
        return { status: 201, body: items[0] };
      }
      if (call.path === "/api/v1/evidence/ev-9/content") {
        return { body: { id: "ev-9", content: "OAST callback\nauthorization: [REDACTED]" } };
      }
      return undefined;
    });
    renderPanel("eng-1");

    expect(await screen.findByText("This engagement has no OAST tokens yet.")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Description"), "  SSRF in avatar import ");
    await user.selectOptions(screen.getByLabelText("Lifetime"), "72");
    await user.click(screen.getByRole("button", { name: "Create token" }));

    expect(await screen.findByText("203.0.113.7", { exact: false })).toBeInTheDocument();
    expect(calls.find((call) => call.method === "POST")?.body).toEqual({
      description: "SSRF in avatar import",
      ttl_hours: 72,
    });
    expect(
      screen.getByText(`${window.location.origin}${tokenFixture().callback_url}`),
    ).toBeInTheDocument();
    expect(screen.getByText("Live")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "View evidence" }));
    expect(await screen.findByText(/authorization: \[REDACTED\]/)).toBeInTheDocument();
  });

  it("marks expired tokens and surfaces the API refusal when creating fails", async () => {
    const user = userEvent.setup();
    mockFetch((call) =>
      call.method === "GET"
        ? { body: { items: [tokenFixture({ expired: true })], total: 1 } }
        : { status: 404, body: { detail: "Engagement not found" } },
    );
    renderPanel("eng-1");

    expect(await screen.findByText("Expired")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Create token" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Engagement not found");
  });
});
