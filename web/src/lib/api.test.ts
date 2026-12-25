import { afterEach, describe, expect, it, vi } from "vitest";

import { api, ApiError, formatDetail, getCookie } from "./api";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("getCookie", () => {
  it("returns undefined when the cookie is missing", () => {
    expect(getCookie("atrei_csrf")).toBeUndefined();
  });

  it("reads URL-encoded cookie values", () => {
    document.cookie = "atrei_csrf=abc%3D123";
    expect(getCookie("atrei_csrf")).toBe("abc=123");
  });
});

describe("api client", () => {
  it("attaches the CSRF header from the cookie on unsafe methods", async () => {
    document.cookie = "atrei_csrf=csrf-token-123";
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    }));
    vi.stubGlobal("fetch", fetchMock);

    await api.post("/engagements", { name: "x" });
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/engagements");
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("same-origin");
    expect(new Headers(init.headers).get("X-CSRF-Token")).toBe("csrf-token-123");
    expect(new Headers(init.headers).get("Content-Type")).toBe("application/json");
    expect(init.body).toBe(JSON.stringify({ name: "x" }));
  });

  it("does not send a CSRF header on safe GET requests", async () => {
    document.cookie = "atrei_csrf=csrf-token-123";
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ items: [] }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    }));
    vi.stubGlobal("fetch", fetchMock);

    await api.get("/engagements");
    const [, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(init.method).toBe("GET");
    expect(new Headers(init.headers).get("X-CSRF-Token")).toBeNull();
  });

  it("returns undefined for 204 No Content", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(null, { status: 204 })));
    await expect(api.delete("/engagements/1")).resolves.toBeUndefined();
  });

  it("raises ApiError with the parsed detail on errors", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(JSON.stringify({ detail: "Invalid username or password" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );
    await expect(api.post("/auth/login", {})).rejects.toMatchObject({
      name: "ApiError",
      status: 401,
      message: "Invalid username or password",
    });
  });

  it("dispatches atrei:unauthorized when a non-auth request returns 401", async () => {
    const listener = vi.fn();
    window.addEventListener("atrei:unauthorized", listener);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify({ detail: "Session expired" }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      })),
    );
    await expect(api.get("/engagements")).rejects.toBeInstanceOf(ApiError);
    expect(listener).toHaveBeenCalledTimes(1);
    window.removeEventListener("atrei:unauthorized", listener);
  });

  it("wraps network failures as ApiError status 0", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new TypeError("fetch failed"))));
    await expect(api.get("/health")).rejects.toMatchObject({ status: 0, message: "network" });
  });
});

describe("formatDetail", () => {
  it("renders string details", () => {
    expect(formatDetail({ detail: "Nope" }, "fallback")).toBe("Nope");
  });

  it("renders FastAPI validation errors", () => {
    const detail = {
      detail: [
        { loc: ["body", "password"], msg: "Too short" },
        { loc: ["body", "username"], msg: "Bad format" },
      ],
    };
    expect(formatDetail(detail, "fallback")).toBe("password: Too short; username: Bad format");
  });

  it("falls back for unknown payloads", () => {
    expect(formatDetail(null, "fallback")).toBe("fallback");
    expect(formatDetail({ detail: [] }, "fallback")).toBe("fallback");
  });
});
