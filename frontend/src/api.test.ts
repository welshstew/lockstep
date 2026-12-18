import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError } from "./api";

function answer(status: number, body: string, statusText = "") {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(status === 204 ? null : body, { status, statusText })));
}

async function failure(): Promise<ApiError> {
  try {
    await api.pkiMounts("c1");
  } catch (e) {
    return e as ApiError;
  }
  throw new Error("the call didn't fail");
}

afterEach(() => { vi.unstubAllGlobals(); });

describe("API errors", () => {
  it("sends the CSRF header and same-origin credentials", async () => {
    answer(200, "[]");
    await api.pkiMounts("c1");
    const [path, init] = vi.mocked(fetch).mock.calls[0];
    expect(path).toBe("/api/pki/mounts?conn_id=c1");
    expect(init).toMatchObject({ credentials: "same-origin" });
    expect((init!.headers as Record<string, string>)["X-Requested-With"]).toBe("lockstep");
  });

  it("uses the server's message, as text or in a detail object", async () => {
    answer(403, JSON.stringify({ detail: "permission denied" }));
    expect(await failure()).toMatchObject({ status: 403, message: "permission denied" });
    answer(401, JSON.stringify({ detail: { message: "Signed out", reconnect: true } }));
    const e = await failure();
    expect(e).toBeInstanceOf(ApiError);
    expect(e.message).toBe("Signed out");
    expect(e.reconnect).toBe(true);
  });

  it("joins validation errors", async () => {
    answer(422, JSON.stringify({ detail: [{ msg: "field required" }, { msg: "too long" }] }));
    expect((await failure()).message).toBe("field required; too long");
  });

  it("blames a proxy for an answer that isn't JSON", async () => {
    answer(502, "<html>Bad Gateway</html>", "Bad Gateway");
    const e = await failure();
    expect(e.status).toBe(502);
    expect(e.message).toMatch(/^The server didn't answer in time.*HTTP 502 Bad Gateway.*probably a proxy/);
    answer(500, "oops");
    expect((await failure()).message).toMatch(/^The server sent an unexpected answer \(HTTP 500/);
  });

  it("falls back to the status text when there's no detail", async () => {
    answer(500, "{}", "Internal Server Error");
    expect((await failure()).message).toBe("Internal Server Error");
  });
});
