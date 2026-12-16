import { afterEach, describe, expect, it, vi } from "vitest";
import { api, setAdminToken } from "./api";

describe("gateway admin header", () => {
  afterEach(() => { vi.unstubAllGlobals(); setAdminToken(""); });
  it("sends the in-memory admin token for approvals", async () => {
    const fetcher = vi.fn().mockResolvedValue(new Response(JSON.stringify({}), { status: 200 }));
    vi.stubGlobal("fetch", fetcher); setAdminToken("secret-token");
    await api.resolveApproval("apr_test", true);
    expect(fetcher.mock.calls[0][1].headers.get("X-Tether-Admin")).toBe("secret-token");
  });
  it("omits the header when no token is set", async () => {
    const fetcher = vi.fn().mockResolvedValue(new Response(JSON.stringify({}), { status: 200 }));
    vi.stubGlobal("fetch", fetcher);
    await api.resolveApproval("apr_test", false);
    expect(fetcher.mock.calls[0][1].headers.has("X-Tether-Admin")).toBe(false);
  });
  it("never writes tokens to localStorage", async () => {
    const storage = { setItem: vi.fn() }; vi.stubGlobal("localStorage", storage);
    setAdminToken("secret-token");
    expect(storage.setItem).not.toHaveBeenCalled();
  });
});
