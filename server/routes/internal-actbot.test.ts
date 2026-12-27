import { describe, expect, it, vi } from "vitest";

import { createInternalActBotRoutes } from "./internal-actbot.ts";
import { PASS, type RouteContext } from "./table.ts";

function setup(over: { kind?: string; requestId?: string | null; heard?: boolean; body?: unknown } = {}) {
  const channel = {
    teammates: vi.fn(async () => []),
    ask: vi.fn(async () => ({ to: "Aomsin", conversationId: "c1" })),
    projects: vi.fn(async () => [{ id: "p1", key: "ACT", name: "ActBot" }]),
    createTask: vi.fn(async () => ({ id: "t1", number: "ACT-7", project: "ACT" })),
  };
  const route = createInternalActBotRoutes({
    capability: { kind: over.kind ?? "agents", botId: "bot1", threadId: "thread1" }, channel, readBody: async () => over.body,
    ownerRequest: () => (over.requestId === undefined ? "m1" : over.requestId), heardFromTeammates: () => over.heard ?? false,
  });
  const json = vi.fn();
  const call = async (method: string, path: string) => {
    const answered = await route({ res: {}, path: `/api/internal/actbot/${path}`, method, json } as unknown as RouteContext);
    return answered === PASS ? PASS : json.mock.calls.at(-1)?.[1];
  };
  return { channel, call };
}
const TASK = { project: "ACT", task: { title: "Fix login" } };

describe("internal ActBot routes", () => {
  it("answers only its own paths, and only a bot's own turn", async () => {
    expect(await setup().call("GET", "tasks")).toBe(PASS);
    expect(await setup().call("GET", "other")).toBe(PASS);
    for (const [method, path] of [["GET", "bots"], ["POST", "ask"], ["GET", "projects"], ["POST", "tasks"]] as const) {
      expect(await setup({ kind: "computer", body: TASK }).call(method, path)).toBe(403);
    }
  });

  it.each([["an unproven turn", { requestId: null }], ["a turn a teammate answered in", { heard: true }]])("refuses projects and tasks to %s, but not teammates", async (_name, over) => {
    const { channel, call } = setup({ ...over, body: TASK });
    expect([await call("GET", "projects"), await call("POST", "tasks")]).toEqual([403, 403]);
    expect(channel.projects).not.toHaveBeenCalled();
    expect(channel.createTask).not.toHaveBeenCalled();
    expect(await call("GET", "bots")).toBe(200);
  });

  it("creates the task for the proven request, never an identity from the body", async () => {
    const { channel, call } = setup({ body: { ...TASK, fromBotId: "other", requestId: "forged" } });
    expect(await call("POST", "tasks")).toBe(201);
    expect(channel.createTask).toHaveBeenCalledWith({ ...TASK, fromBotId: "bot1", fromThreadId: "thread1", requestId: "m1" });
  });

  it("answers 400 to a malformed body, and a channel's own refusal with its status", async () => {
    expect(await setup({ body: { project: "ACT", task: {} } }).call("POST", "tasks")).toBe(400);
    expect(await setup({ body: {} }).call("POST", "ask")).toBe(400);
    const { channel, call } = setup();
    channel.projects.mockRejectedValueOnce(Object.assign(new Error("off"), { status: 409 }));
    expect(await call("GET", "projects")).toBe(409);
    channel.projects.mockRejectedValueOnce(new Error("network"));
    expect(await call("GET", "projects")).toBe(502);
  });
});
