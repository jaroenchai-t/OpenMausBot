import { describe, expect, it } from "vitest";

import { OUTSIDE, type WorkOrigin } from "../peer-provenance.ts";
import { OWN_SERVER_LENDER, personKey } from "../person-key.ts";
import type { Message } from "../store.ts";
import { heardFromTeammates, ownerRequestId, type OwnerRequestFacts } from "./owner-request.ts";

const device = { id: "device-1", scopes: ["admin", "client"] } as ReturnType<OwnerRequestFacts["sessions"]>[number];
const me = personKey(device);
const user: WorkOrigin = { kind: "user", request: "create a task" };
const line = (over: Partial<Message> = {}) => ({ id: "m1", at: 1, role: "user", kind: "text", text: "create a task", sender: { id: me, name: "Me" }, ...over }) as Message;
const facts = (over: Partial<OwnerRequestFacts> = {}, request: Partial<NonNullable<OwnerRequestFacts["request"]>> = {}): OwnerRequestFacts => ({
  own: { admin: null }, generation: "g1", request: { messageId: "m1", generations: new Set(["g1"]), origin: user, ...request },
  line: line(), ownWindow: false, actingFor: me, sessions: () => [device], ...over,
});
const handedLine = line({ sender: undefined, peerAsk: { botId: "b2", name: "Other" } as unknown as Message["peerAsk"] });

describe("ownerRequestId", () => {
  it("names the owner's own request, from a device or the app's window", () => {
    expect(ownerRequestId(facts())).toBe("m1");
    expect(ownerRequestId(facts({ line: line({ sender: undefined }), ownWindow: true }))).toBe("m1");
  });

  it("names handed-on work only with the hand-on's own proof", () => {
    const lent: WorkOrigin = { ...user, person: me, lends: true };
    expect(ownerRequestId(facts({ line: handedLine }, { origin: lent }))).toBe("m1");
    expect(ownerRequestId(facts({ line: handedLine, actingFor: OWN_SERVER_LENDER }, { origin: { ...user, person: OWN_SERVER_LENDER, lends: true } }))).toBe("m1");
    const noLine = { messageId: undefined };
    expect(ownerRequestId(facts({ line: undefined }, { ...noLine, origin: lent }))).toBe("g1");
    expect(ownerRequestId(facts({ line: undefined }, { ...noLine, origin: { ...user, person: me } }))).toBeNull();
    expect(ownerRequestId(facts({ line: undefined }, noLine))).toBeNull();
    expect(ownerRequestId(facts({ line: undefined, actingFor: null }, { ...noLine, origin: lent }))).toBeNull();
    expect(ownerRequestId(facts({ line: handedLine }, { origin: { ...user, person: me } }))).toBeNull();
    expect(ownerRequestId(facts({ line: handedLine, actingFor: null }, { origin: lent }))).toBeNull();
  });

  it.each([
    ["an ActBot sender", facts({ line: line({ sender: { id: "actbot:88888888", name: "Somchai" } }) })],
    ["a relayed ActBot line", facts({ line: line({ sender: { name: "Somchai" }, relayed: true }), ownWindow: true })],
    ["an unnamed line nobody can place", facts({ line: line({ sender: undefined }) })],
    ["an unknown origin", facts({}, { origin: undefined })],
    ["outside work", facts({}, { origin: OUTSIDE })],
    ["a routine", facts({}, { automation: "schedule" })],
    ["a stopped request", facts({}, { stopped: true })],
    ["another turn", facts({ generation: "g2" })],
    ["a missing line", facts({ line: undefined })],
    ["a shared server", facts({ own: null })],
    ["no request", facts({ request: undefined })],
  ])("refuses %s", (_name, given) => {
    expect(ownerRequestId(given)).toBeNull();
  });
});

describe("heardFromTeammates", () => {
  type Work = NonNullable<ReturnType<Parameters<typeof heardFromTeammates>[1]["node"]>>;
  const work = (id: string, over: Partial<Work> = {}): Work => ({ id, threadId: `t-${id}`, status: "running", executions: 1, ...over });
  const heard = (id: string, all: Work[], turns: string[] = []) => heardFromTeammates(id, {
    node: (one) => all.find((item) => item.id === one), children: (one) => all.filter((item) => item.parentId === one), turnsOf: () => turns,
  });

  it("is false while handed-on work has said nothing back", () => {
    expect(heard("root", [work("root")])).toBe(false);
    expect(heard("root", [work("root"), work("a", { parentId: "root", status: "queued", executions: 0 }), work("b", { parentId: "root" })])).toBe(false);
    expect(heard("a", [work("root", { executions: 2 }), work("a", { parentId: "root", executions: 1 })])).toBe(false);
  });

  it.each<[string, Partial<Work>]>([
    ["finished", { status: "completed" }], ["failed", { status: "failed" }], ["asking", { status: "waiting", question: "Which project?" }], ["answered and running again", { executions: 2 }],
  ])("is true once a teammate has %s, for the turn and for work handed on after it", (_name, over) => {
    const all = [work("root"), work("told", { parentId: "root", ...over }), work("next", { parentId: "root" }), work("deep", { parentId: "next" })];
    for (const id of ["root", "next", "deep"]) expect(heard(id, all)).toBe(true);
  });

  it("counts an earlier turn of the same request", () => {
    expect(heard("later", [work("first"), work("told", { parentId: "first", status: "completed" })], ["first", "later"])).toBe(true);
  });
});
