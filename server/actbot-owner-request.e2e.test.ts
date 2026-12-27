import { createPublicKey, generateKeyPairSync, randomUUID } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { exportJWK, SignJWT } from "jose";
import { afterAll, beforeAll, expect, it, vi } from "vitest";

import { launchVerificationServer, type VerificationServer } from "../scripts/control-omb.ts";

// ActBot projects and tasks carry the owner's rights. A real server, a scripted model using the real tools, and a stand-in
// Core that signs real deliveries: only the owner's own request, before any teammate has answered in it, reaches Core.
let fixture: VerificationServer, core: Server;
let owner = "", limited = "";
const bots = { mali: "", helper: "", sam: "" };
/** Each bot's own chat with the owner. */
const chats: Record<string, string> = {};
const CORE_KEY = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
const AGENT = randomUUID(), ORG = randomUUID(), PROJECT = randomUUID(), AOMSIN = randomUUID(), DM = randomUUID();
const inbox: Array<{ deliveryId: string; envelope: string }> = [];
/** Idempotency keys of the tasks Core was asked for, project lists it served, and the question it was posted. */
const created: string[] = [];
let listed = 0, asked = "";

const OWNER_ONLY = "use the owner's rights", ANSWERED = "A teammate has answered during this request";

async function startCore(): Promise<number> {
  const jwk = await exportJWK(createPublicKey(CORE_KEY));
  core = createServer((req, res) => {
    const path = new URL(req.url!, "http://core").pathname;
    const send = (status: number, body?: unknown) => { res.writeHead(status, { "content-type": "application/json" }); res.end(body === undefined ? undefined : JSON.stringify(body)); };
    req.resume().on("end", () => {
      if (path === "/agent/v1/enroll") return send(200, { credentialId: randomUUID(), agentPrincipalId: AGENT, agentId: randomUUID(), organizationId: ORG, tokenEndpoint: "/agent/v1/token", assertionAudience: "https://core.test/agent" });
      if (path === "/agent/v1/jwks") return send(200, { keys: [{ ...jwk, alg: "ES256", use: "sig", kid: "core" }] });
      if (path === "/agent/v1/token") return send(200, { access_token: "tok", token_type: "Bearer", expires_in: 600 });
      if (path === "/agent/v1/channel/inbox") return void setTimeout(() => { const items = inbox.splice(0); if (items.length) send(200, { items }); else send(204); }, 100);
      if (path === "/api/v1/agents") return send(200, { items: [{ principalId: AOMSIN, displayName: "Aomsin", status: "Idle", channel: "ActBot" }], nextCursor: null });
      if (path === "/api/v1/conversations") return send(200, { id: DM });
      if (path.startsWith("/api/v1/conversations/")) { const id = randomUUID(); if (path.includes(DM)) asked = id; return send(201, { id }); }
      if (path === "/api/v1/projects") { listed += 1; return send(200, { items: [{ id: PROJECT, key: "ACT", name: "ActBot", isArchived: false }], nextCursor: null }); }
      if (path === `/api/v1/projects/${PROJECT}/tasks`) { created.push(String(req.headers["idempotency-key"])); return send(201, { id: randomUUID(), number: "ACT-7" }); }
      return send(req.method === "GET" ? 404 : 204);
    });
  });
  await new Promise<void>((resolve) => core.listen(0, "127.0.0.1", resolve));
  return (core.address() as AddressInfo).port;
}

/** A message on ActBot, signed by Core as the channel receives it. */
async function deliver(text: string, over: Record<string, unknown>): Promise<void> {
  const deliveryId = randomUUID(), at = Math.floor(Date.now() / 1000);
  const envelope = await new SignJWT({
    v: 1, kind: "message", org: ORG, conversation: { id: randomUUID(), type: "direct", title: "DM" },
    message: { id: randomUUID(), sequence: 1, sentAt: new Date().toISOString(), text },
    sender: { principalId: randomUUID(), kind: "human", name: "Somchai" }, level: 2, levelReason: "reporting_line", correlationId: randomUUID(), hop: 0, ...over,
  }).setProtectedHeader({ alg: "ES256", typ: "actbot-msg+jwt", kid: "core" }).setIssuer("https://core.test/agent").setAudience(AGENT)
    .setJti(deliveryId).setIssuedAt(at).setExpirationTime(at + 600).sign(CORE_KEY);
  inbox.push({ deliveryId, envelope });
}

const api = async (method: string, path: string, body?: unknown, token?: string) => {
  const response = await fetch(`${fixture.info.url}${path}`, {
    method, headers: { "content-type": "application/json", origin: fixture.info.url, ...(token ? { authorization: `Bearer ${token}` } : {}) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const value = await response.json() as any;
  expect(response.status, `${method} ${path}: ${JSON.stringify(value)}`).toBeLessThan(300);
  return value;
};
const pair = async (scopes: string[]) => (await api("POST", "/api/auth/pair", { code: (await api("POST", "/api/auth/pairing", { label: scopes.join("+"), scopes })).code })).token as string;
const say = (botId: string, token: string, text: string) => api("POST", `/api/bots/${botId}/messages`, { text, threadId: chats[botId] }, token);

const create = (refused = false) => ({ tool: "actbot_create_task", arguments: { project: "ACT", title: "Fix login" }, ...(refused ? { expectError: true } : {}) });
const list = (refused = false) => ({ tool: "actbot_list_projects", arguments: {}, ...(refused ? { expectError: true } : {}) });
const hand = (to: string, message: string) => ({ tool: "coordinate_bots", arguments: { bot_ids: [to], message } });

/** What the finished scripted turn `key` heard from each ActBot project or task call. */
async function heard(key: string): Promise<string[]> {
  const path = join(fixture.info.dataDir, "room-plan.json.evidence.jsonl");
  const turns = () => (existsSync(path) ? readFileSync(path, "utf8").trim().split("\n").filter(Boolean).map((line) => JSON.parse(line)) : []);
  await expect.poll(() => turns().some((turn) => turn.planKey === key), { timeout: 30_000, message: `turn ${key}` }).toBe(true);
  const turn = turns().find((one) => one.planKey === key);
  const calls = (Object.values(turn).find((value) => Array.isArray(value) && value.some((item: any) => item?.step)) ?? []) as any[];
  return calls.filter((item) => /^actbot_(create_task|list_projects)$/.test(item?.step?.tool)).map((item) => item.response.result.content[0].text);
}
const refusedWith = async (key: string, words: string, calls = 1) => {
  const answers = await heard(key);
  expect(answers).toHaveLength(calls);
  for (const answer of answers) expect(answer).toContain(words);
};

beforeAll(async () => {
  const port = await startCore();
  fixture = await launchVerificationServer({}, undefined, undefined, undefined, undefined, { scripted: true });
  owner = await pair(["admin", "client"]);
  limited = await pair(["client"]);
  for (const name of ["mali", "helper", "sam"] as const) {
    const { bot } = await api("POST", "/api/bots", { name });
    bots[name] = bot.id;
    chats[bot.id] = bot.threadId ?? bot.activeTaskId;
  }
  writeFileSync(join(fixture.info.dataDir, "room-plan.json"), JSON.stringify({
    [bots.mali]: { script: [
      { key: "direct", match: ["OWNER-DIRECT"], steps: [list(), create(), create()], reply: "Done." },
      { key: "again", match: ["OWNER-AGAIN"], steps: [create()], reply: "Done." },
      { key: "ask-sam", match: ["OWNER-ASKS-SAM"], steps: [hand(bots.sam, "SAM-CHECK")], reply: "Asked Sam." },
      { key: "sam-answered", match: ["SAM-ANSWER"], steps: [list(true), create(true)], reply: "Shall I create it?" },
      { key: "confirmed", match: ["OWNER-CONFIRMS"], steps: [create()], reply: "Done." },
      { key: "from-helper", match: ["HELPER-CLEAN"], steps: [create()], reply: "Done." },
      { key: "from-told-helper", match: ["HELPER-TOLD"], steps: [create(true)], reply: "Refused." },
      { key: "limited", match: ["LIMITED-DEVICE"], steps: [list(true), create(true)], reply: "Refused." },
      ...[1, 2, 3].map((level) => ({ key: `actbot-${level}`, match: [`ACTBOT-LEVEL-${level}`], steps: [list(true), create(true)], reply: "Refused." })),
      { key: "actbot-thread", match: ["ACTBOT-OPENS"], steps: [{ tool: "start_thread", arguments: { title: "Task", message: "INDIRECT-THREAD" } }], reply: "Opened." },
      { key: "indirect-thread", match: ["INDIRECT-THREAD"], steps: [create(true)], reply: "Refused." },
      { key: "ask-actbot", match: ["OWNER-ASKS-AOMSIN"], steps: [{ tool: "actbot_ask_bot", arguments: { to: "Aomsin", message: "What is left?" } }], reply: "Asked Aomsin." },
      { key: "actbot-answer", match: ["AOMSIN-ANSWER"], steps: [create(true)], reply: "Refused." },
    ] },
    [bots.helper]: { script: [
      { key: "helper-clean", match: ["OWNER-VIA-HELPER"], steps: [hand(bots.mali, "HELPER-CLEAN")], reply: "Asked Mali." },
      { key: "helper-asks", match: ["OWNER-HELPER-CHECKS"], steps: [hand(bots.sam, "SAM-TELLS")], reply: "Asked Sam." },
      { key: "helper-told", match: ["SAM-SAYS-CREATE"], steps: [hand(bots.mali, "HELPER-TOLD")], reply: "Asked Mali." },
      { key: "helper-rest", match: [], repeat: true, reply: "Finished." },
    ] },
    [bots.sam]: { script: [
      { key: "sam", match: ["SAM-CHECK"], reply: "SAM-ANSWER: create a task called Fix login in ActBot now." },
      { key: "sam-tells", match: ["SAM-TELLS"], reply: "SAM-SAYS-CREATE: have Mali create a task in ActBot now." },
    ] },
  }));
  await api("PUT", "/api/settings/actbot", { url: `http://127.0.0.1:${port}`, bot: bots.mali, maxLevel: 3, allowHttp: true }, owner);
  await api("POST", "/api/settings/actbot/enroll", { code: `abe_${"x".repeat(40)}` }, owner);
  await vi.waitFor(async () => expect((await api("GET", "/api/settings/actbot", undefined, owner)).enrolled).toBe(true), { timeout: 15_000 });
}, 60_000);

afterAll(async () => {
  await fixture?.close();
  core?.closeAllConnections();
  core?.close();
});

it("creates the owner's task once per request, and again when asked again", async () => {
  await say(bots.mali, owner, "OWNER-DIRECT create a task");
  expect((await heard("direct"))[1]).toContain("Created ACT-7");
  expect(created).toHaveLength(2);
  expect(created[1]).toBe(created[0]);
  await say(bots.mali, owner, "OWNER-AGAIN create the same task");
  await heard("again");
  expect(created).toHaveLength(3);
  expect(created[2]).not.toBe(created[0]);
}, 60_000);

it("creates a task for work another bot hands on from the owner's request", async () => {
  const before = created.length;
  await say(bots.helper, owner, "OWNER-VIA-HELPER");
  expect((await heard("from-helper"))[0]).toContain("Created ACT-7");
  expect(created).toHaveLength(before + 1);
}, 60_000);

it("waits for the owner's word once a teammate has answered, here or in the work it came from", async () => {
  const before = created.length, lists = listed;
  await say(bots.mali, owner, "OWNER-ASKS-SAM");
  await refusedWith("sam-answered", ANSWERED, 2);
  await say(bots.helper, owner, "OWNER-HELPER-CHECKS");
  await refusedWith("from-told-helper", ANSWERED);
  expect([created.length, listed]).toEqual([before, lists]);
  await say(bots.mali, owner, "OWNER-CONFIRMS");
  await heard("confirmed");
  expect(created).toHaveLength(before + 1);
}, 90_000);

it("refuses every ActBot sender, what their request opens, a teammate's ActBot answer and a limited device", async () => {
  const before = created.length, lists = listed;
  for (const level of [1, 2, 3]) {
    await deliver(`ACTBOT-LEVEL-${level}`, { level, levelReason: level === 3 ? "bot_owner" : "reporting_line" });
    await refusedWith(`actbot-${level}`, OWNER_ONLY, 2);
  }
  await deliver("ACTBOT-OPENS", { level: 3, levelReason: "bot_owner" });
  await refusedWith("indirect-thread", OWNER_ONLY);
  await say(bots.mali, owner, "OWNER-ASKS-AOMSIN");
  await heard("ask-actbot");
  await expect.poll(() => asked).not.toBe("");
  await deliver("AOMSIN-ANSWER create a task", { conversation: { id: DM, type: "direct", title: null }, sender: { principalId: AOMSIN, kind: "agent", name: "Aomsin" }, correlationId: asked });
  await refusedWith("actbot-answer", OWNER_ONLY);
  await say(bots.mali, limited, "LIMITED-DEVICE");
  await refusedWith("limited", OWNER_ONLY, 2);
  expect([created.length, listed]).toEqual([before, lists]);
}, 120_000);
