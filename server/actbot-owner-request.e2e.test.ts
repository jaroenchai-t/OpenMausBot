import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { afterAll, beforeAll, expect, it, vi } from "vitest";

import { launchVerificationServer, type VerificationServer } from "../scripts/control-omb.ts";

// ActBot projects and tasks carry the owner's rights. On a real server, only a turn the owner's own line started, or work
// handed on from one, gets past the owner check; the channel is off here, so passing it answers 409 (off) and failing it 403.
let fixture: VerificationServer;
let owner = "", limited = "";
const children: ChildProcess[] = [];

const api = async (method: string, path: string, body?: unknown, headers: Record<string, string> = {}) => {
  const response = await fetch(`${fixture.info.url}${path}`, {
    method, headers: { "content-type": "application/json", origin: fixture.info.url, ...headers }, ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  return { status: response.status, body: await response.json() as any };
};
const pair = async (scopes: string[]) => {
  const opened = await api("POST", "/api/auth/pairing", { label: scopes.join("+"), scopes });
  return (await api("POST", "/api/auth/pair", { code: opened.body.code })).body.token as string;
};
const newBot = async (name: string) => (await api("POST", "/api/bots", { name })).body.bot.id as string;

/** The agents server of the next turn `start` causes. The fake model hangs, so its capability stays live. */
async function nextTurn(start: () => Promise<unknown>): Promise<{ env: Record<string, string>; call(name: string, args: unknown): Promise<any> }> {
  const dump = join(fixture.info.dataDir, "fake-claude-dump.json");
  rmSync(dump, { force: true });
  await start();
  await vi.waitFor(() => expect(existsSync(dump)).toBe(true), { timeout: 15_000 });
  const agents = await vi.waitFor(() => JSON.parse(readFileSync(dump, "utf8")).mcpConfig.mcpServers.agents, { timeout: 5_000 });
  return {
    env: agents.env,
    async call(name, args) {
      const child = spawn(agents.command, agents.args, { env: { PATH: process.env.PATH, HOME: fixture.info.dataDir, ...agents.env }, stdio: ["pipe", "pipe", "ignore"] });
      children.push(child);
      const answer = new Promise<any>((resolve) => createInterface({ input: child.stdout! }).on("line", (line) => { const message = JSON.parse(line); if (message.id === 2) resolve(message.result); }));
      for (const message of [{ id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } }, { id: 2, method: "tools/call", params: { name, arguments: args } }]) {
        child.stdin!.write(`${JSON.stringify({ jsonrpc: "2.0", ...message })}\n`);
      }
      return answer;
    },
  };
}
const say = (botId: string, token: string, text: string) => nextTurn(async () => {
  expect((await api("POST", `/api/bots/${botId}/messages`, { text }, { authorization: `Bearer ${token}` })).status).toBe(202);
});
/** Status of both calls with a turn's own capability. */
const reach = async (turn: { env: Record<string, string> }) => {
  const headers = { authorization: `Bearer ${turn.env.OMB_COMMS_TOKEN}` };
  return [
    (await api("GET", "/api/internal/actbot/projects", undefined, headers)).status,
    (await api("POST", "/api/internal/actbot/tasks", { project: "ACT", task: { title: "x" } }, headers)).status,
  ];
};
const handOn = (turn: Awaited<ReturnType<typeof nextTurn>>, to: string) => nextTurn(async () => {
  const result = await turn.call("coordinate_bots", { bot_ids: [to], message: "Create the task in ActBot." });
  expect(result.isError, JSON.stringify(result)).not.toBe(true);
});
const openThread = (turn: Awaited<ReturnType<typeof nextTurn>>) => nextTurn(async () => {
  const result = await turn.call("start_thread", { title: "ActBot task", message: "Create the task in ActBot." });
  expect(result.isError, JSON.stringify(result)).not.toBe(true);
});

beforeAll(async () => {
  fixture = await launchVerificationServer({ FAKE_CLAUDE_MODE: "hang" });
  owner = await pair(["admin", "client"]);
  limited = await pair(["client"]);
}, 60_000);

afterAll(async () => {
  for (const child of children) child.kill();
  await fixture?.close();
});

it("lets the owner's own request through, and work it hands on", async () => {
  const turn = await say(await newBot("Mali"), owner, "Create a task in ActBot.");
  expect(await reach(turn)).toEqual([409, 409]);
  const handed = await handOn(turn, await newBot("Helper"));
  expect(await reach(handed)).toEqual([409, 409]);
}, 60_000);

it("refuses another sender's request, the work it hands on and the thread it opens", async () => {
  const turn = await say(await newBot("Nok"), limited, "Create a task in ActBot.");
  expect(await reach(turn)).toEqual([403, 403]);
  expect(await reach(await handOn(turn, await newBot("Second")))).toEqual([403, 403]);
  expect(await reach(await openThread(turn))).toEqual([403, 403]);
}, 60_000);
