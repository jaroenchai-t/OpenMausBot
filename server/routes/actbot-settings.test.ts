import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import { ACTBOT_BOOTSTRAP_FILE, ACTBOT_HPKE_STATE_FILE, ACTBOT_KEY_FILE, ACTBOT_PINS_FILE, ACTBOT_STATE_FILE } from "../actbot-channel.ts";
import { ACTBOT_SETTINGS_FILE, type ActBotSettings } from "../actbot-settings.ts";
import { json, readBody } from "../harness/http.ts";
import { createActBotChannelControl } from "../host/actbot-channel-control.ts";
import { requiredScope } from "../request-auth.ts";
import { ACTBOT_ENROLL_PATH, ACTBOT_SETTINGS_PATH, createActBotSettingsRoutes } from "./actbot-settings.ts";
import { dispatchRoutes } from "./table.ts";

const CODE = `abe_${"A".repeat(43)}`;
const BOT = { id: "5c30df12-1a4b-4795-8af9-11d9fba8cc9a", name: "MausBot" };
const servers: Server[] = [];
const dirs: string[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => new Promise((done) => server.close(done))));
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

async function serve(env: NodeJS.ProcessEnv = {}) {
  const dataDir = mkdtempSync(join(tmpdir(), "omb-actbot-settings-"));
  dirs.push(dataDir);
  const built: ActBotSettings[] = [];
  let running = 0;
  const control = createActBotChannelControl({
    dataDir, env, print: () => {},
    build: (settings, log) => {
      built.push(settings);
      return { start: () => { running++; log("started"); }, stop: () => { running--; } };
    },
  });
  control.start();
  const routes = [createActBotSettingsRoutes({ control, dataDir, bots: () => [BOT] })];
  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    const handled = await dispatchRoutes(routes, {
      req, res, url, path: url.pathname, method: req.method ?? "GET",
      auth: { kind: "loopback", scopes: ["admin"] }, json, readBody,
    });
    if (!handled) json(res, 404, { from: "inline routes" });
  });
  servers.push(server);
  await new Promise<void>((ready) => server.listen(0, "127.0.0.1", ready));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const call = (method: string, path: string, body?: unknown) => fetch(`${base}${path}`, {
    method, ...(body === undefined ? {} : { headers: { "content-type": "application/json" }, body: JSON.stringify(body) }),
  });
  return { dataDir, built, running: () => running, call };
}

const SETTINGS = { url: "https://actbot.example.com", bot: BOT.id, maxLevel: 2, vmId: "room64-homelab" };

describe("Settings → ActBot routes", () => {
  it("are admin only: a paired client or a bot's shell cannot change them", () => {
    for (const [method, path] of [["GET", ACTBOT_SETTINGS_PATH], ["PUT", ACTBOT_SETTINGS_PATH], ["DELETE", ACTBOT_SETTINGS_PATH], ["POST", ACTBOT_ENROLL_PATH]] as const) {
      expect(requiredScope(method, path)).toBe("admin");
    }
  });

  it("starts the channel when the address and the bot are saved, without a restart", async () => {
    const t = await serve();
    const before = await (await t.call("GET", ACTBOT_SETTINGS_PATH)).json();
    expect(before).toMatchObject({ source: null, running: false, enrolled: false, bots: [BOT] });

    const r = await t.call("PUT", ACTBOT_SETTINGS_PATH, { ...SETTINGS, url: "https://actbot.example.com/" });
    expect(r.status).toBe(200);
    expect(await r.json()).toMatchObject({ source: "file", running: true, settings: { url: "https://actbot.example.com", bot: BOT.id } });
    expect(t.built).toEqual([{ ...SETTINGS }]);
    expect(t.running()).toBe(1);
    expect(JSON.parse(readFileSync(join(t.dataDir, ACTBOT_SETTINGS_FILE), "utf8"))).toMatchObject({ url: "https://actbot.example.com" });
  });

  it("refuses plain http, a path, an unknown bot and a missing level", async () => {
    const t = await serve();
    for (const body of [
      { ...SETTINGS, url: "http://actbot.example.com" },
      { ...SETTINGS, url: "https://actbot.example.com/api" },
      { ...SETTINGS, url: "https://user:pw@actbot.example.com" },
      { ...SETTINGS, bot: "someone-else" },
      { url: SETTINGS.url, bot: BOT.id },
      { ...SETTINGS, extra: true },
    ]) {
      expect((await t.call("PUT", ACTBOT_SETTINGS_PATH, body)).status).toBe(400);
    }
    expect(existsSync(join(t.dataDir, ACTBOT_SETTINGS_FILE))).toBe(false);
    expect(t.built).toEqual([]);
  });

  it("leaves the bootstrap code for the channel and never echoes it", async () => {
    const t = await serve();
    expect((await t.call("POST", ACTBOT_ENROLL_PATH, { code: CODE })).status).toBe(409);
    await t.call("PUT", ACTBOT_SETTINGS_PATH, SETTINGS);

    expect((await t.call("POST", ACTBOT_ENROLL_PATH, { code: "not-a-code" })).status).toBe(400);
    expect(existsSync(join(t.dataDir, ACTBOT_BOOTSTRAP_FILE))).toBe(false);

    const r = await t.call("POST", ACTBOT_ENROLL_PATH, { code: ` ${CODE}\n` });
    expect(r.status).toBe(202);
    const text = await r.text();
    expect(text).not.toContain(CODE);
    expect(JSON.parse(text)).toMatchObject({ codeWaiting: true, running: true });
    expect(readFileSync(join(t.dataDir, ACTBOT_BOOTSTRAP_FILE), "utf8")).toBe(CODE);
    expect(t.built).toHaveLength(2); // restarted, so the code is picked up at once
    expect(t.running()).toBe(1);
  });

  it("replaces an enrollment only when asked to, keeping the secret key", async () => {
    const t = await serve();
    await t.call("PUT", ACTBOT_SETTINGS_PATH, SETTINGS);
    const cred = { credentialId: "11111111-1111-4111-8111-111111111111", agentPrincipalId: "22222222-2222-4222-8222-222222222222" };
    writeFileSync(join(t.dataDir, ACTBOT_STATE_FILE), JSON.stringify(cred));
    for (const f of [ACTBOT_KEY_FILE, ACTBOT_PINS_FILE, "actbot-channel-hpke.pem"]) writeFileSync(join(t.dataDir, f), "x");
    writeFileSync(join(t.dataDir, ACTBOT_HPKE_STATE_FILE), JSON.stringify({ keyId: "k".repeat(22), credentialId: cred.credentialId }));
    const status = await (await t.call("GET", ACTBOT_SETTINGS_PATH)).json();
    expect(status).toMatchObject({ enrolled: true, credentialId: cred.credentialId, secretKeyId: "k".repeat(22) });

    expect((await t.call("POST", ACTBOT_ENROLL_PATH, { code: CODE })).status).toBe(409);
    expect(existsSync(join(t.dataDir, ACTBOT_STATE_FILE))).toBe(true);

    expect((await t.call("POST", ACTBOT_ENROLL_PATH, { code: CODE, reenroll: true })).status).toBe(202);
    for (const f of [ACTBOT_STATE_FILE, ACTBOT_KEY_FILE, ACTBOT_PINS_FILE, ACTBOT_HPKE_STATE_FILE]) expect(existsSync(join(t.dataDir, f))).toBe(false);
    expect(existsSync(join(t.dataDir, "actbot-channel-hpke.pem"))).toBe(true);
    expect(existsSync(join(t.dataDir, ACTBOT_BOOTSTRAP_FILE))).toBe(true);
  });

  it("turns the channel off", async () => {
    const t = await serve();
    await t.call("PUT", ACTBOT_SETTINGS_PATH, SETTINGS);
    const r = await t.call("DELETE", ACTBOT_SETTINGS_PATH);
    expect(r.status).toBe(200);
    expect(await r.json()).toMatchObject({ source: null, running: false });
    expect(t.running()).toBe(0);
    expect(existsSync(join(t.dataDir, ACTBOT_SETTINGS_FILE))).toBe(false);
  });

  it("only shows settings that the environment sets", async () => {
    const t = await serve({ OMB_ACTBOT_URL: "https://actbot.example.com", OMB_ACTBOT_BOT: BOT.id, OMB_ACTBOT_MAX_LEVEL: "3" });
    expect(await (await t.call("GET", ACTBOT_SETTINGS_PATH)).json()).toMatchObject({ source: "env", managedByEnv: true, running: true, settings: { maxLevel: 3 } });
    expect((await t.call("PUT", ACTBOT_SETTINGS_PATH, SETTINGS)).status).toBe(409);
    expect((await t.call("DELETE", ACTBOT_SETTINGS_PATH)).status).toBe(409);
    expect((await t.call("POST", ACTBOT_ENROLL_PATH, { code: CODE })).status).toBe(409);
  });

  it("reports a channel that could not start instead of failing the server", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "omb-actbot-settings-"));
    dirs.push(dataDir);
    const control = createActBotChannelControl({
      dataDir, env: { OMB_ACTBOT_URL: "ftp://nope", OMB_ACTBOT_BOT: BOT.id }, print: () => {},
      build: () => { throw new Error("ActBot origin must be https"); },
    });
    control.start();
    expect(control.status()).toMatchObject({ running: false, error: "ActBot origin must be https" });
  });
});
