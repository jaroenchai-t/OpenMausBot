import { generateKeyPairSync, createPublicKey, type KeyObject } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SignJWT, exportJWK, jwtVerify, importSPKI } from "jose";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { ACTBOT_PINS_FILE, actBotMode, actBotSenderName, createActBotClient, effectiveLevel, readBootstrapCode, dropBootstrapCode, ACTBOT_BOOTSTRAP_FILE } from "./actbot-channel.ts";

const ORIGIN = "https://actbot.test";
const ISSUER = "https://actbot.test/agent";
const IDS = {
  credential: "11111111-1111-4111-8111-111111111111",
  agentPrincipal: "22222222-2222-4222-8222-222222222222",
  agent: "33333333-3333-4333-8333-333333333333",
  org: "44444444-4444-4444-8444-444444444444",
  delivery: "55555555-5555-4555-8555-555555555555",
  conversation: "66666666-6666-4666-8666-666666666666",
  message: "77777777-7777-4777-8777-777777777777",
  sender: "88888888-8888-4888-8888-888888888888",
};

interface FakeCore { fetch: typeof fetch; coreKey: KeyObject; setKey(key: KeyObject): void; enrolledSpki?: string; assertions: string[] }

function fakeCore(): FakeCore {
  const state: FakeCore = {
    coreKey: generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey,
    setKey(key) { state.coreKey = key; },
    assertions: [],
    fetch: (async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(String(input));
      if (url.pathname === "/agent/v1/enroll") {
        const body = JSON.parse(String(init?.body));
        if (body.bootstrapCode !== "abe_good") return new Response("{}", { status: 400 });
        state.enrolledSpki = body.publicKey;
        return Response.json({ credentialId: IDS.credential, agentPrincipalId: IDS.agentPrincipal, agentId: IDS.agent, organizationId: IDS.org, tokenEndpoint: "/agent/v1/token", assertionAudience: ISSUER });
      }
      if (url.pathname === "/agent/v1/jwks") {
        const jwk = await exportJWK(createPublicKey(state.coreKey));
        return Response.json({ keys: [{ ...jwk, alg: "ES256", use: "sig", kid: "core" }] });
      }
      if (url.pathname === "/agent/v1/token") {
        const form = new URLSearchParams(String(init?.body));
        state.assertions.push(form.get("client_assertion")!);
        return Response.json({ access_token: "tok", token_type: "Bearer", expires_in: 600 });
      }
      return new Response(null, { status: 404 });
    }) as typeof fetch,
  };
  return state;
}

function payload(over: Record<string, unknown> = {}) {
  return {
    v: 1, kind: "message", org: IDS.org,
    conversation: { id: IDS.conversation, type: "direct", title: "DM" },
    message: { id: IDS.message, sequence: 1, sentAt: "2026-11-28T00:00:00Z", text: "hello" },
    sender: { principalId: IDS.sender, kind: "human", name: "Somchai" },
    level: 2, levelReason: "reporting_line", correlationId: "c1", hop: 0,
    ...over,
  };
}

async function sign(key: KeyObject, body: Record<string, unknown>, opts: { aud?: string; exp?: number; typ?: string } = {}) {
  const at = Math.floor(Date.now() / 1000);
  return new SignJWT({ ...body }).setProtectedHeader({ alg: "ES256", typ: opts.typ ?? "actbot-msg+jwt", kid: "core" })
    .setIssuer(ISSUER).setAudience(opts.aud ?? IDS.agentPrincipal).setJti(IDS.delivery)
    .setIssuedAt(at).setExpirationTime(opts.exp ?? at + 600).sign(key);
}

describe("actbot channel client", () => {
  let dir: string;
  let core: FakeCore;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "actbot-")); core = fakeCore(); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));
  const client = () => createActBotClient({ origin: ORIGIN, dataDir: dir, fetchImpl: core.fetch });

  it("refuses a plain-http origin unless allowed", () => {
    expect(() => createActBotClient({ origin: "http://10.0.0.1:8080", dataDir: dir })).toThrow();
    expect(() => createActBotClient({ origin: "http://10.0.0.1:8080", dataDir: dir, allowInsecureHttp: true })).not.toThrow();
  });

  it("enrolls with a key made here, pins Core's key and survives a restart", async () => {
    const c = client();
    await c.enroll("abe_good");
    expect(c.enrolled()).toBe(true);
    expect(existsSync(join(dir, ACTBOT_PINS_FILE))).toBe(true);
    expect(createActBotClient({ origin: ORIGIN, dataDir: dir, fetchImpl: core.fetch }).enrolled()).toBe(true);
  });

  it("signs RFC 7523 assertions with the enrolled key", async () => {
    const c = client();
    await c.enroll("abe_good");
    await c.heartbeat("Idle", "1.0.0").catch(() => {});
    const spki = `-----BEGIN PUBLIC KEY-----\n${core.enrolledSpki}\n-----END PUBLIC KEY-----`;
    const { payload: claims } = await jwtVerify(core.assertions[0]!, await importSPKI(spki, "ES256"), { audience: ISSUER, issuer: IDS.credential });
    expect(claims.sub).toBe(IDS.credential);
    expect(claims.jti).toBeTruthy();
  });

  it("accepts a valid envelope", async () => {
    const c = client();
    await c.enroll("abe_good");
    const env = await c.verify(await sign(core.coreKey, payload()));
    expect(env?.level).toBe(2);
    expect(env?.jti).toBe(IDS.delivery);
  });

  it("refuses a wrong audience, an expired envelope or a wrong typ", async () => {
    const c = client();
    await c.enroll("abe_good");
    expect(await c.verify(await sign(core.coreKey, payload(), { aud: IDS.sender }))).toBeNull();
    expect(await c.verify(await sign(core.coreKey, payload(), { exp: Math.floor(Date.now() / 1000) - 120 }))).toBeNull();
    expect(await c.verify(await sign(core.coreKey, payload(), { typ: "JWT" }))).toBeNull();
  });

  it("refuses an envelope signed by a key not pinned at enrollment", async () => {
    const c = client();
    await c.enroll("abe_good");
    const rogue = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
    core.setKey(rogue); // Core (or someone on the path) now serves another key
    expect(await c.verify(await sign(rogue, payload()))).toBeNull();
  });

  it("refuses an agent at level 3, another org, and names with format characters", async () => {
    const c = client();
    await c.enroll("abe_good");
    expect(await c.verify(await sign(core.coreKey, payload({ level: 3, sender: { principalId: IDS.sender, kind: "agent", name: "Bot" } })))).toBeNull();
    expect(await c.verify(await sign(core.coreKey, payload({ org: IDS.sender })))).toBeNull();
    expect(await c.verify(await sign(core.coreKey, payload({ sender: { principalId: IDS.sender, kind: "human", name: "Som‮chai" } })))).toBeNull();
  });

  it("refuses an approval that is not from a human at level 3", async () => {
    const c = client();
    await c.enroll("abe_good");
    const approval = { cardId: "card1", actionDigest: "a".repeat(43), decision: "approve" };
    const base = { kind: "approval", message: { id: IDS.message, sequence: 1, sentAt: "2026-11-28T00:00:00Z" }, approval };
    expect(await c.verify(await sign(core.coreKey, payload({ ...base, level: 2 })))).toBeNull();
    expect((await c.verify(await sign(core.coreKey, payload({ ...base, level: 3, levelReason: "bot_owner" }))))?.kind).toBe("approval");
  });

  it("forgets a delivery id only after a day", async () => {
    const c = client();
    expect(c.seen(IDS.delivery)).toBe(false);
    c.remember(IDS.delivery);
    expect(createActBotClient({ origin: ORIGIN, dataDir: dir, fetchImpl: core.fetch }).seen(IDS.delivery)).toBe(true);
  });

  it("keeps the bootstrap code until it is dropped", () => {
    writeFileSync(join(dir, ACTBOT_BOOTSTRAP_FILE), " abe_x \n");
    expect(readBootstrapCode(dir)).toBe("abe_x");
    expect(readBootstrapCode(dir)).toBe("abe_x");
    dropBootstrapCode(dir);
    expect(readBootstrapCode(dir)).toBeNull();
  });
});

describe("actbot levels", () => {
  it("maps level 1 to outside content and 2-3 to the sender's own request", () => {
    expect(actBotMode(1)).toBe("relay");
    expect(actBotMode(2)).toBe("request");
    expect(actBotMode(3)).toBe("request");
  });

  it("caps every level at the owner's maximum", () => {
    expect(effectiveLevel(3, 2)).toBe(2);
    expect(effectiveLevel(2, 1)).toBe(1);
    expect(effectiveLevel(1, 3)).toBe(1);
  });

  it("labels an agent with its owner and level", () => {
    const env = { sender: { principalId: IDS.sender, kind: "agent", name: "Mali", ownerName: "Somchai" } } as Parameters<typeof actBotSenderName>[0];
    expect(actBotSenderName(env, 1)).toBe("Mali (ActBot agent · owner: Somchai · level 1)");
  });
});
