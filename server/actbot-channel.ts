// The ActBot channel's wire side (ActBot ADR 0011, docs/actbot-channel.md): this server connects out to an ActBot Core,
// enrolls with a single-use bootstrap code and a P-256 key made here, exchanges RFC 7523 client assertions for
// short-lived agent tokens, long-polls its inbox and answers in ActBot's conversations.
// Security invariants: the private key never leaves this machine; a delivery is acted on only after its JWS verifies
// against Core's JWKS with this agent as audience and is not expired; the sender's level comes only from that signed
// envelope, never from the message text; a delivery id is handled once; a sealed secret opens only here, with a key made
// here, and only for the exact conversation, sender, bot, message and label it was sealed for.
import { createHash, generateKeyPairSync, createPrivateKey, randomUUID, type KeyObject } from "node:crypto";
import type { CipherSuite } from "@hpke/core";
import { readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { SignJWT, calculateJwkThumbprint, createLocalJWKSet, jwtVerify, errors as joseErrors, type JSONWebKeySet, type JWK } from "jose";
import { z } from "zod";

import { writeFileAtomic } from "./atomic.ts";

export const ACTBOT_STATE_FILE = "actbot-channel.json";
export const ACTBOT_KEY_FILE = "actbot-channel-key.pem";
export const ACTBOT_BOOTSTRAP_FILE = "actbot-bootstrap-code";
export const ACTBOT_SEEN_FILE = "actbot-channel-seen.json";
/** RFC 7638 thumbprints of Core's envelope keys, pinned at enrollment (ActBot PR #17). */
export const ACTBOT_PINS_FILE = "actbot-channel-core-keys.json";
/** The HPKE key secrets are sealed to, and the credential it was last registered under. */
export const ACTBOT_HPKE_KEY_FILE = "actbot-channel-hpke.pem";
export const ACTBOT_HPKE_STATE_FILE = "actbot-channel-hpke.json";
export const ACTBOT_SECRET_INFO = "ActBot secret v1";
export const ACTBOT_SECRET_MAX_BYTES = 4_096;
export const ACTBOT_CHANNEL_VERSION = "actbot-channel/1";
export const ACTBOT_INBOX_WAIT_S = 50;
const FETCH_TIMEOUT_MS = 15_000, ASSERTION_LIFETIME_S = 120, TOKEN_MARGIN_MS = 60_000, SEEN_KEEP_MS = 24 * 3_600_000, CLOCK_SKEW_S = 30;

/** Core's EnrollResponse (ActBot.Contracts V1). */
const credentialSchema = z.object({
  credentialId: z.uuid(),
  agentPrincipalId: z.uuid(),
  agentId: z.uuid(),
  organizationId: z.uuid(),
  tokenEndpoint: z.string().min(1),
  assertionAudience: z.string().min(1),
});
export type ActBotCredential = z.infer<typeof credentialSchema>;

const tokenSchema = z.object({ access_token: z.string().min(1), expires_in: z.number().int().positive() });

const id = z.uuid();
// oxlint-disable-next-line no-control-regex
const plainName = z.string().trim().min(1).max(120).regex(/^[^\x00-\x1f\x7f\p{Cf}]+$/u);
// oxlint-disable-next-line no-control-regex
const plainText = z.string().regex(/^[^\x00-\x1f\x7f\p{Cf}]*$/u);

/** HPKE-sealed secret (ActBot spec §5): phone-secret-envelope's suite, DHKEM(P-256, HKDF-SHA256) + HKDF-SHA256 +
 * AES-256-GCM, so `encapsulatedKey` is a 65-byte uncompressed point; info "ActBot secret v1", AAD actBotSecretAAD. */
export const actBotSealedSchema = z.object({
  version: z.literal(1),
  keyId: z.string().regex(/^[A-Za-z0-9_-]{22}$/),
  encapsulatedKey: z.string().regex(/^[A-Za-z0-9_-]{87}$/),
  ciphertext: z.string().regex(/^[A-Za-z0-9_-]{23,5483}$/),
}).strict();

export const ACTBOT_LEVELS = [1, 2, 3] as const;
export type ActBotLevel = (typeof ACTBOT_LEVELS)[number];

/** The signed delivery (ActBot spec §4). Fields beyond these are ignored, never trusted. */
export const actBotEnvelopeSchema = z.object({
  v: z.literal(1),
  jti: id,
  kind: z.enum(["message", "secret", "approval"]),
  org: id,
  conversation: z.object({ id, type: z.enum(["direct", "group"]), title: plainText.max(200).nullish() }),
  message: z.object({
    id,
    sequence: z.number().int().nonnegative(),
    sentAt: z.string(),
    text: z.string().max(20_000).nullish(),
    label: plainText.max(80).nullish(),
    sealed: actBotSealedSchema.nullish(),
  }),
  sender: z.object({
    principalId: id,
    kind: z.enum(["human", "agent"]),
    name: plainName,
    ownerPrincipalId: id.nullish(),
    ownerName: plainName.nullish(),
  }),
  level: z.union([z.literal(1), z.literal(2), z.literal(3)]),
  levelReason: z.string().max(40),
  correlationId: z.string().min(1).max(100),
  hop: z.number().int().min(0).max(100),
  approval: z.object({ cardId: z.string().min(1).max(128), actionDigest: z.string().regex(/^[A-Za-z0-9_-]{43}$/), decision: z.enum(["approve", "reject"]) }).nullish(),
}).superRefine((env, ctx) => {
  // An agent never holds level 3 (ADR 0010 §3); refuse an envelope that says otherwise rather than trust it.
  if (env.sender.kind === "agent" && env.level === 3) ctx.addIssue({ code: "custom", message: "agent at level 3" });
  if (env.kind === "message" && !env.message.text) ctx.addIssue({ code: "custom", message: "message without text" });
  if (env.kind === "secret" && (!env.message.sealed || !env.message.label?.trim() || env.sender.kind !== "human")) ctx.addIssue({ code: "custom", message: "bad secret" });
  if (env.kind === "approval" && (!env.approval || env.sender.kind !== "human" || env.level !== 3)) ctx.addIssue({ code: "custom", message: "bad approval" });
});
export type ActBotEnvelope = z.infer<typeof actBotEnvelopeSchema>;

/** Another bot that speaks on the ActBot channel: a teammate this server's channel bot may ask (ADR 0013). */
export interface ActBotTeammate { principalId: string; name: string; status: string }
const agentPageSchema = z.object({
  items: z.array(z.object({ principalId: id, displayName: plainName, status: z.string().max(40), channel: z.string().max(20).optional() })).max(500),
  nextCursor: z.string().max(500).nullish(),
});
const idOnly = z.object({ id });

/** A project this server's agent may see in ActBot; the name is text other people wrote. */
export interface ActBotProject { id: string; key: string; name: string }
const projectPageSchema = z.object({
  items: z.array(z.object({ id, key: z.string().min(1).max(20), name: z.string().max(400), isArchived: z.boolean() })).max(500),
  nextCursor: z.string().max(500).nullish(),
});

/** What a bot may set on a new task: the fields of Core's CreateTaskRequest it can know, with Core's limits. */
export const actBotNewTaskSchema = z.object({
  title: z.string().trim().min(1).max(300),
  descriptionMd: z.string().max(50_000).optional(),
  priority: z.enum(["Low", "Normal", "High", "Urgent"]).optional(),
  state: z.enum(["Backlog", "Todo"]).optional(),
  dueAt: z.iso.datetime({ offset: true }).optional(),
  checklist: z.array(z.string().trim().min(1).max(1_000)).max(100).optional(),
}).strict();
export type ActBotNewTask = z.infer<typeof actBotNewTaskSchema>;
const taskSchema = z.object({ id, number: z.string().min(1).max(40) });
export type ActBotTask = z.infer<typeof taskSchema>;

const inboxSchema = z.object({ items: z.array(z.object({ deliveryId: id, envelope: z.string().min(1) })).max(100) });
export interface ActBotDelivery { deliveryId: string; envelope: ActBotEnvelope }

/** How the bot takes a line (ADR 0011 §3): level 1 is outside content that acts for nobody; levels 2 and 3 are the
 * sender's own request at the conversation's usual level. Level 3 adds only structured approvals (kind "approval"),
 * never Full access. `maxLevel` is the owner's local cap on what remote senders get. */
export type ActBotMode = "relay" | "request";
export const effectiveLevel = (level: ActBotLevel, maxLevel: ActBotLevel): ActBotLevel => (Math.min(level, maxLevel) as ActBotLevel);
export const actBotMode = (level: ActBotLevel): ActBotMode => (level === 1 ? "relay" : "request");

/** The sender line the bot reads; every field comes from the signed envelope. */
export function actBotSenderName(env: ActBotEnvelope, level: ActBotLevel): string {
  const owner = env.sender.kind === "agent" && env.sender.ownerName ? ` · owner: ${env.sender.ownerName}` : "";
  const kind = env.sender.kind === "agent" ? "ActBot agent" : "ActBot";
  return `${env.sender.name.slice(0, 60)} (${kind}${owner} · level ${level})`.slice(0, 120);
}

/** RFC 8785 (JCS) of the AAD object (spec §5). The object is flat, its keys are written in code-unit order and its
 * only number is 1, so JSON.stringify is the canonical form. Every field comes from the signed envelope. */
export function actBotSecretAAD(env: ActBotEnvelope, recipientAgentPrincipalId: string): Uint8Array {
  return new TextEncoder().encode(JSON.stringify({
    conversationId: env.conversation.id,
    keyId: env.message.sealed?.keyId ?? "",
    label: (env.message.label ?? "").normalize("NFC"),
    messageId: env.message.id,
    recipientAgentPrincipalId,
    senderPrincipalId: env.sender.principalId,
    v: 1,
  }));
}

let hpkeSuite: Promise<CipherSuite> | undefined;
const secretSuite = () => hpkeSuite ??= import("@hpke/core").then(({ Aes256Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 }) => new CipherSuite({
  kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm(),
}));

/** An approval card as posted to ActBot: `action` is a short label, never parameters or secrets. */
export interface ActBotCard { cardId: string; action: string; actionDigest: string }

export class ActBotRefused extends Error {
  readonly status: number;
  constructor(message: string, status: number) { super(message); this.status = status; }
}

export interface ActBotClientOptions {
  /** Core's public origin, e.g. https://actbot.example.com. */
  origin: string;
  dataDir: string;
  allowInsecureHttp?: boolean;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

export function createActBotClient(options: ActBotClientOptions) {
  const origin = options.origin.replace(/\/+$/, "");
  const url = new URL(origin);
  if (url.protocol !== "https:" && !(options.allowInsecureHttp && url.protocol === "http:")) throw new Error("ActBot origin must be https");
  const now = options.now ?? Date.now;
  const fetcher = () => options.fetchImpl ?? globalThis.fetch;
  const stateFile = join(options.dataDir, ACTBOT_STATE_FILE), keyFile = join(options.dataDir, ACTBOT_KEY_FILE);
  const seenFile = join(options.dataDir, ACTBOT_SEEN_FILE);
  const hpkeKeyFile = join(options.dataDir, ACTBOT_HPKE_KEY_FILE), hpkeStateFile = join(options.dataDir, ACTBOT_HPKE_STATE_FILE);
  let hpke: Promise<{ keyId: string; publicKey: string; privateKey: CryptoKey }> | null = null;

  let credential: ActBotCredential | null = readJson(stateFile, credentialSchema);
  let key: KeyObject | null = null;
  let token: { value: string; expires: number } | null = null;
  let jwks: ReturnType<typeof createLocalJWKSet> | null = null;
  const seen = new Map<string, number>(Object.entries(readJson(seenFile, z.record(z.string(), z.number())) ?? {}));
  const pinsFile = join(options.dataDir, ACTBOT_PINS_FILE);
  const pinned0 = readJson(pinsFile, z.array(z.string())) ?? [];
  let pins: Set<string> | null = pinned0.length ? new Set(pinned0) : null;

  const loadKey = (): KeyObject => (key ??= createPrivateKey(readFileSync(keyFile, "utf8")));

  async function call(path: string, init: RequestInit = {}): Promise<Response> {
    return fetcher()(`${origin}/${path.replace(/^\/+/, "")}`, { redirect: "error", cache: "no-store", signal: AbortSignal.timeout(FETCH_TIMEOUT_MS), ...init });
  }

  async function assertion(c: ActBotCredential): Promise<string> {
    const at = Math.floor(now() / 1000);
    return new SignJWT({ jti: randomUUID() })
      .setProtectedHeader({ alg: "ES256", typ: "JWT" })
      .setIssuer(c.credentialId).setSubject(c.credentialId).setAudience(c.assertionAudience)
      .setIssuedAt(at).setNotBefore(at).setExpirationTime(at + ASSERTION_LIFETIME_S)
      .sign(loadKey());
  }

  async function bearer(force = false): Promise<string> {
    if (!force && token && now() < token.expires - TOKEN_MARGIN_MS) return token.value;
    const c = credential;
    if (!c) throw new ActBotRefused("not enrolled", 401);
    const body = new URLSearchParams({
      grant_type: "client_credentials",
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: await assertion(c),
    });
    const r = await call(c.tokenEndpoint, { method: "POST", body, headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" } });
    if (r.status === 400 || r.status === 401) throw new ActBotRefused("token refused: credential revoked or agent disabled", 401);
    if (!r.ok) throw new ActBotRefused(`token exchange failed (HTTP ${r.status})`, r.status);
    const t = tokenSchema.parse(await r.json());
    token = { value: t.access_token, expires: now() + t.expires_in * 1000 };
    return token.value;
  }

  /** An agent-authenticated request; a 401 refreshes the token once (it may predate a Core restart). */
  async function authed(path: string, init: RequestInit = {}): Promise<Response> {
    for (let attempt = 0; ; attempt++) {
      const r = await call(path, { ...init, headers: { accept: "application/json", ...init.headers, authorization: `Bearer ${await bearer(attempt > 0)}` } });
      if (r.status !== 401) return r;
      if (attempt > 0) throw new ActBotRefused("Core rejected the agent token", 401);
    }
  }

  async function fetchJwks(): Promise<JWK[]> {
    const r = await call("agent/v1/jwks", { headers: { accept: "application/json" } });
    if (!r.ok) throw new ActBotRefused(`jwks unavailable (HTTP ${r.status})`, r.status);
    const body = (await r.json()) as Partial<JSONWebKeySet> | null;
    return Array.isArray(body?.keys) ? body.keys : [];
  }

  async function pin(keysNow: JWK[]): Promise<void> {
    pins = new Set(await Promise.all(keysNow.map((k) => calculateJwkThumbprint(k, "sha256"))));
    writeFileAtomic(pinsFile, `${JSON.stringify([...pins])}
`, { mode: 0o600 });
  }

  /** Only keys pinned at enrollment verify; a credential enrolled before pinning pins on first use. */
  async function keys(refresh: boolean) {
    if (!jwks || refresh) {
      const all = await fetchJwks();
      if (!pins) await pin(all);
      const pinned: JWK[] = [];
      for (const k of all) if (pins!.has(await calculateJwkThumbprint(k, "sha256"))) pinned.push(k);
      jwks = createLocalJWKSet({ keys: pinned });
    }
    return jwks;
  }

  /** This server's secret key, made on first use and kept 0600; Core and the sender only ever see its public half. */
  function hpkeIdentity() {
    return hpke ??= (async () => {
      let pem: string;
      try {
        pem = readFileSync(hpkeKeyFile, "utf8");
      } catch {
        pem = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ type: "pkcs8", format: "pem" }).toString();
        writeFileAtomic(hpkeKeyFile, pem, { mode: 0o600 });
      }
      const jwk = createPrivateKey(pem).export({ format: "jwk" });
      const point = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x!, "base64url"), Buffer.from(jwk.y!, "base64url")]);
      const privateKey = await (await secretSuite()).kem.importKey("jwk", { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d: jwk.d, ext: true, key_ops: ["deriveBits"] }, false);
      return { keyId: createHash("sha256").update(point).digest().subarray(0, 16).toString("base64url"), publicKey: point.toString("base64url"), privateKey };
    })();
  }

  function remember(deliveryId: string): void {
    const at = now();
    for (const [k, v] of seen) if (at - v > SEEN_KEEP_MS) seen.delete(k);
    seen.set(deliveryId, at);
    writeFileAtomic(seenFile, `${JSON.stringify(Object.fromEntries(seen))}\n`, { mode: 0o600 });
  }

  return {
    enrolled: (): boolean => credential !== null,
    credential: (): ActBotCredential | null => credential,

    /** Redeems the bootstrap code with a key made here. Any earlier credential and key are replaced. */
    async enroll(bootstrapCode: string, vmId?: string): Promise<ActBotCredential> {
      const pair = generateKeyPairSync("ec", { namedCurve: "P-256" });
      const spki = pair.publicKey.export({ type: "spki", format: "der" }).toString("base64");
      const r = await call("agent/v1/enroll", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ bootstrapCode: bootstrapCode.trim(), publicKey: spki, vmId: vmId ?? null }),
      });
      if (!r.ok) throw new ActBotRefused(`enrollment refused (HTTP ${r.status})`, r.status);
      const c = credentialSchema.parse(await r.json());
      writeFileAtomic(keyFile, pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString(), { mode: 0o600 });
      writeFileAtomic(stateFile, `${JSON.stringify(c)}\n`, { mode: 0o600 });
      credential = c; key = pair.privateKey; token = null; jwks = null;
      await pin(await fetchJwks());
      return c;
    },

    /** Forgets the credential (Core refused it for good): a new bootstrap code is needed. */
    reset(): void {
      credential = null; key = null; token = null; jwks = null; pins = null;
      rmSync(stateFile, { force: true }); rmSync(keyFile, { force: true }); rmSync(pinsFile, { force: true }); rmSync(hpkeStateFile, { force: true });
    },

    /** Registers the secret key with Core unless this credential already has it (Core drops it with the credential). */
    async ensureHpkeKey(): Promise<string> {
      const c = credential;
      if (!c) throw new ActBotRefused("not enrolled", 401);
      const identity = await hpkeIdentity();
      const registered = readJson(hpkeStateFile, z.object({ keyId: z.string(), credentialId: z.string() }));
      if (registered?.keyId === identity.keyId && registered.credentialId === c.credentialId) return identity.keyId;
      const r = await authed("agent/v1/channel/hpke-key", {
        method: "PUT", headers: { "content-type": "application/json" },
        body: JSON.stringify({ keyId: identity.keyId, publicKey: identity.publicKey }),
      });
      if (!r.ok) throw new ActBotRefused(`hpke key refused (HTTP ${r.status})`, r.status);
      writeFileAtomic(hpkeStateFile, `${JSON.stringify({ keyId: identity.keyId, credentialId: c.credentialId })}\n`, { mode: 0o600 });
      return identity.keyId;
    },

    /** The value of a verified `secret` delivery, or null when it was not sealed to this key for exactly this message.
     * The caller stores it and lets it go; it is never logged. */
    async openSecret(env: ActBotEnvelope): Promise<string | null> {
      const c = credential, sealed = env.message.sealed;
      if (!c || env.kind !== "secret" || !sealed) return null;
      const identity = await hpkeIdentity();
      if (sealed.keyId !== identity.keyId) return null;
      const enc = Buffer.from(sealed.encapsulatedKey, "base64url"), ciphertext = Buffer.from(sealed.ciphertext, "base64url");
      if (enc.length !== 65 || ciphertext.length <= 16 || ciphertext.length > ACTBOT_SECRET_MAX_BYTES + 16) return null;
      let opened: Uint8Array;
      try {
        opened = new Uint8Array(await (await secretSuite()).open(
          { recipientKey: identity.privateKey, enc, info: new TextEncoder().encode(ACTBOT_SECRET_INFO) },
          ciphertext, actBotSecretAAD(env, c.agentPrincipalId),
        ));
      } catch {
        return null;
      }
      try {
        const value = new TextDecoder("utf-8", { fatal: true }).decode(opened).trim();
        return value && Buffer.byteLength(value) <= ACTBOT_SECRET_MAX_BYTES ? value : null;
      } catch {
        return null;
      } finally {
        opened.fill(0);
      }
    },

    /** Checks a delivery's signature, audience and lifetime, then its shape. Null when it must not be acted on. */
    async verify(envelope: string): Promise<ActBotEnvelope | null> {
      const c = credential;
      if (!c) return null;
      for (let attempt = 0; attempt < 2; attempt++) {
        try {
          const { payload } = await jwtVerify(envelope, await keys(attempt > 0), {
            issuer: c.assertionAudience, audience: c.agentPrincipalId, algorithms: ["ES256"],
            typ: "actbot-msg+jwt", requiredClaims: ["exp", "jti"], clockTolerance: CLOCK_SKEW_S, currentDate: new Date(now()),
          });
          const parsed = actBotEnvelopeSchema.safeParse(payload);
          return parsed.success && parsed.data.org === c.organizationId ? parsed.data : null;
        } catch (error) {
          if (attempt === 0 && error instanceof joseErrors.JWKSNoMatchingKey) continue;
          return null;
        }
      }
      return null;
    },

    seen: (deliveryId: string): boolean => seen.has(deliveryId),

    /** Tells Core this server is alive and which channel version it speaks (Core gates level 2/3 on it). */
    async heartbeat(status: "Idle" | "Busy", appVersion: string): Promise<void> {
      const r = await authed("agent/v1/heartbeat", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ status, capabilityVersion: `openmausbot/${appVersion} ${ACTBOT_CHANNEL_VERSION}` }),
      });
      if (!r.ok) throw new ActBotRefused(`heartbeat refused (HTTP ${r.status})`, r.status);
    },
    remember,

    /** Waits up to `wait` seconds for deliveries. Each is leased to this agent for a while; unacked ones come back. */
    async inbox(wait = ACTBOT_INBOX_WAIT_S): Promise<{ deliveryId: string; envelope: string }[]> {
      const r = await fetcher()(`${origin}/agent/v1/channel/inbox?wait=${wait}`, {
        redirect: "error", cache: "no-store", signal: AbortSignal.timeout(wait * 1000 + FETCH_TIMEOUT_MS),
        headers: { accept: "application/json", authorization: `Bearer ${await bearer()}` },
      });
      if (r.status === 204) return [];
      if (r.status === 401) { token = null; throw new ActBotRefused("inbox refused the token", 401); }
      if (r.status === 403) throw new ActBotRefused("the ActBot channel is not enabled for this agent", 403);
      if (!r.ok) throw new ActBotRefused(`inbox failed (HTTP ${r.status})`, r.status);
      return inboxSchema.parse(await r.json()).items;
    },

    async ack(deliveryId: string, outcome: "handled" | "ignored" | "refused", reason?: string): Promise<void> {
      const r = await authed(`agent/v1/channel/inbox/${deliveryId}/ack`, {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ outcome, ...(reason ? { reason } : {}) }),
      });
      if (!r.ok && r.status !== 404) throw new ActBotRefused(`ack failed (HTTP ${r.status})`, r.status);
    },

    /** The bot's answer in the ActBot conversation. The delivery id (or the card id) is the idempotency key, so a retry
     * posts once. A card asks ActBot for a level-3 decision on one approval waiting here (spec §3). */
    async reply(conversationId: string, text: string, inReplyTo: string, card?: ActBotCard): Promise<void> {
      const r = await authed(`api/v1/conversations/${conversationId}/messages`, {
        method: "POST",
        headers: { "content-type": "application/json", "idempotency-key": card ? `actbot-card-${card.cardId}` : `actbot-reply-${inReplyTo}` },
        body: JSON.stringify({ bodyMd: text, inReplyTo, ...(card ? { card } : {}) }),
      });
      if (!r.ok) throw new ActBotRefused(`reply refused (HTTP ${r.status})`, r.status);
    },

    /** Other bots of the organization that speak on the ActBot channel (ADR 0013 teammates), this one left out. */
    async channelBots(): Promise<ActBotTeammate[]> {
      const self = credential?.agentPrincipalId;
      const found: ActBotTeammate[] = [];
      let cursor: string | null = null;
      for (let page = 0; page < 20; page++) {
        const r = await authed(`api/v1/agents?limit=200${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`);
        if (!r.ok) throw new ActBotRefused(`agent list refused (HTTP ${r.status})`, r.status);
        const body = agentPageSchema.parse(await r.json());
        for (const a of body.items) {
          if (a.channel === "ActBot" && a.principalId !== self) found.push({ principalId: a.principalId, name: a.displayName, status: a.status });
        }
        cursor = body.nextCursor ?? null;
        if (!cursor) break;
      }
      return found;
    },

    /** The direct conversation with another principal: ActBot keeps one per pair and returns it again on a repeat. */
    async directWith(principalId: string): Promise<string> {
      const r = await authed("api/v1/conversations", {
        method: "POST",
        headers: { "content-type": "application/json", "idempotency-key": `actbot-dm-${randomUUID()}` },
        body: JSON.stringify({ kind: "Direct", title: null, memberPrincipalIds: [principalId] }),
      });
      if (!r.ok) throw new ActBotRefused(`conversation refused (HTTP ${r.status})`, r.status);
      return idOnly.parse(await r.json()).id;
    },

    /** A new message (not a reply) in an ActBot conversation; `key` makes a retry post once. Returns its id, which
     * ActBot uses as the thread's correlation id, so the answer to it carries that id. */
    async post(conversationId: string, text: string, key: string): Promise<string> {
      const r = await authed(`api/v1/conversations/${conversationId}/messages`, {
        method: "POST",
        headers: { "content-type": "application/json", "idempotency-key": key },
        body: JSON.stringify({ bodyMd: text }),
      });
      if (!r.ok) throw new ActBotRefused(`message refused (HTTP ${r.status})`, r.status);
      return idOnly.parse(await r.json()).id;
    },

    /** The unarchived projects this agent may see. Core decides that per request (its owner's projects, ActBot ADR 0023). */
    async projects(): Promise<ActBotProject[]> {
      const found: ActBotProject[] = [];
      let cursor: string | null = null;
      for (let page = 0; page < 20; page++) {
        const r = await authed(`api/v1/projects?limit=200${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`);
        if (!r.ok) throw new ActBotRefused(`project list refused (HTTP ${r.status})`, r.status);
        const body = projectPageSchema.parse(await r.json());
        for (const p of body.items) if (!p.isArchived) found.push({ id: p.id, key: p.key, name: p.name });
        cursor = body.nextCursor ?? null;
        if (!cursor) break;
      }
      return found;
    },

    /** A new task, created as this agent; Core checks that it may contribute to the project. `key` makes a retry create one. */
    async createTask(projectId: string, task: ActBotNewTask, key: string): Promise<ActBotTask> {
      const r = await authed(`api/v1/projects/${projectId}/tasks`, {
        method: "POST",
        headers: { "content-type": "application/json", "idempotency-key": key },
        body: JSON.stringify(task),
      });
      if (!r.ok) {
        const problem = z.object({ reason: z.string().regex(/^[a-z_]{1,60}$/) }).safeParse(await r.json().catch(() => null));
        throw new ActBotRefused(`ActBot refused the task (HTTP ${r.status}${problem.success ? `, ${problem.data.reason}` : ""})`, r.status);
      }
      return taskSchema.parse(await r.json());
    },

    /** Reports an approval this bot took under a level-3 request, for ActBot's audit. A short label only. */
    async audit(deliveryId: string, event: "card.approved_by_issuer", action: string, cardId: string): Promise<void> {
      const r = await authed("agent/v1/channel/audit", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ deliveryId, event, action: action.slice(0, 120), cardId }),
      });
      if (!r.ok) throw new ActBotRefused(`audit refused (HTTP ${r.status})`, r.status);
    },
  };
}
export type ActBotClient = ReturnType<typeof createActBotClient>;

/** The bootstrap code an operator left in the data folder. Removed with dropBootstrapCode once Core has answered it:
 * a code is single use, and a transient failure must not lose it. */
export function readBootstrapCode(dataDir: string): string | null {
  try {
    return readFileSync(join(dataDir, ACTBOT_BOOTSTRAP_FILE), "utf8").trim() || null;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
}

export function dropBootstrapCode(dataDir: string): void {
  rmSync(join(dataDir, ACTBOT_BOOTSTRAP_FILE), { force: true });
}

function readJson<T>(file: string, schema: z.ZodType<T>): T | null {
  try {
    const parsed = schema.safeParse(JSON.parse(readFileSync(file, "utf8")));
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}
