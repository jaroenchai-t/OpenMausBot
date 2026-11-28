import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { ActBotClient, ActBotEnvelope, ActBotLevel } from "../actbot-channel.ts";
import type { DirectSendInput } from "../direct-send.ts";
import { createActBotChannelHost, type ActBotChannelDeps, type ActBotRelayInput } from "./actbot-channel-host.ts";

const DELIVERY = "55555555-5555-4555-8555-555555555555";
const CONVERSATION = "66666666-6666-4666-8666-666666666666";

function envelope(over: Partial<ActBotEnvelope> = {}): ActBotEnvelope {
  return {
    v: 1, jti: DELIVERY, kind: "message", org: "44444444-4444-4444-8444-444444444444",
    conversation: { id: CONVERSATION, type: "direct", title: "DM" },
    message: { id: "77777777-7777-4777-8777-777777777777", sequence: 1, sentAt: "2026-11-28T00:00:00Z", text: "please check the build" },
    sender: { principalId: "88888888-8888-4888-8888-888888888888", kind: "human", name: "Somchai" },
    level: 2, levelReason: "reporting_line", correlationId: "c1", hop: 0,
    ...over,
  } as ActBotEnvelope;
}

function setup(env: ActBotEnvelope | null, opts: { maxLevel?: ActBotLevel; sendFails?: number } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "actbot-host-"));
  const seen = new Set<string>();
  const client = {
    enrolled: () => true,
    verify: vi.fn(async () => env),
    seen: (id: string) => seen.has(id),
    remember: vi.fn((id: string) => { seen.add(id); }),
    ack: vi.fn(async () => {}),
    reply: vi.fn(async () => {}),
    heartbeat: vi.fn(async () => {}),
  } as unknown as ActBotClient & { ack: ReturnType<typeof vi.fn>; reply: ReturnType<typeof vi.fn>; remember: ReturnType<typeof vi.fn> };
  let n = 0;
  const tasks = new Map<string, { approvalMode?: unknown }>();
  const store = {
    bot: (id: string) => (id === "bot1" ? { id: "bot1", name: "Mali" } : null),
    bots: [{ id: "bot1", name: "Mali" }],
    createTask: vi.fn((_bot: string, _title: string, _activate: boolean, _p: unknown, _o: unknown, approvalMode?: unknown) => {
      const threadId = `t${++n}`;
      tasks.set(threadId, { approvalMode });
      return { threadId };
    }),
    taskByThread: (_bot: string, threadId: string) => tasks.get(threadId) ?? null,
    activePath: () => [],
    onChange: () => () => {},
  } as unknown as ActBotChannelDeps["store"];
  const send = vi.fn(async (_input: DirectSendInput) => {
    if (opts.sendFails && opts.sendFails-- > 0) throw Object.assign(new Error("busy"), { status: 409 });
    return { ok: true } as never;
  });
  const relay = vi.fn(async (_input: ActBotRelayInput) => ({}));
  const host = createActBotChannelHost({
    client, dataDir: dir, botRef: "Mali", maxLevel: opts.maxLevel ?? 3, appVersion: "test", store, send, relay,
    busy: () => false, handedOn: () => false, queued: () => false, log: () => {},
  });
  return { host, client, store, send, relay, tasks, dir, cleanup: () => { host.stop(); rmSync(dir, { recursive: true, force: true }); } };
}

describe("actbot channel host", () => {
  let ctx: ReturnType<typeof setup>;
  afterEach(() => ctx?.cleanup());

  it("sends a level-2 line as the sender's own request, named from signed fields", async () => {
    ctx = setup(envelope());
    await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    expect(ctx.relay).not.toHaveBeenCalled();
    expect(ctx.send).toHaveBeenCalledWith(expect.objectContaining({
      botId: "bot1", text: "please check the build", sendId: `actbot-${DELIVERY}`, admin: false,
      sender: { name: "Somchai (ActBot · level 2)", id: "actbot:88888888-8888-4888-8888-888888888888" },
    }));
    expect(ctx.client.ack).toHaveBeenCalledWith(DELIVERY, "handled", undefined);
  });

  it("relays a level-1 line as outside content in a conversation opened at Ask", async () => {
    ctx = setup(envelope({ level: 1, levelReason: "org_member" }));
    await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    expect(ctx.send).not.toHaveBeenCalled();
    expect(ctx.relay).toHaveBeenCalledWith(expect.objectContaining({ senderName: "Somchai (ActBot · level 1)" }));
    const threadId = ctx.relay.mock.calls[0]![0].threadId;
    expect(ctx.tasks.get(threadId)?.approvalMode).toBe("ask");
  });

  it("never opens a conversation at Full access, even for level 3", async () => {
    ctx = setup(envelope({ level: 3, levelReason: "bot_owner" }));
    await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    expect(ctx.send).toHaveBeenCalledWith(expect.objectContaining({ admin: true }));
    for (const task of ctx.tasks.values()) expect(task.approvalMode).toBe("ask");
  });

  it("caps the level at the owner's maximum", async () => {
    ctx = setup(envelope({ level: 3, levelReason: "platform_owner" }), { maxLevel: 1 });
    await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    expect(ctx.send).not.toHaveBeenCalled();
    expect(ctx.relay).toHaveBeenCalled();
  });

  it("keeps outside content and requests in separate conversations", async () => {
    ctx = setup(envelope({ level: 1, levelReason: "org_member" }));
    await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    const relayThread = ctx.relay.mock.calls[0]![0].threadId;
    ctx.client.verify = vi.fn(async () => envelope({ jti: "99999999-9999-4999-8999-999999999999" })) as never;
    await ctx.host.handle({ deliveryId: "99999999-9999-4999-8999-999999999999", envelope: "jws" });
    expect(ctx.send.mock.calls[0]?.[0].threadId).not.toBe(relayThread);
  });

  it("refuses a secret or an approval until those slices land, without storing anything", async () => {
    ctx = setup(envelope({ kind: "secret", message: { id: "77777777-7777-4777-8777-777777777777", sequence: 1, sentAt: "x", label: "token", sealed: { version: 1, keyId: "a".repeat(22), encapsulatedKey: "b".repeat(43), ciphertext: "c".repeat(30) } } }));
    await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    expect(ctx.send).not.toHaveBeenCalled();
    expect(ctx.client.ack).toHaveBeenCalledWith(DELIVERY, "refused", "secret_not_supported");
  });

  it("refuses an envelope that does not verify, or whose jti differs from the delivery", async () => {
    ctx = setup(null);
    await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    expect(ctx.client.ack).toHaveBeenCalledWith(DELIVERY, "refused", "bad_envelope");
    ctx.cleanup();
    ctx = setup(envelope({ jti: "99999999-9999-4999-8999-999999999999" }));
    await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    expect(ctx.send).not.toHaveBeenCalled();
  });

  it("leaves a busy delivery unacked for redelivery, and acks a handled one again without resending", async () => {
    ctx = setup(envelope(), { sendFails: 1 });
    await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    expect(ctx.client.ack).not.toHaveBeenCalled();
    await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    expect(ctx.client.ack).toHaveBeenCalledTimes(1);
    await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    expect(ctx.send).toHaveBeenCalledTimes(2);
    expect(ctx.client.ack).toHaveBeenCalledTimes(2);
  });
});
