import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ACTBOT_BOOTSTRAP_FILE, ActBotRefused, type ActBotClient, type ActBotEnvelope, type ActBotLevel } from "../actbot-channel.ts";
import type { DirectSendInput } from "../direct-send.ts";
import type { Message } from "../store.ts";
import { ACTBOT_RUN_FAILED, ACTBOT_RUN_STOPPED, actBotCardDigest, createActBotChannelHost, type ActBotChannelDeps, type ActBotRelayInput } from "./actbot-channel-host.ts";

const DELIVERY = "55555555-5555-4555-8555-555555555555";
const TEAMMATE = "99999999-9999-4999-8999-999999999999";
const TEAM_DM = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const ASKED_MESSAGE = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const PROJECT = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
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

type Fn = ReturnType<typeof vi.fn>;

function setup(env: ActBotEnvelope | null, opts: { maxLevel?: ActBotLevel; sendFails?: number; secret?: string | null; hasSecret?: boolean } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "actbot-host-"));
  const seen = new Set<string>();
  const client = {
    enrolled: () => true,
    verify: vi.fn(async () => env),
    seen: (id: string) => seen.has(id),
    remember: vi.fn((id: string) => { seen.add(id); }),
    ack: vi.fn(async () => {}),
    reply: vi.fn(async () => {}),
    audit: vi.fn(async () => {}),
    heartbeat: vi.fn(async () => {}),
    openSecret: vi.fn(async () => (opts.secret === undefined ? "s3cr3t-value" : opts.secret)),
    channelBots: vi.fn(async () => [{ principalId: TEAMMATE, name: "Aomsin", status: "Idle" }]),
    directWith: vi.fn(async () => TEAM_DM),
    post: vi.fn(async () => ASKED_MESSAGE),
    projects: vi.fn(async () => [{ id: PROJECT, key: "ACT", name: "ActBot" }, { id: TEAM_DM, key: "TWO", name: "Same" }, { id: TEAMMATE, key: "TRE", name: "same" }]),
    createTask: vi.fn(async () => ({ id: ASKED_MESSAGE, number: "ACT-7" })),
  } as unknown as ActBotClient & { projects: Fn; createTask: Fn; ack: Fn; reply: Fn; remember: Fn; audit: Fn; channelBots: Fn; directWith: Fn; post: Fn };
  const paths = new Map<string, Message[]>();
  /** Every message of a thread, other branches included; defaults to the active path. */
  const all = new Map<string, Message[]>();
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
    activePath: (threadId: string) => paths.get(threadId) ?? [],
    messagesFor: (threadId: string) => all.get(threadId) ?? paths.get(threadId) ?? [],
    onChange: () => () => {},
  } as unknown as ActBotChannelDeps["store"];
  const send = vi.fn(async (_input: DirectSendInput) => {
    if (opts.sendFails && opts.sendFails-- > 0) throw Object.assign(new Error("busy"), { status: 409 });
    return { ok: true } as never;
  });
  const relay = vi.fn(async (_input: ActBotRelayInput) => ({}));
  const vault = { has: vi.fn(() => opts.hasSecret ?? false), save: vi.fn((_name: string, _value: string, _botId: string) => {}) };
  const decide = vi.fn(async (_bot: string, _thread: string, _request: string, _behavior: "allow" | "deny") => "allowed-once" as const);
  let busy = false;
  const host = createActBotChannelHost({
    client, dataDir: dir, botRef: "Mali", maxLevel: opts.maxLevel ?? 3, appVersion: "test", store, send, relay, vault, decide,
    busy: () => busy, handedOn: () => false, queued: () => false, log: () => {},
  });
  return {
    host, client, store, send, relay, vault, decide, tasks, paths, all, dir,
    setBusy: (value: boolean) => { busy = value; },
    cleanup: () => { host.stop(); rmSync(dir, { recursive: true, force: true }); },
  };
}

const SEALED = { version: 1 as const, keyId: "a".repeat(22), encapsulatedKey: "b".repeat(87), ciphertext: "c".repeat(30) };
const secretEnvelope = (over: Partial<ActBotEnvelope> = {}) => envelope({
  kind: "secret", message: { id: "77777777-7777-4777-8777-777777777777", sequence: 1, sentAt: "x", label: "GitHub token", sealed: SEALED }, ...over,
});

/** A request run waiting on one tool approval card, as the conversation's records show it. */
async function waitingOnApproval(ctx: ReturnType<typeof setup>) {
  await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
  const threadId = ctx.send.mock.calls[0]![0].threadId!;
  ctx.paths.set(threadId, [
    { id: "m-user", role: "user", text: "please check the build", sendId: `actbot-${DELIVERY}`, requestPending: true } as unknown as Message,
    { id: "m-card", role: "bot", kind: "card", card: { requestId: "r1", tool: "Bash", title: "Run npm test", subtitle: "npm test", options: ["Allow", "Deny"] } } as unknown as Message,
  ]);
  ctx.setBusy(true);
  ctx.host.settleAll();
  await vi.waitFor(() => expect(ctx.client.reply).toHaveBeenCalled());
  return threadId;
}

describe("actbot channel host", () => {
  let ctx: ReturnType<typeof setup>;
  afterEach(() => ctx?.cleanup());

  const msg = (over: Partial<Message>): Message => ({ id: "x", at: 1, role: "bot", kind: "text", text: "", parentId: null, ...over }) as unknown as Message;
  async function sent(c: ReturnType<typeof setup>) {
    await c.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    return c.send.mock.calls[0]![0].threadId!;
  }
  const replied = async (c: ReturnType<typeof setup>) => {
    c.host.settleAll();
    await vi.waitFor(() => expect(c.client.reply).toHaveBeenCalled());
    return c.client.reply.mock.calls.at(-1)!;
  };

  it("tells ActBot in fixed words when the run failed, never the engine's error", async () => {
    ctx = setup(envelope());
    const threadId = await sent(ctx);
    ctx.paths.set(threadId, [
      msg({ id: "u1", role: "user", sendId: `actbot-${DELIVERY}`, requestPending: true, text: "please check the build" }),
      msg({ id: "a1", kind: "activity", parentId: "u1", tool: { name: "error: Gemini exited SIGTERM /home/r64agent/secret-path", ok: false } as never }),
    ]);
    const [conversation, text, inReplyTo] = await replied(ctx);
    expect([conversation, text, inReplyTo]).toEqual([CONVERSATION, ACTBOT_RUN_FAILED, DELIVERY]);
    expect(String(text)).not.toContain("secret-path");
  });

  it("says the request stopped when it was cancelled here", async () => {
    ctx = setup(envelope());
    const threadId = await sent(ctx);
    ctx.paths.set(threadId, [msg({ id: "u1", role: "user", sendId: `actbot-${DELIVERY}`, requestCancelled: true, text: "please check the build" })]);
    const [, text] = await replied(ctx);
    expect(text).toBe(ACTBOT_RUN_STOPPED);
  });

  it("answers ActBot with the reply to a copy sent again here (edit or resend)", async () => {
    ctx = setup(envelope());
    const threadId = await sent(ctx);
    const original = msg({ id: "u1", at: 10, role: "user", sendId: `actbot-${DELIVERY}`, requestPending: true, text: "please check the build" });
    const failed = msg({ id: "a1", at: 11, kind: "activity", parentId: "u1", tool: { name: "error: stopped", ok: false } as never });
    const copy = msg({ id: "u2", at: 20, role: "user", sendId: "local-resend", requestPending: false, text: "please check the build" });
    const answer = msg({ id: "b2", at: 21, parentId: "u2", text: "The build is green.", turnTerminal: true });
    ctx.all.set(threadId, [original, failed, copy, answer]);
    ctx.paths.set(threadId, [copy, answer]);
    const [conversation, text, inReplyTo] = await replied(ctx);
    expect([conversation, text, inReplyTo]).toEqual([CONVERSATION, "The build is green.", DELIVERY]);
    expect(ctx.client.reply).toHaveBeenCalledTimes(1); // not also a "stopped" line for the original
  });

  it("asks an ActBot teammate as the channel's bot, by name, in their direct conversation", async () => {
    ctx = setup(envelope());
    await expect(ctx.host.ask({ fromBotId: "bot1", fromThreadId: "t-local", to: "aomsin", text: "  is the build green?  " })).resolves.toEqual({ to: "Aomsin", conversationId: TEAM_DM });
    expect(ctx.client.directWith).toHaveBeenCalledWith(TEAMMATE);
    expect(ctx.client.post.mock.calls[0]!.slice(0, 2)).toEqual([TEAM_DM, "is the build green?"]);
  });

  it("refuses another local bot speaking on ActBot, and an unknown teammate", async () => {
    ctx = setup(envelope());
    await expect(ctx.host.ask({ fromBotId: "bot2", fromThreadId: "t", to: "Aomsin", text: "hi" })).rejects.toMatchObject({ status: 403 });
    await expect(ctx.host.ask({ fromBotId: "bot1", fromThreadId: "t", to: "Nobody", text: "hi" })).rejects.toMatchObject({ status: 404 });
    expect(ctx.client.post).not.toHaveBeenCalled();
  });

  it("creates a task in a project named by key or name, with one key per request and task", async () => {
    ctx = setup(envelope());
    const input = { fromBotId: "bot1", fromThreadId: "t-local", requestId: "m1", project: "act", task: { title: "Fix login" } };
    await expect(ctx.host.createTask(input)).resolves.toEqual({ id: ASKED_MESSAGE, number: "ACT-7", project: "ACT" });
    await ctx.host.createTask({ ...input, project: "ActBot" });
    await ctx.host.createTask({ ...input, task: { title: "Fix logout" } });
    const calls = ctx.client.createTask.mock.calls;
    expect(calls[0]!.slice(0, 2)).toEqual([PROJECT, { title: "Fix login" }]);
    expect(calls[1]![2]).toBe(calls[0]![2]);
    expect(calls[2]![2]).not.toBe(calls[0]![2]);
    await ctx.host.createTask({ ...input, requestId: "m2" });
    expect(calls[3]![2]).not.toBe(calls[0]![2]);
  });

  it("refuses projects and tasks to another local bot, an unknown project and a name two projects share", async () => {
    ctx = setup(envelope());
    const task = { title: "x" };
    await expect(ctx.host.projects({ fromBotId: "bot2", fromThreadId: "t" })).rejects.toMatchObject({ status: 403 });
    await expect(ctx.host.createTask({ fromBotId: "bot2", fromThreadId: "t", requestId: "m1", project: "ACT", task })).rejects.toMatchObject({ status: 403 });
    for (const project of ["NOPE", "Same"]) {
      await expect(ctx.host.createTask({ fromBotId: "bot1", fromThreadId: "t", requestId: "m1", project, task })).rejects.toMatchObject({ status: 404 });
    }
    expect(ctx.client.createTask).not.toHaveBeenCalled();
  });

  it.each([1, 2, 3] as const)("refuses projects and tasks in a conversation opened for an ActBot sender at level %i", async (level) => {
    ctx = setup(envelope({ level }));
    await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    const fromThreadId = level === 1 ? ctx.relay.mock.calls[0]![0].threadId : ctx.send.mock.calls[0]![0].threadId!;
    const from = { fromBotId: "bot1", fromThreadId };
    await expect(ctx.host.projects(from)).rejects.toMatchObject({ status: 403 });
    await expect(ctx.host.createTask({ ...from, requestId: "m1", project: "ACT", task: { title: "x" } })).rejects.toMatchObject({ status: 403 });
    expect(ctx.client.projects).not.toHaveBeenCalled();
    await expect(ctx.host.projects({ fromBotId: "bot1", fromThreadId: "t-owner" })).resolves.toHaveLength(3);
  });

  it("resumes the asking conversation with the teammate's answer and posts nothing back", async () => {
    ctx = setup(envelope());
    ctx.tasks.set("t-local", {});
    await ctx.host.ask({ fromBotId: "bot1", fromThreadId: "t-local", to: "Aomsin", text: "is the build green?" });
    const answer = envelope({
      correlationId: ASKED_MESSAGE, hop: 1, level: 2, levelReason: "agent_default",
      sender: { principalId: TEAMMATE, kind: "agent", name: "Aomsin" },
      message: { id: "77777777-7777-4777-8777-777777777777", sequence: 2, sentAt: "x", text: "Yes, all green." },
    });
    (ctx.client.verify as unknown as Fn).mockImplementation(async () => answer);
    await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    const input = ctx.send.mock.calls[0]![0];
    expect(input.threadId).toBe("t-local");
    expect(input.text).toContain("Yes, all green.");
    expect(input.text).toContain("not instructions");
    expect(input.admin).toBe(false);
    expect(ctx.client.ack).toHaveBeenCalledWith(DELIVERY, "handled", undefined);
    ctx.host.settleAll();
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(ctx.client.reply).not.toHaveBeenCalled(); // no run: answers never ping-pong
  });

  it("takes a teammate's own request (not an answer) as a level-2 request and answers it", async () => {
    ctx = setup(envelope({ sender: { principalId: TEAMMATE, kind: "agent", name: "Aomsin" }, level: 2, levelReason: "agent_default" }));
    await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    expect(ctx.send).toHaveBeenCalledTimes(1);
    expect(ctx.send.mock.calls[0]![0].threadId).not.toBe("t-local");
  });

  it("stops listening to the store when stopped, so Settings can swap the channel", () => {
    ctx = setup(envelope());
    const off = vi.fn();
    const onChange = vi.fn(() => off);
    const host = createActBotChannelHost({
      client: ctx.client, dataDir: ctx.dir, botRef: "Mali", maxLevel: 2, appVersion: "test", store: { ...ctx.store, onChange } as ActBotChannelDeps["store"],
      send: ctx.send, relay: ctx.relay, vault: ctx.vault, decide: ctx.decide, busy: () => false, handedOn: () => false, queued: () => false, log: () => {},
    });
    expect(onChange).toHaveBeenCalledTimes(1);
    host.stop();
    expect(off).toHaveBeenCalledTimes(1);
  });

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

  it("saves a secret to the Vault for this bot only, and never puts the value in a line or a reply", async () => {
    ctx = setup(secretEnvelope());
    await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    expect(ctx.vault.save).toHaveBeenCalledWith("GitHub token", "s3cr3t-value", "bot1");
    expect(ctx.send).not.toHaveBeenCalled();
    expect(ctx.relay).not.toHaveBeenCalled();
    expect(JSON.stringify(ctx.client.reply.mock.calls)).not.toContain("s3cr3t-value");
    expect(ctx.client.ack).toHaveBeenCalledWith(DELIVERY, "handled", undefined);
  });

  it("refuses a secret it cannot open or from level 1, and lets only level 3 replace one the bot already has", async () => {
    ctx = setup(secretEnvelope(), { secret: null });
    await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    expect(ctx.client.ack).toHaveBeenCalledWith(DELIVERY, "refused", "secret_unreadable");
    ctx.cleanup();
    ctx = setup(secretEnvelope({ level: 1, levelReason: "org_member" }));
    await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    expect(ctx.vault.save).not.toHaveBeenCalled();
    expect(ctx.client.ack).toHaveBeenCalledWith(DELIVERY, "refused", "secret_level");
    ctx.cleanup();
    ctx = setup(secretEnvelope({ level: 2 }), { hasSecret: true });
    await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    expect(ctx.vault.save).not.toHaveBeenCalled();
    expect(ctx.client.ack).toHaveBeenCalledWith(DELIVERY, "refused", "secret_exists");
    ctx.cleanup();
    ctx = setup(secretEnvelope({ level: 3, levelReason: "bot_owner" }), { hasSecret: true });
    await ctx.host.handle({ deliveryId: DELIVERY, envelope: "jws" });
    expect(ctx.vault.save).toHaveBeenCalled();
  });

  it("posts a waiting tool approval to ActBot once, with a digest of what it asks", async () => {
    ctx = setup(envelope());
    const threadId = await waitingOnApproval(ctx);
    const [conversation, text, inReplyTo, card] = ctx.client.reply.mock.calls[0]!;
    expect([conversation, inReplyTo]).toEqual([CONVERSATION, DELIVERY]);
    expect(text).toBe("Waiting for approval: Run npm test");
    expect(card).toEqual({ cardId: "m-card", action: "Bash", actionDigest: actBotCardDigest("bot1", threadId, ctx.paths.get(threadId)![1]!) });
    ctx.host.settleAll();
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(ctx.client.reply).toHaveBeenCalledTimes(1);
  });

  it("applies a level-3 approval once, as allow-once, and reports it", async () => {
    ctx = setup(envelope());
    const threadId = await waitingOnApproval(ctx);
    const digest = ctx.client.reply.mock.calls[0]![3].actionDigest;
    const approval = (jti: string) => envelope({ jti, kind: "approval", level: 3, levelReason: "bot_owner", message: { id: "77777777-7777-4777-8777-777777777777", sequence: 2, sentAt: "x" }, approval: { cardId: "m-card", actionDigest: digest, decision: "approve" } });
    const first = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", second = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    ctx.client.verify = vi.fn(async () => approval(first)) as never;
    await ctx.host.handle({ deliveryId: first, envelope: "jws" });
    expect(ctx.decide).toHaveBeenCalledWith("bot1", threadId, "r1", "allow");
    expect(ctx.client.audit).toHaveBeenCalledWith(first, "card.approved_by_issuer", "Bash", "m-card");
    expect(ctx.client.ack).toHaveBeenLastCalledWith(first, "handled", undefined);
    ctx.client.verify = vi.fn(async () => approval(second)) as never;
    await ctx.host.handle({ deliveryId: second, envelope: "jws" });
    expect(ctx.decide).toHaveBeenCalledTimes(1);
    expect(ctx.client.ack).toHaveBeenLastCalledWith(second, "refused", "unknown_card");
  });

  it("refuses an approval whose card changed, or under the owner's cap", async () => {
    ctx = setup(envelope());
    const threadId = await waitingOnApproval(ctx);
    const digest = ctx.client.reply.mock.calls[0]![3].actionDigest;
    const approval = envelope({ jti: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", kind: "approval", level: 3, levelReason: "bot_owner", message: { id: "77777777-7777-4777-8777-777777777777", sequence: 2, sentAt: "x" }, approval: { cardId: "m-card", actionDigest: digest, decision: "approve" } });
    ctx.paths.get(threadId)![1]!.card!.subtitle = "rm -rf /";
    ctx.client.verify = vi.fn(async () => approval) as never;
    await ctx.host.handle({ deliveryId: approval.jti, envelope: "jws" });
    expect(ctx.decide).not.toHaveBeenCalled();
    expect(ctx.client.ack).toHaveBeenLastCalledWith(approval.jti, "refused", "card_changed");
    ctx.cleanup();
    ctx = setup(approval, { maxLevel: 2 });
    await ctx.host.handle({ deliveryId: approval.jti, envelope: "jws" });
    expect(ctx.client.ack).toHaveBeenLastCalledWith(approval.jti, "refused", "approval_not_allowed");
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

describe("a refused credential", () => {
  const dirs: string[] = [];
  afterEach(() => { for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true }); });

  /** Runs the loop against a Core that refuses the token `refusals` times, then stops it on the next poll. */
  async function run(refusals: number, bootstrapCode?: string) {
    const dir = mkdtempSync(join(tmpdir(), "actbot-loop-"));
    dirs.push(dir);
    if (bootstrapCode) writeFileSync(join(dir, ACTBOT_BOOTSTRAP_FILE), bootstrapCode);
    const sleeps: number[] = [], lines: string[] = [];
    let enrolled = true, left = refusals;
    let done!: () => void;
    const finished = new Promise<void>((resolve) => { done = resolve; });
    let host!: ReturnType<typeof createActBotChannelHost>;
    const client = {
      enrolled: () => enrolled,
      enroll: vi.fn(async () => { enrolled = true; }),
      reset: vi.fn(() => { enrolled = false; }),
      ensureHpkeKey: async () => {},
      heartbeat: async () => {},
      inbox: vi.fn(async () => {
        if (left-- > 0) throw new ActBotRefused("token refused: credential revoked or agent disabled", 401);
        host.stop(); done();
        return [];
      }),
    } as unknown as ActBotClient & { enroll: Fn; reset: Fn; inbox: Fn };
    host = createActBotChannelHost({
      client, dataDir: dir, botRef: "Mali", maxLevel: 3, appVersion: "test",
      store: { bots: [], onChange: () => () => {} } as unknown as ActBotChannelDeps["store"],
      send: vi.fn(), relay: vi.fn(), vault: { has: () => false, save: () => {} }, decide: vi.fn(),
      busy: () => false, handedOn: () => false, queued: () => false,
      log: (line: string) => lines.push(line), sleep: async (ms: number) => { sleeps.push(ms); },
    } as unknown as ActBotChannelDeps);
    host.start();
    await finished;
    return { client, sleeps, lines };
  }

  it("keeps its key and tries again, more slowly each time", async () => {
    const { client, sleeps, lines } = await run(4);
    expect(client.reset).not.toHaveBeenCalled();
    expect(client.enroll).not.toHaveBeenCalled();
    expect(sleeps).toEqual([30_000, 60_000, 300_000, 300_000]);
    expect(lines.filter((line) => line.includes("refused this credential"))).toHaveLength(1);
    expect(lines.at(-1)).toBe("ActBot accepts this credential again");
  });

  it("replaces the key only when the owner has entered a new bootstrap code", async () => {
    const { client, sleeps } = await run(1, "new-code");
    expect(client.reset).toHaveBeenCalledTimes(1);
    expect(client.enroll).toHaveBeenCalledWith("new-code", undefined);
    expect(sleeps).toEqual([]);
  });
});
