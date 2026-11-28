// The ActBot channel on this server (ActBot ADR 0010, docs/actbot-channel.md): enrolls, long-polls the inbox, turns each
// verified delivery into a line in the channel bot's conversation at the sender's signed level, and posts the run's
// final reply back to the ActBot conversation.
// Security invariants: only a verified envelope reaches a bot; level 1 is outside content that acts for nobody (the
// relayed kind) in a conversation of its own, started only at Ask with no remembered permissions (the guarded route's
// rule); levels 2 and 3 are the sender's own request in conversations opened at Ask, never Full access; the owner's local cap
// (OMB_ACTBOT_MAX_LEVEL) lowers every level; a secret is never put in a line, a log or a reply.
import { z } from "zod";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import type { ResolvedSender } from "../../shared/wire.ts";
import { writeFileAtomic } from "../atomic.ts";
import {
  ActBotRefused, actBotMode, actBotSenderName, dropBootstrapCode, effectiveLevel, readBootstrapCode,
  type ActBotClient, type ActBotEnvelope, type ActBotLevel, type ActBotMode,
} from "../actbot-channel.ts";
import type { DirectSendInput, DirectSendReceipt } from "../direct-send.ts";
import type { BotRecord, Store } from "../store.ts";
import { teamSlackPhase } from "./team-slack-host.ts";
import type { UsageTrigger } from "../usage-ledger.ts";

export const ACTBOT_THREADS_FILE = "actbot-channel-threads.json";
export const ACTBOT_RUNS_FILE = "actbot-channel-runs.json";
const HEARTBEAT_MS = 30_000, SETTLE_MS = 8_000, BACKOFF_MS = [2_000, 5_000, 15_000, 60_000], KEEP_RUN_MS = 6 * 3_600_000, REPLY_MAX = 12_000;

const runSchema = z.object({
  deliveryId: z.uuid(), conversationId: z.uuid(), botId: z.string(), threadId: z.string(), sendId: z.string(), at: z.number(),
});
type Run = z.infer<typeof runSchema>;

export interface ActBotRelayInput { botId: string; threadId: string; text: string; sendId: string; senderName: string; trigger: UsageTrigger }

export interface ActBotChannelDeps {
  client: ActBotClient;
  dataDir: string;
  /** The bot this channel speaks for: an id or a name, from OMB_ACTBOT_BOT. */
  botRef: string;
  /** The owner's cap on remote senders' level (ADR 0011 §3 maxRemoteLevel). */
  maxLevel: ActBotLevel;
  /** This build's version, reported in the heartbeat. */
  appVersion: string;
  vmId?: string;
  store: Pick<Store, "bot" | "bots" | "createTask" | "taskByThread" | "activePath" | "onChange">;
  /** The composer's own send (index.ts acceptDirectSend): the sender's own request. */
  send(input: DirectSendInput): Promise<DirectSendReceipt>;
  /** A relayed line that acts for nobody (the guarded route's kind). */
  relay(input: ActBotRelayInput): Promise<unknown>;
  busy(botId: string, threadId: string): boolean;
  handedOn(threadId: string): boolean;
  queued(botId: string, threadId: string, sendId: string): boolean;
  log?: (line: string) => void;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}

export function createActBotChannelHost(deps: ActBotChannelDeps) {
  const { client, store } = deps;
  const now = deps.now ?? Date.now;
  const log = deps.log ?? ((line: string) => console.log(`actbot channel: ${line}`));
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms).unref?.()));
  const threadsFile = join(deps.dataDir, ACTBOT_THREADS_FILE), runsFile = join(deps.dataDir, ACTBOT_RUNS_FILE);

  const threads = new Map<string, string>(Object.entries(readJson(threadsFile, z.record(z.string(), z.string())) ?? {}));
  const runs = new Map<string, Run>((readJson(runsFile, z.array(runSchema)) ?? []).map((run) => [run.deliveryId, run]));
  const inFlight = new Set<string>(), unsettledSince = new Map<string, number>(), replying = new Set<string>();
  let stopped = false;

  const saveThreads = () => writeFileAtomic(threadsFile, `${JSON.stringify(Object.fromEntries(threads))}\n`, { mode: 0o600 });
  const saveRuns = () => writeFileAtomic(runsFile, `${JSON.stringify([...runs.values()])}\n`, { mode: 0o600 });

  function channelBot(): BotRecord | null {
    const ref = deps.botRef.trim();
    return store.bot(ref) ?? store.bots.find((bot) => bot.name.trim().toLowerCase() === ref.toLowerCase()) ?? null;
  }

  /** One conversation per ActBot conversation and mode: outside content never shares a conversation with requests. */
  function threadFor(bot: BotRecord, env: ActBotEnvelope, mode: ActBotMode): string | null {
    const key = `${env.conversation.id}:${mode}`;
    const known = threads.get(key);
    if (known && store.taskByThread(bot.id, known)) return known;
    const title = `ActBot · ${(env.conversation.title ?? env.sender.name).slice(0, 60)}`;
    // Opened at Ask whatever the bot's own level: a remote sender never inherits Full or auto-approval.
    const task = store.createTask(bot.id, title, false, undefined, undefined, "ask");
    if (!task) return null;
    threads.set(key, task.threadId);
    saveThreads();
    return task.threadId;
  }

  async function take(deliveryId: string, env: ActBotEnvelope): Promise<"handled" | "refused" | "later"> {
    // Secrets and approvals come with the HPKE key and the approval cards (next slices); until then both are refused, and
    // a sealed value is never stored.
    if (env.kind !== "message") return "refused";
    const bot = channelBot();
    if (!bot) { log("the configured bot does not exist"); return "later"; }
    const level = effectiveLevel(env.level, deps.maxLevel);
    const mode = actBotMode(level);
    const threadId = threadFor(bot, env, mode);
    if (!threadId) return "later";
    const sendId = `actbot-${deliveryId}`;
    const text = env.message.text!;
    const senderName = actBotSenderName(env, level);
    const trigger: UsageTrigger = { kind: "user", label: senderName };
    try {
      if (mode === "relay") {
        await deps.relay({ botId: bot.id, threadId, text, sendId, senderName, trigger });
      } else {
        // The sender is an ActBot principal, not a person of this server: named, with an id of its own kind.
        const sender: ResolvedSender = { name: senderName, id: `actbot:${env.sender.principalId}` };
        await deps.send({ botId: bot.id, threadId, text, sendId, sender, trigger, personPresent: true, admin: level === 3, followUp: "queue" });
      }
    } catch (error) {
      const status = (error as { status?: unknown })?.status;
      if (status === 409 || status === 423 || status === 429 || (typeof status === "number" && status >= 500)) return "later";
      log(`a delivery was refused by the bot (HTTP ${typeof status === "number" ? status : "?"})`);
      return "refused";
    }
    runs.set(deliveryId, { deliveryId, conversationId: env.conversation.id, botId: bot.id, threadId, sendId, at: now() });
    saveRuns();
    return "handled";
  }

  /** Posts a run's final reply once the conversation's records settle it; ended without text posts nothing. */
  async function settle(run: Run): Promise<void> {
    if (replying.has(run.deliveryId)) return;
    if (now() - run.at > KEEP_RUN_MS || !store.taskByThread(run.botId, run.threadId)) { runs.delete(run.deliveryId); saveRuns(); return; }
    const phase = teamSlackPhase(store.activePath(run.threadId), run.sendId, {
      queued: deps.queued(run.botId, run.threadId, run.sendId), busy: deps.busy(run.botId, run.threadId), handedOn: deps.handedOn(run.threadId),
    });
    if (phase === "unsettled") {
      const since = unsettledSince.get(run.deliveryId) ?? now();
      unsettledSince.set(run.deliveryId, since);
      if (now() - since < SETTLE_MS) return;
    } else if (phase.state === "running" || phase.state === "waiting") {
      unsettledSince.delete(run.deliveryId);
      return;
    }
    unsettledSince.delete(run.deliveryId);
    const text = phase !== "unsettled" && phase.state === "completed" ? phase.text : undefined;
    replying.add(run.deliveryId);
    try {
      if (text) await client.reply(run.conversationId, text.slice(0, REPLY_MAX), run.deliveryId);
      runs.delete(run.deliveryId);
      saveRuns();
    } catch (error) {
      log(`a reply could not be posted yet (${error instanceof ActBotRefused ? `HTTP ${error.status}` : "network"})`);
    } finally {
      replying.delete(run.deliveryId);
    }
  }

  const settleAll = () => { for (const run of runs.values()) void settle(run); };
  store.onChange((change) => {
    if (runs.size && (change.type === "message" || change.type === "message.patch" || change.type === "thread" || change.type === "thread.deleted")) {
      setImmediate(settleAll);
    }
  });
  const beat = setInterval(settleAll, SETTLE_MS);
  beat.unref?.();

  async function ensureEnrolled(): Promise<boolean> {
    if (client.enrolled()) return true;
    const code = readBootstrapCode(deps.dataDir);
    if (!code) return false;
    try {
      await client.enroll(code, deps.vmId);
      dropBootstrapCode(deps.dataDir);
      log("enrolled with ActBot");
      return true;
    } catch (error) {
      // Core answered: the code is spent or wrong, so it is dropped; a network failure keeps it for the next try.
      if (error instanceof ActBotRefused) { dropBootstrapCode(deps.dataDir); log(`enrollment refused (HTTP ${error.status})`); }
      return false;
    }
  }

  async function handle(item: { deliveryId: string; envelope: string }): Promise<void> {
    if (inFlight.has(item.deliveryId)) return;
    inFlight.add(item.deliveryId);
    try {
      if (client.seen(item.deliveryId)) { await client.ack(item.deliveryId, "handled"); return; }
      const env = await client.verify(item.envelope);
      if (!env || env.jti !== item.deliveryId) { await client.ack(item.deliveryId, "refused", "bad_envelope"); client.remember(item.deliveryId); return; }
      const outcome = await take(item.deliveryId, env);
      if (outcome === "later") return; // the lease lapses and Core delivers it again
      await client.ack(item.deliveryId, outcome, outcome === "refused" ? (env.kind === "message" ? "bot_refused" : `${env.kind}_not_supported`) : undefined);
      client.remember(item.deliveryId);
    } finally {
      inFlight.delete(item.deliveryId);
    }
  }

  let lastBeat = 0;
  async function heartbeat(): Promise<void> {
    if (now() - lastBeat < HEARTBEAT_MS) return;
    lastBeat = now();
    await client.heartbeat(runs.size ? "Busy" : "Idle", deps.appVersion).catch(() => { lastBeat = 0; });
  }

  async function loop(): Promise<void> {
    let failures = 0;
    while (!stopped) {
      try {
        if (!(await ensureEnrolled())) { await sleep(60_000); continue; }
        await heartbeat();
        const items = await client.inbox(Math.floor(HEARTBEAT_MS / 1000));
        failures = 0;
        for (const item of items) await handle(item);
      } catch (error) {
        if (error instanceof ActBotRefused && error.status === 401 && /revoked|disabled/.test(error.message)) {
          client.reset();
          log("ActBot refused this credential; waiting for a new bootstrap code");
          continue;
        }
        if (error instanceof ActBotRefused && error.status === 403) { log(error.message); await sleep(5 * 60_000); continue; }
        await sleep(BACKOFF_MS[Math.min(failures++, BACKOFF_MS.length - 1)]!);
      }
    }
  }

  return {
    start(): void { void loop(); setTimeout(settleAll, 1_000).unref?.(); },
    stop(): void { stopped = true; clearInterval(beat); },
    /** For tests: one delivery as the loop would handle it. */
    handle,
    settleAll,
  };
}
export type ActBotChannelHost = ReturnType<typeof createActBotChannelHost>;

function readJson<T>(file: string, schema: z.ZodType<T>): T | null {
  try {
    const parsed = schema.safeParse(JSON.parse(readFileSync(file, "utf8")));
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}
