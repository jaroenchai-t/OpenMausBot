// Runs the ActBot channel from its current settings and swaps it when Settings → ActBot changes them, so turning the
// channel on, changing the bot or leaving a new bootstrap code needs no server restart (docs/actbot-channel.md).
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { ACTBOT_HPKE_STATE_FILE, ACTBOT_STATE_FILE, type ActBotNewTask, type ActBotProject } from "../actbot-channel.ts";
import {
  actBotSettingsFromEnv, bootstrapCodeWaiting, readActBotSettings, writeActBotSettings,
  type ActBotSettings, type ActBotSettingsSource,
} from "../actbot-settings.ts";

export interface ActBotTeammateView { principalId: string; name: string; status: string }
export interface ActBotChannelRunner {
  start(): void;
  stop(): void;
  /** ADR 0013: ActBot teammates this server's channel bot may ask, and asking one. */
  teammates?(): Promise<ActBotTeammateView[]>;
  /** The id of the local bot the channel speaks for, when it exists. */
  botId?(): string | null;
  ask?(input: { fromBotId: string; fromThreadId: string; to: string; text: string }): Promise<{ to: string; conversationId: string }>;
  /** ActBot projects the channel bot can see, and a new task in one. */
  projects?(from: ActBotFrom): Promise<ActBotProject[]>;
  createTask?(input: ActBotFrom & { requestId: string; project: string; task: ActBotNewTask }): Promise<{ id: string; number: string; project: string }>;
}
/** The bot and conversation a tool call comes from, taken from its capability. */
export interface ActBotFrom { fromBotId: string; fromThreadId: string }

/** The channel is off or not started, so there is nobody to ask. */
export class ActBotChannelOff extends Error {
  readonly status = 409;
  constructor() { super("The ActBot channel is off on this server (this server's Settings, ActBot section, in Advanced mode)."); }
}

export interface ActBotChannelStatus {
  source: ActBotSettingsSource | null;
  settings: ActBotSettings | null;
  running: boolean;
  /** Why the channel could not start with these settings (e.g. a bad address). */
  error: string | null;
  enrolled: boolean;
  agentPrincipalId: string | null;
  credentialId: string | null;
  /** A bootstrap code is waiting to be redeemed. */
  codeWaiting: boolean;
  /** The secret key's id as ActBot shows it on the agent page, once registered. */
  secretKeyId: string | null;
  /** The channel's last few log lines, newest last (never message text or codes). */
  recent: { at: number; line: string }[];
}

const RECENT = 6;

export function createActBotChannelControl(deps: {
  dataDir: string;
  env: NodeJS.ProcessEnv;
  build(settings: ActBotSettings, log: (line: string) => void): ActBotChannelRunner;
  now?: () => number;
  print?: (line: string) => void;
}) {
  const now = deps.now ?? Date.now;
  const print = deps.print ?? ((line: string) => console.log(`actbot channel: ${line}`));
  const recent: { at: number; line: string }[] = [];
  let runner: ActBotChannelRunner | null = null;
  let error: string | null = null;

  const log = (line: string) => {
    print(line);
    recent.push({ at: now(), line });
    if (recent.length > RECENT) recent.splice(0, recent.length - RECENT);
  };

  const fromEnv = () => actBotSettingsFromEnv(deps.env);
  const current = (): { source: ActBotSettingsSource | null; settings: ActBotSettings | null } => {
    const env = fromEnv();
    if (env) return { source: "env", settings: env };
    const file = readActBotSettings(deps.dataDir);
    return file ? { source: "file", settings: file } : { source: null, settings: null };
  };

  function restart(): void {
    runner?.stop();
    runner = null;
    error = null;
    const { settings } = current();
    if (!settings) return;
    try {
      runner = deps.build(settings, log);
      runner.start();
    } catch (cause) {
      error = cause instanceof Error ? cause.message : String(cause);
      log(`not started: ${error}`);
    }
  }

  return {
    start: restart,
    restart,
    /** True when the environment decides, so Settings may only show the values. */
    managedByEnv: (): boolean => fromEnv() !== null,
    /** Saves the settings (null turns the channel off) and restarts the channel with them. */
    apply(settings: ActBotSettings | null): void {
      writeActBotSettings(deps.dataDir, settings);
      if (settings === null) log("turned off in Settings");
      restart();
    },
    stop(): void { runner?.stop(); runner = null; },
    /** Whether `botId` is the bot the running channel speaks for (its tools are shown to that bot only). */
    speaksFor(botId: string): boolean {
      return runner?.botId?.() === botId;
    },
    teammates(): Promise<ActBotTeammateView[]> {
      if (!runner?.teammates) return Promise.reject(new ActBotChannelOff());
      return runner.teammates();
    },
    ask(input: { fromBotId: string; fromThreadId: string; to: string; text: string }): Promise<{ to: string; conversationId: string }> {
      if (!runner?.ask) return Promise.reject(new ActBotChannelOff());
      return runner.ask(input);
    },
    projects(from: ActBotFrom): Promise<ActBotProject[]> {
      if (!runner?.projects) return Promise.reject(new ActBotChannelOff());
      return runner.projects(from);
    },
    createTask(input: ActBotFrom & { requestId: string; project: string; task: ActBotNewTask }): Promise<{ id: string; number: string; project: string }> {
      if (!runner?.createTask) return Promise.reject(new ActBotChannelOff());
      return runner.createTask(input);
    },
    status(): ActBotChannelStatus {
      const { source, settings } = current();
      const credential = readJson<{ credentialId?: string; agentPrincipalId?: string }>(join(deps.dataDir, ACTBOT_STATE_FILE));
      const hpke = readJson<{ keyId?: string; credentialId?: string }>(join(deps.dataDir, ACTBOT_HPKE_STATE_FILE));
      const enrolled = typeof credential?.credentialId === "string";
      return {
        source,
        settings,
        running: runner !== null,
        error,
        enrolled,
        agentPrincipalId: enrolled ? credential?.agentPrincipalId ?? null : null,
        credentialId: enrolled ? credential?.credentialId ?? null : null,
        codeWaiting: bootstrapCodeWaiting(deps.dataDir),
        secretKeyId: enrolled && hpke?.credentialId === credential?.credentialId ? hpke?.keyId ?? null : null,
        recent: [...recent],
      };
    },
  };
}
export type ActBotChannelControl = ReturnType<typeof createActBotChannelControl>;

function readJson<T>(file: string): T | null {
  try { return JSON.parse(readFileSync(file, "utf8")) as T; } catch { return null; }
}
