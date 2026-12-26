// Where the ActBot channel's settings come from (ActBot ADR 0011, docs/actbot-channel.md): the server's environment
// (OMB_ACTBOT_*) when it is set, else actbot-settings.json in the data folder, written from Settings → ActBot.
// Security: the bootstrap code is single use and only ever written to its 0600 file here, never logged or returned.
import { readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";

import {
  ACTBOT_BOOTSTRAP_FILE, ACTBOT_HPKE_STATE_FILE, ACTBOT_KEY_FILE, ACTBOT_PINS_FILE, ACTBOT_STATE_FILE, readBootstrapCode,
  type ActBotLevel,
} from "./actbot-channel.ts";
import { writeFileAtomic } from "./atomic.ts";

export const ACTBOT_SETTINGS_FILE = "actbot-settings.json";
/** Core's bootstrap codes are `abe_` + 32 random bytes in base64url (ActBot AgentService). */
const BOOTSTRAP_CODE = /^abe_[A-Za-z0-9_-]{20,200}$/;
// oxlint-disable-next-line no-control-regex
const LABEL = /^[^\x00-\x1f\x7f\p{Cf}]{1,80}$/u;

export interface ActBotSettings {
  /** Core's origin, e.g. https://actbot.example.com (no path). */
  url: string;
  /** The bot this channel speaks for: an id or a name. */
  bot: string;
  maxLevel: ActBotLevel;
  vmId?: string;
  allowHttp?: boolean;
}
export type ActBotSettingsSource = "env" | "file";

const settingsSchema = z.object({
  url: z.string().min(1).max(300),
  bot: z.string().trim().min(1).max(120),
  maxLevel: z.union([z.literal(1), z.literal(2), z.literal(3)]),
  vmId: z.string().regex(LABEL).optional(),
  allowHttp: z.boolean().optional(),
}).strict();

export class ActBotSettingsError extends Error {}

/** The origin of an ActBot URL: https only, unless plain http is allowed for a trusted network. */
export function actBotOrigin(raw: string, allowHttp = false): string {
  let url: URL;
  try { url = new URL(raw.trim()); } catch { throw new ActBotSettingsError("Enter ActBot's address, e.g. https://actbot.example.com."); }
  if (url.protocol !== "https:" && !(allowHttp && url.protocol === "http:")) throw new ActBotSettingsError("ActBot's address must start with https://.");
  if (url.username || url.password || url.search || url.hash || (url.pathname !== "/" && url.pathname !== "")) {
    throw new ActBotSettingsError("Enter only ActBot's address, without a path.");
  }
  return url.origin;
}

/** Unset means 3: ActBot's Teams page decides each sender's level, and this cap only lowers it when the owner says so. */
const level = (raw: string | undefined): ActBotLevel => (raw === "2" ? 2 : raw === "1" ? 1 : 3);

export function actBotSettingsFromEnv(env: NodeJS.ProcessEnv): ActBotSettings | null {
  if (!env.OMB_ACTBOT_URL || !env.OMB_ACTBOT_BOT) return null;
  return {
    url: env.OMB_ACTBOT_URL,
    bot: env.OMB_ACTBOT_BOT,
    maxLevel: level(env.OMB_ACTBOT_MAX_LEVEL),
    ...(env.OMB_ACTBOT_VM_ID ? { vmId: env.OMB_ACTBOT_VM_ID } : {}),
    ...(env.OMB_ACTBOT_ALLOW_HTTP === "1" ? { allowHttp: true } : {}),
  };
}

export function readActBotSettings(dataDir: string): ActBotSettings | null {
  try {
    const parsed = settingsSchema.safeParse(JSON.parse(readFileSync(join(dataDir, ACTBOT_SETTINGS_FILE), "utf8")));
    return parsed.success ? stripUndefined(parsed.data) : null;
  } catch {
    return null;
  }
}

/** Validates what Settings sent; throws an ActBotSettingsError the person reads. */
export function parseActBotSettings(body: unknown): ActBotSettings {
  const parsed = settingsSchema.safeParse(body);
  if (!parsed.success) throw new ActBotSettingsError("Fill in ActBot's address, the bot and the highest level.");
  const settings = stripUndefined(parsed.data);
  return { ...settings, url: actBotOrigin(settings.url, settings.allowHttp === true) };
}

export function writeActBotSettings(dataDir: string, settings: ActBotSettings | null): void {
  const file = join(dataDir, ACTBOT_SETTINGS_FILE);
  if (!settings) { rmSync(file, { force: true }); return; }
  writeFileAtomic(file, `${JSON.stringify(settings)}\n`, { mode: 0o600 });
}

/** Leaves a bootstrap code for the channel to redeem; the code itself is never echoed. */
export function writeBootstrapCode(dataDir: string, raw: unknown): void {
  const code = typeof raw === "string" ? raw.trim() : "";
  if (!BOOTSTRAP_CODE.test(code)) throw new ActBotSettingsError("Paste the bootstrap code from the agent's page in ActBot (it starts with abe_).");
  writeFileAtomic(join(dataDir, ACTBOT_BOOTSTRAP_FILE), code, { mode: 0o600 });
}

export const bootstrapCodeWaiting = (dataDir: string): boolean => readBootstrapCode(dataDir) !== null;

/** Forgets this server's ActBot credential, its key and the pinned Core keys, so a new code enrolls afresh. The secret
 * (HPKE) key is kept and registered again under the new credential. */
export function forgetActBotCredential(dataDir: string): void {
  for (const file of [ACTBOT_STATE_FILE, ACTBOT_KEY_FILE, ACTBOT_PINS_FILE, ACTBOT_HPKE_STATE_FILE]) rmSync(join(dataDir, file), { force: true });
}

function stripUndefined<T extends object>(value: T): T {
  return Object.fromEntries(Object.entries(value).filter(([, v]) => v !== undefined)) as T;
}
