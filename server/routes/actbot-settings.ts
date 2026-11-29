import { ActBotSettingsError, forgetActBotCredential, parseActBotSettings, writeBootstrapCode } from "../actbot-settings.ts";
import type { ActBotChannelControl } from "../host/actbot-channel-control.ts";
import { PASS, type RouteHandler } from "./table.ts";

export const ACTBOT_SETTINGS_PATH = "/api/settings/actbot";
export const ACTBOT_ENROLL_PATH = "/api/settings/actbot/enroll";

/** Settings → ActBot. Admin-only by request-auth's default deny: a bot's shell (loopback "service" trust) and paired
 * clients cannot reach it. The bootstrap code goes straight to its 0600 file and is never echoed or logged. */
export function createActBotSettingsRoutes(deps: {
  control: Pick<ActBotChannelControl, "status" | "apply" | "restart" | "managedByEnv">;
  dataDir: string;
  /** The bots a channel may speak for. */
  bots(): { id: string; name: string }[];
}): RouteHandler {
  const view = () => ({ ...deps.control.status(), managedByEnv: deps.control.managedByEnv(), bots: deps.bots() });
  return async ({ req, res, path, method, json, readBody }) => {
    if (path !== ACTBOT_SETTINGS_PATH && path !== ACTBOT_ENROLL_PATH) return PASS;
    res.setHeader?.("cache-control", "no-store");
    if (path === ACTBOT_SETTINGS_PATH && method === "GET") return json(res, 200, view());
    const writes = path === ACTBOT_SETTINGS_PATH ? ["PUT", "DELETE"] : ["POST"];
    if (!writes.includes(method)) return PASS;
    if (method !== "DELETE" && !/^application\/json\b/i.test(String(req.headers["content-type"] ?? ""))) {
      return json(res, 415, { error: "content-type must be application/json" });
    }
    if (deps.control.managedByEnv()) {
      return json(res, 409, { error: "This server's environment sets the ActBot channel (OMB_ACTBOT_*). Change it there, or remove those variables to set it here." });
    }
    try {
      if (method === "DELETE") {
        deps.control.apply(null);
        return json(res, 200, view());
      }
      const body = await readBody(req, 4096);
      if (path === ACTBOT_SETTINGS_PATH) {
        const settings = parseActBotSettings(body);
        const known = deps.bots().find((bot) => bot.id === settings.bot);
        if (!known) return json(res, 400, { error: "Choose one of this server's bots." });
        deps.control.apply(settings);
        return json(res, 200, view());
      }
      const status = deps.control.status();
      if (!status.settings) return json(res, 409, { error: "Save ActBot's address and the bot first." });
      const reenroll = (body as { reenroll?: unknown } | null)?.reenroll === true;
      if (status.enrolled && !reenroll) return json(res, 409, { error: "This server is already enrolled. Choose Enroll again to replace it." });
      writeBootstrapCode(deps.dataDir, (body as { code?: unknown } | null)?.code);
      if (reenroll) forgetActBotCredential(deps.dataDir);
      deps.control.restart();
      return json(res, 202, view());
    } catch (cause) {
      if (cause instanceof ActBotSettingsError) return json(res, 400, { error: cause.message });
      throw cause;
    }
  };
}
