import { z } from "zod";

import { actBotNewTaskSchema } from "../actbot-channel.ts";
import type { ActBotChannelControl } from "../host/actbot-channel-control.ts";
import { PASS, type RouteHandler } from "./table.ts";

const OWNER_ONLY = "ActBot projects and tasks use the owner's rights, so they work only when the owner's own message in this chat, or work handed on from it with coordinate_bots, started this turn. Don't try another way: tell the person to ask for it in your own chat.";
const ANSWERED = "A teammate has answered during this request, so ActBot projects and tasks wait for the owner's own word. Don't try another way: show the person the task you would create and ask them to say so in your own chat.";

const askSchema = z.object({ to: z.string().trim().min(1).max(120), message: z.string().trim().min(1).max(20_000) });
const taskSchema = z.object({ project: z.string().trim().min(1).max(200), task: actBotNewTaskSchema });

/** ADR 0013: ActBot teammates on other servers, and ActBot projects and tasks. Only the agents server of a turn reaches
 * these; the caller's bot and thread come from its capability, never the body, and only the channel's own bot may ask
 * (host/actbot-channel-host.ts). */
export function createInternalActBotRoutes(deps: {
  capability: { kind: string; botId: string; threadId: string };
  channel: Pick<ActBotChannelControl, "teammates" | "ask" | "projects" | "createTask">;
  readBody(): Promise<unknown>;
  /** The owner's request this turn provably works for, or null (host/owner-request.ts). */
  ownerRequest(): string | null;
  /** A teammate's words came back into that request, or one it was handed on from. */
  heardFromTeammates(): boolean;
}): RouteHandler {
  const { capability, channel, readBody } = deps;
  return async ({ res, path, method, json }) => {
    const route = `${method} ${path}`;
    const bots = route === "GET /api/internal/actbot/bots", ask = route === "POST /api/internal/actbot/ask";
    const projects = route === "GET /api/internal/actbot/projects", tasks = route === "POST /api/internal/actbot/tasks";
    if (!bots && !ask && !projects && !tasks) return PASS;
    if (capability.kind !== "agents") return json(res, 403, { error: "ActBot is reached from a bot's own turn only" });
    const from = { fromBotId: capability.botId, fromThreadId: capability.threadId };
    try {
      if (bots) return json(res, 200, { bots: await channel.teammates() });
      if (ask) {
        const parsed = askSchema.safeParse(await readBody());
        if (!parsed.success) return json(res, 400, { error: "actbot_ask_bot takes to (a teammate's name from actbot_list_bots) and message (1-20000 characters)." });
        return json(res, 202, await channel.ask({ ...from, to: parsed.data.to, text: parsed.data.message }));
      }
      // Projects and tasks carry the owner's rights in ActBot and no card stands in between: only a turn proven to work
      // for the owner's own request gets them, handed-on work included. Everything unproven is refused.
      const requestId = deps.ownerRequest();
      if (!requestId) return json(res, 403, { error: OWNER_ONLY });
      if (deps.heardFromTeammates()) return json(res, 403, { error: ANSWERED });
      if (projects) return json(res, 200, { projects: await channel.projects(from) });
      const wanted = taskSchema.safeParse(await readBody());
      if (!wanted.success) return json(res, 400, { error: `Not a valid ActBot task: ${wanted.error.issues.slice(0, 3).map((issue) => `${issue.path.join(".")}: ${issue.message}`).join("; ")}` });
      return json(res, 201, await channel.createTask({ ...from, requestId, ...wanted.data }));
    } catch (cause) {
      const status = (cause as { status?: unknown } | null)?.status;
      return json(res, typeof status === "number" && status >= 400 && status < 600 ? status : 502, { error: cause instanceof Error ? cause.message : "ActBot could not be reached" });
    }
  };
}
