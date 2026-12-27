// Which request of the server's one person a turn works for, read from the harness's records only. Used where a tool acts
// with that person's rights elsewhere (ActBot projects and tasks), so everything unproven is nobody.
import type { HandoffView } from "../coordinator.ts";
import type { WorkOrigin } from "../peer-provenance.ts";
import { handedOwnServerLender, lendingPerson, OWN_SERVER_LENDER, ownWindowLender, type OwnServer } from "../person-key.ts";
import type { Message } from "../store.ts";
import { linePersonKey } from "./thread-person.ts";

export interface OwnerRequestFacts {
  /** Null on any server someone else can sign in to. */
  own: OwnServer;
  generation: string;
  request: { messageId?: string; generations: ReadonlySet<string>; stopped?: boolean; automation?: unknown; origin?: WorkOrigin } | undefined;
  /** The stored line the request names. */
  line: Message | undefined;
  /** The app's own window, or its paired companion, sent that line. */
  ownWindow: boolean;
  /** Whom the turn acts for (acting-person.ts requester). */
  actingFor: string | null;
  sessions: Parameters<typeof lendingPerson>[2];
}

/** The request's id (its line, or the turn itself for handed-on work, which has none) when the owner's own line started this turn, or work a proven owner turn handed on did. Null for a
 * routine, a webhook, another sender (an ActBot principal is one), and work whose hand-on carried no proof. */
export function ownerRequestId({ own, generation, request, line, ownWindow, actingFor, sessions }: OwnerRequestFacts): string | null {
  if (!own || !request || request.stopped || request.automation !== undefined || !request.generations.has(generation)) return null;
  if (line?.id !== request.messageId || line?.relayed || request.origin?.kind !== "user") return null;
  const writer = linePersonKey(line) ?? ownWindowLender(own, ownWindow);
  const owner = writer ? lendingPerson(writer, own, sessions) : handedOwnServerLender(own, request.origin, actingFor, sessions);
  return owner === OWN_SERVER_LENDER ? request.messageId ?? generation : null;
}

type HandedWork = Pick<HandoffView, "id" | "parentId" | "threadId" | "status" | "executions" | "question">;

/** Still on its first turn with nothing said back. Anything else may have put a teammate's words into its requester's turn. */
const silent = (work: HandedWork): boolean => (work.status === "queued" || work.status === "running") && work.executions <= 1 && work.question === undefined;

/** A teammate's words came back into this turn's request, or into any request it was handed on from: the task could then be
 * theirs rather than the owner's, so the owner has to ask again directly. `turnsOf`: every turn of the request `work` is
 * a turn of, itself included. */
export function heardFromTeammates(id: string, deps: {
  node(id: string): HandedWork | undefined;
  children(id: string): readonly HandedWork[];
  turnsOf(id: string, threadId: string | undefined): Iterable<string>;
}): boolean {
  const seen = new Set<string>();
  for (let at: string | undefined = id, from: string | undefined; at !== undefined && !seen.has(at);) {
    seen.add(at);
    const work = deps.node(at);
    for (const turn of new Set([at, ...deps.turnsOf(at, work?.threadId)])) {
      if (deps.children(turn).some((child) => child.id !== from && !silent(child))) return true;
    }
    from = at;
    at = work?.parentId;
  }
  return false;
}

/** Both checks for one turn, from the server's own records. */
export function createOwnerRequests(deps: {
  own(): OwnServer;
  request(threadId: string): OwnerRequestFacts["request"];
  messages(threadId: string): readonly Message[];
  ownWindow(threadId: string, line: Message | undefined): boolean;
  actingFor(threadId: string, generation: string): string | null;
  sessions: OwnerRequestFacts["sessions"];
  /** The hand-off a turn does, or the turn itself. */
  workOf(generation: string): string;
  node(id: string): HandedWork | undefined;
  children(id: string): readonly HandedWork[];
}) {
  return ({ threadId, generation }: { threadId: string; generation: string }) => ({
    ownerRequest(): string | null {
      const request = deps.request(threadId);
      const line = request?.messageId ? deps.messages(threadId).find((message) => message.id === request.messageId) : undefined;
      return ownerRequestId({ own: deps.own(), generation, request, line, ownWindow: deps.ownWindow(threadId, line), actingFor: deps.actingFor(threadId, generation), sessions: deps.sessions });
    },
    heardFromTeammates: (): boolean => heardFromTeammates(deps.workOf(generation), {
      node: deps.node, children: deps.children,
      turnsOf: (id, workThread) => { const turns = deps.request(workThread ?? threadId)?.generations; return turns?.has(id) ? turns : []; },
    }),
  });
}
