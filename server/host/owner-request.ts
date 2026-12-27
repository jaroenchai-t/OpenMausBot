// Which request of the server's one person a turn works for, read from the harness's records only. Used where a tool acts
// with that person's rights elsewhere (ActBot projects and tasks), so everything unproven is nobody.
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
