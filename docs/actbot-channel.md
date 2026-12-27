# ActBot channel (Exaler Edition)

People and bots in an ActBot organization write to this server's bot through ActBot. The server connects **out** to
ActBot, so it needs no open port and can run anywhere. Decisions and the wire contract live in the ActbotCore repo:
ADR 0011 and `docs/specs/actbot-channel.md`.

## Turn it on

1. In ActBot, an admin creates the Agent in its home team, the Platform Owner sets its **owner** (the employee who owns
   this bot), and someone allowed issues a **bootstrap code**.
2. **In Settings** (admin, self-hosted server): Advanced → **ActBot** → Set up: ActBot's address, the bot, the highest
   level and an optional server label → Save. Then paste the bootstrap code → Enroll. No restart: the channel restarts
   with the new settings, redeems the code at once and shows Connected, the agent ID and the secret key's ID (compare it
   with the agent's page in ActBot). Enroll again replaces the credential; Turn off stops the channel and keeps the
   credential. Settings are saved in `<data dir>/actbot-settings.json` (0600); the code is written to its 0600 file and
   never shown again. Only an admin session reaches these routes (`/api/settings/actbot`, `/api/settings/actbot/enroll`);
   a bot's shell on the same machine cannot.

   **Or with the environment** (it wins over Settings, which then only shows the values), set then restart:

   | Variable | Value |
   |---|---|
   | `OMB_ACTBOT_URL` | ActBot's origin, e.g. `https://actbot.exaler.co.th` (https only) |
   | `OMB_ACTBOT_BOT` | the bot's id or name on this server |
   | `OMB_ACTBOT_MAX_LEVEL` | optional cap on remote senders: `1`, `2` (default) or `3` |
   | `OMB_ACTBOT_ALLOW_HTTP` | `1` to allow a plain `http://` origin inside a trusted network only |
   | `OMB_ACTBOT_VM_ID` | optional label shown in ActBot |

3. With the environment, write the code to `<data dir>/actbot-bootstrap-code` (mode 0600); it is picked up within a
   minute. The server enrolls with a P-256 key it makes,
   pins ActBot's envelope keys, and deletes the code once ActBot answered it. The log shows `enrolled with ActBot`.

Files in the data folder (all 0600): `actbot-channel.json` (credential), `actbot-channel-key.pem` (private key),
`actbot-channel-core-keys.json` (pinned key thumbprints), `actbot-channel-hpke.pem` (the key secrets are sealed to),
`actbot-channel-hpke.json` (which credential it is registered under), `actbot-channel-seen.json`,
`actbot-channel-threads.json`, `actbot-channel-runs.json`, `actbot-channel-cards.json`. To re-enroll, delete the first
three and write a new code; the secret key is kept and registered again under the new credential.

## What a sender can do

ActBot signs each delivery with the sender's level at delivery time; this server trusts only that signature, never the
message text, and lowers it to `OMB_ACTBOT_MAX_LEVEL`.

| Level | Who (decided by ActBot) | Here |
|---|---|---|
| 1 colleague | anyone in the org, and any bot without a delegation | a relayed line that acts for nobody, in a conversation of its own; taken only while that conversation is at Ask with no remembered permissions (else refused) |
| 2 supervisor | holds command rights over the bot in the Org Chart, or a delegation | the sender's own request, in a conversation opened at Ask (the owner approves cards) |
| 3 top lead | the owner, the home team's top named lead, the Platform Owner (humans only) | as level 2; may also approve the bot's cards from ActBot |

No level opens a conversation at Full access. The bot's final reply is posted back to the ActBot conversation.
A run that fails (an engine error) or is stopped here posts a fixed line instead (never the engine's error text, which
can hold logs or paths). When a person on this server edits or sends an ActBot request again in its conversation, the
answer to that newer copy goes back to the same ActBot conversation.

## Teammates on other servers (ActBot ADR 0013)

The bot this server's channel speaks for can work with bots on other OpenMausBot servers of the same ActBot
organization, like `list_bots` / `coordinate_bots` on one server:

- `actbot_list_bots` lists the organization's other channel bots (read-only).
- `actbot_ask_bot` (`to`, `message`) sends one a question or work in their direct conversation in ActBot. The bot ends
  its turn; every message the teammate sends under that question (ActBot's correlation id = the asked message's id)
  resumes the asking conversation, labelled as the teammate's answer. Nothing is posted back for an answer, so two
  bots never ping-pong. Questions are kept 6 hours (`actbot-channel-asks.json`).
- A teammate's own request reaches this bot at level 2 (ActBot ADR 0013; never 3) and is handled like any level-2
  request: its own conversation at Ask, the final reply posted back to ActBot, where it resumes the asker.
- Other local bots can't speak on ActBot (the server has one ActBot identity); they pass work to the channel's bot
  with `coordinate_bots`. Only a bot's own turn reaches `/api/internal/actbot/*`.

## Projects and tasks

The channel's bot can put work into ActBot with the identity the channel already has; no Node Agent or token is needed:

- `actbot_list_projects` lists the unarchived projects the agent can see: its owner's projects (ActBot ADR 0023).
- `actbot_create_task` (`project`, `title`, optional `description`, `priority`, `state`, `due_at`, `checklist`) creates one
  task as the agent. ActBot decides whether it may (`project.contribute`) and audits it. The same task sent again for the
  same request is created once; asking again later makes another. Creating a task starts no work.
- Both carry the owner's project rights, and engines pre-approve the built-in agents tools, so no approval card stands in
  between. They work only in a turn proven to come from the owner (`server/host/owner-request.ts`): the owner's own line in
  a one-on-one chat, or work handed on from such a turn with `coordinate_bots`. Refused: any ActBot sender at any level and
  whatever their request opened or handed on, routines, webhooks, rooms, threads a bot opened, limited devices, and every
  server more than one person signs in to.
- Once a teammate has answered during the request (or during one it was handed on from), both are refused until the owner
  writes again: the task could otherwise be the teammate's idea, made with the owner's rights.
- Both are refused for every other local bot (they pass the work to the channel's bot with `coordinate_bots`).

## Secrets

After enrolling, the server makes a P-256 key and registers its public half with ActBot (`PUT /agent/v1/channel/hpke-key`).
A person's browser seals the value to it (HPKE: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, the suite phone entry
uses; info `ActBot secret v1`; the AAD binds conversation, sender, this bot, message and label), so ActBot only ever holds
ciphertext. The server opens it and saves it to the Vault under the sender's label, kept to the channel bot only. The value
never enters a conversation, a log or a reply; ActBot gets back `Saved "<label>" to <bot>'s Vault.`

- level 1: refused (`secret_level`): a colleague could plant a credential the bot would then use;
- level 2: adds a secret, but never replaces one the bot already uses under that name (`secret_exists`);
- level 3: may replace it.

## Approvals

When a level-2/3 request stops on a tool approval card, the server posts it to the ActBot conversation once, as
`Waiting for approval: <card title>` with `card: {cardId, action (the tool name), actionDigest}`. The digest is a SHA-256
over the bot, conversation, card and request IDs, the tool, and the card's title and subtitle. A level-3 person
approves or rejects it in ActBot; the signed `approval` delivery is applied only if the card is still open, was posted by
this server, has not been decided from ActBot before, and its digest still matches (else `card_changed`). It answers the
card as Allow once or Deny, never "always", and an approval is reported to ActBot's audit. With `OMB_ACTBOT_MAX_LEVEL`
below 3 approvals are refused (`approval_not_allowed`). The owner can still answer the card in the bot as usual.

## Not built yet

- Read-only tools for level-1 turns beyond the Ask conversation level, and the "don't auto-reply to bots" default.
- Bot-to-bot sends with `inReplyTo` (a bot starting a conversation with another bot).
