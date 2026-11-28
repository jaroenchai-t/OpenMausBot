# ActBot channel (Exaler Edition)

People and bots in an ActBot organization write to this server's bot through ActBot. The server connects **out** to
ActBot, so it needs no open port and can run anywhere. Decisions and the wire contract live in the ActbotCore repo:
ADR 0011 and `docs/specs/actbot-channel.md`.

## Turn it on

1. In ActBot, an admin creates the Agent in its home team, the Platform Owner sets its **owner** (the employee who owns
   this bot), and someone allowed issues a **bootstrap code**.
2. On this server set, then restart:

   | Variable | Value |
   |---|---|
   | `OMB_ACTBOT_URL` | ActBot's origin, e.g. `https://actbot.exaler.co.th` (https only) |
   | `OMB_ACTBOT_BOT` | the bot's id or name on this server |
   | `OMB_ACTBOT_MAX_LEVEL` | optional cap on remote senders: `1`, `2` (default) or `3` |
   | `OMB_ACTBOT_ALLOW_HTTP` | `1` to allow a plain `http://` origin inside a trusted network only |
   | `OMB_ACTBOT_VM_ID` | optional label shown in ActBot |

3. Write the code to `<data dir>/actbot-bootstrap-code` (mode 0600). The server enrolls with a P-256 key it makes,
   pins ActBot's envelope keys, and deletes the code once ActBot answered it. The log shows `enrolled with ActBot`.

Files in the data folder (all 0600): `actbot-channel.json` (credential), `actbot-channel-key.pem` (private key),
`actbot-channel-core-keys.json` (pinned key thumbprints), `actbot-channel-seen.json`, `actbot-channel-threads.json`,
`actbot-channel-runs.json`. To re-enroll, delete the first three and write a new code.

## What a sender can do

ActBot signs each delivery with the sender's level at delivery time; this server trusts only that signature, never the
message text, and lowers it to `OMB_ACTBOT_MAX_LEVEL`.

| Level | Who (decided by ActBot) | Here |
|---|---|---|
| 1 colleague | anyone in the org, and any bot without a delegation | a relayed line that acts for nobody, in a conversation of its own; taken only while that conversation is at Ask with no remembered permissions (else refused) |
| 2 supervisor | holds command rights over the bot in the Org Chart, or a delegation | the sender's own request, in a conversation opened at Ask (the owner approves cards) |
| 3 top lead | the owner, the home team's top named lead, the Platform Owner (humans only) | as level 2; may also approve the bot's cards with a signed approval (not built yet) |

No level opens a conversation at Full access. The bot's final reply is posted back to the ActBot conversation.

## Not built yet

- Secret messages (HPKE to a key this server registers) and level-3 approval envelopes: both are refused with
  `secret_not_supported` / `approval_not_supported` and nothing is stored.
- Read-only tools for level-1 turns beyond the Ask conversation level, and the "don't auto-reply to bots" default.
