import { describe, expect, it } from "vitest";

import { actBotRefusal, actBotStateLine, type ActBotChannelView } from "./ActBotChannelSettings";

const view = (over: Partial<ActBotChannelView> = {}): ActBotChannelView => ({
  source: "file", managedByEnv: false, settings: { url: "https://actbot.example.com", bot: "b1", maxLevel: 2 },
  running: true, error: null, enrolled: false, agentPrincipalId: null, credentialId: null, codeWaiting: false,
  secretKeyId: null, recent: [], bots: [{ id: "b1", name: "MausBot" }], ...over,
});

describe("ActBot settings", () => {
  it("shows a refusal logged after the code was sent, once the channel dropped the code", () => {
    const refused = view({ recent: [{ at: 50, line: "enrollment refused (HTTP 403)" }, { at: 120, line: "enrollment refused (HTTP 403)" }] });
    expect(actBotRefusal(refused, 100)).toContain("HTTP 403");
    expect(actBotRefusal(refused, 200)).toBeNull(); // only older refusals
    expect(actBotRefusal({ ...refused, codeWaiting: true }, 100)).toBeNull(); // still waiting
    expect(actBotRefusal({ ...refused, enrolled: true }, 100)).toBeNull();
    expect(actBotRefusal(refused, null)).toBeNull(); // nothing sent from this page
  });

  it("names the state from the status alone", () => {
    expect(actBotStateLine(view({ settings: null })).tone).toBeNull();
    expect(actBotStateLine(view({ enrolled: true })).tone).toBe("success");
    expect(actBotStateLine(view({ codeWaiting: true })).tone).toBe("warning");
    expect(actBotStateLine(view({ error: "ActBot origin must be https" })).text).toContain("ActBot origin must be https");
  });
});
