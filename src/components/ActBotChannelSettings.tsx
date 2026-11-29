import { useEffect, useRef, useState } from "react";
import { api } from "@/state/store";
import { t } from "@/lib/i18n";
import { Select } from "./Select";
import { SETTINGS_INPUT, SettingRow, SettingsEmptyRow, SettingsField, SettingsGroup, SettingsRows, StatusDot } from "./SettingsPrimitives";
import { SettingsSkeletonRows } from "./settings/SettingsStates";

/** GET /api/settings/actbot (server/routes/actbot-settings.ts). */
export interface ActBotChannelView {
  source: "env" | "file" | null;
  managedByEnv: boolean;
  settings: { url: string; bot: string; maxLevel: 1 | 2 | 3; vmId?: string } | null;
  running: boolean;
  error: string | null;
  enrolled: boolean;
  agentPrincipalId: string | null;
  credentialId: string | null;
  codeWaiting: boolean;
  secretKeyId: string | null;
  recent: { at: number; line: string }[];
  bots: { id: string; name: string }[];
}

const PATH = "/api/settings/actbot";
const POLL_MS = 2_000, POLL_TIMES = 45;

/** One line for the channel's state, from the status alone. */
export function actBotStateLine(view: ActBotChannelView): { text: string; tone: "success" | "warning" | null } {
  if (!view.settings) return { text: t("settings.actbot.off"), tone: null };
  if (view.error) return { text: t("settings.actbot.notStarted", { error: view.error }), tone: "warning" };
  if (view.enrolled) return { text: t("settings.actbot.connected"), tone: "success" };
  if (view.codeWaiting) return { text: t("settings.actbot.enrolling"), tone: "warning" };
  return { text: t("settings.actbot.needsCode"), tone: "warning" };
}

/** ActBot's answer to the code sent after `sentAfter`, once the channel has dropped it: null while it waits or on success. */
export function actBotRefusal(view: ActBotChannelView | null, sentAfter: number | null): string | null {
  if (!view || sentAfter === null || view.enrolled || view.codeWaiting) return null;
  const refused = view.recent.find((r) => r.at > sentAfter && /^enrollment refused \(HTTP (\d+)\)/.test(r.line));
  if (!refused) return null;
  const status = /HTTP (\d+)/.exec(refused.line)?.[1] ?? "?";
  return t("settings.actbot.refused", { status });
}

/** Settings → ActBot: connect this server's bot to an ActBot organization (docs/actbot-channel.md). Admin only; a
 * server whose environment sets OMB_ACTBOT_* shows the values without a form. The bootstrap code is sent once and
 * never shown again. */
export function ActBotChannelSettings() {
  const [view, setView] = useState<ActBotChannelView | null>(null);
  const [busy, setBusy] = useState<"loading" | "saving" | "removing" | "enrolling" | null>("loading");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [open, setOpen] = useState(false);
  const [url, setUrl] = useState("");
  const [bot, setBot] = useState("");
  const [maxLevel, setMaxLevel] = useState<"1" | "2" | "3">("2");
  const [vmId, setVmId] = useState("");
  const [code, setCode] = useState("");
  const [reenroll, setReenroll] = useState(false);
  const polls = useRef(0);
  /** The channel's newest log time when a code was sent: a refusal logged after it answers that code. */
  const [sentAfter, setSentAfter] = useState<number | null>(null);

  const take = (next: ActBotChannelView) => {
    setView(next);
    setUrl(next.settings?.url ?? "");
    setBot(next.settings?.bot ?? next.bots[0]?.id ?? "");
    setMaxLevel(String(next.settings?.maxLevel ?? 2) as "1" | "2" | "3");
    setVmId(next.settings?.vmId ?? "");
  };

  useEffect(() => {
    const controller = new AbortController();
    void api(PATH, { signal: controller.signal })
      .then((next: ActBotChannelView) => { if (!controller.signal.aborted) take(next); })
      .catch((cause: unknown) => { if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : t("settings.actbot.failed")); })
      .finally(() => { if (!controller.signal.aborted) setBusy(null); });
    return () => controller.abort();
  }, []);

  // While a code waits, follow the enrollment until the channel has answered it.
  const waiting = Boolean(view?.codeWaiting);
  useEffect(() => {
    if (!waiting) { polls.current = 0; return; }
    if (polls.current >= POLL_TIMES) return;
    const timer = setTimeout(() => {
      polls.current++;
      void api(PATH).then((next: ActBotChannelView) => setView(next)).catch(() => {});
    }, POLL_MS);
    return () => clearTimeout(timer);
  }, [waiting, view]);

  const run = async (kind: "saving" | "removing" | "enrolling", init: RequestInit, done: string) => {
    setBusy(kind);
    setError(null);
    setNotice(null);
    try {
      const next: ActBotChannelView = await api(init.method === "POST" ? `${PATH}/enroll` : PATH, init);
      if (kind === "enrolling") { setView(next); setCode(""); setReenroll(false); } else take(next);
      setNotice(done);
      if (kind !== "enrolling") setOpen(false);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : t("settings.actbot.failed"));
    } finally { setBusy(null); }
  };

  const save = () => run("saving", {
    method: "PUT",
    body: JSON.stringify({ url: url.trim(), bot, maxLevel: Number(maxLevel), ...(vmId.trim() ? { vmId: vmId.trim() } : {}) }),
  }, t("settings.actbot.saved"));
  const turnOff = () => run("removing", { method: "DELETE" }, t("settings.actbot.turnedOff"));
  const enroll = () => { setSentAfter(view?.recent.at(-1)?.at ?? 0); return run("enrolling", { method: "POST", body: JSON.stringify({ code: code.trim(), ...(reenroll ? { reenroll: true } : {}) }) }, t("settings.actbot.codeSent")); };

  const state = view ? actBotStateLine(view) : null;
  const botName = view?.settings ? view.bots.find((b) => b.id === view.settings!.bot)?.name ?? view.settings.bot : null;
  const refusal = actBotRefusal(view, sentAfter);
  const shownError = error ?? refusal;
  const message = shownError ? <span role="alert" className="text-danger">{shownError}</span> : notice ? <span role="status">{notice}</span> : undefined;
  const editable = view !== null && !view.managedByEnv;

  return (
    <SettingsGroup label={t("settings.actbot.title")} block="actbot">
      <SettingsRows>
        {busy === "loading" && <SettingsSkeletonRows />}
        {!view && busy !== "loading" && error && <SettingsEmptyRow><span role="alert" className="text-danger">{error}</span></SettingsEmptyRow>}
        {view && state && <>
          <SettingRow title={t("settings.actbot.connection")}
            subtitle={<><StatusDot tone={state.tone} />{state.text}{view.settings && <span className="block break-all">{view.settings.url} · {botName}</span>}</>}
            message={!open ? message : undefined}>
            {editable && (
              <button type="button" className="ui-button" aria-expanded={open} data-actbot-open="" onClick={() => setOpen(!open)}>
                {t(open ? "common.close" : view.settings ? "settings.actbot.change" : "settings.actbot.setUp")}
              </button>
            )}
          </SettingRow>
          {view.managedByEnv && <SettingsEmptyRow>{t("settings.actbot.fromEnv")}</SettingsEmptyRow>}
          {open && editable && (
            <form data-actbot-settings="" onSubmit={(event) => { event.preventDefault(); if (url.trim() && bot && !busy) void save(); }} className="flex flex-col gap-3 px-4 pb-4 pt-3">
              <SettingsField label={t("settings.actbot.url")} hint={t("settings.actbot.urlHint")}>
                <input id="actbot-url" type="url" value={url} disabled={busy !== null} onChange={(e) => setUrl(e.target.value)}
                  placeholder="https://actbot.example.com" autoCapitalize="none" autoCorrect="off" spellCheck={false} className={SETTINGS_INPUT} />
              </SettingsField>
              <SettingsField label={t("settings.actbot.bot")} hint={t("settings.actbot.botHint")}>
                <Select value={bot} disabled={busy !== null} onChange={(e) => setBot(e.target.value)} aria-label={t("settings.actbot.bot")}>
                  {view.bots.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
                </Select>
              </SettingsField>
              <SettingsField label={t("settings.actbot.maxLevel")} hint={t("settings.actbot.maxLevelHint")}>
                <Select value={maxLevel} disabled={busy !== null} onChange={(e) => setMaxLevel(e.target.value as "1" | "2" | "3")} aria-label={t("settings.actbot.maxLevel")}>
                  <option value="1">{t("settings.actbot.level1")}</option>
                  <option value="2">{t("settings.actbot.level2")}</option>
                  <option value="3">{t("settings.actbot.level3")}</option>
                </Select>
              </SettingsField>
              <SettingsField label={t("settings.actbot.vmId")} hint={error ? <span role="alert" className="text-danger">{error}</span> : t("settings.actbot.vmIdHint")}>
                <input id="actbot-vm" type="text" value={vmId} maxLength={80} disabled={busy !== null} onChange={(e) => setVmId(e.target.value)}
                  autoCapitalize="none" autoCorrect="off" spellCheck={false} className={SETTINGS_INPUT} />
              </SettingsField>
              <div className="flex items-center justify-end gap-2" data-settings-form-foot="">
                {view.settings && <button type="button" disabled={busy !== null} onClick={() => void turnOff()} data-danger="" className="settings-quiet mr-auto -ms-1.5 cursor-pointer">{busy === "removing" ? t("settings.actbot.turningOff") : t("settings.actbot.turnOff")}</button>}
                <button type="submit" disabled={!url.trim() || !bot || busy !== null} className="ui-button ui-button-md ui-button-primary rounded-full">
                  {busy === "saving" ? t("settings.actbot.saving") : t("settings.actbot.save")}
                </button>
              </div>
            </form>
          )}
          {view.settings && editable && (!view.enrolled || reenroll || view.codeWaiting) && (
            <form data-actbot-enroll="" onSubmit={(event) => { event.preventDefault(); if (code.trim() && !busy) void enroll(); }} className="flex flex-col gap-2 px-4 pb-4 pt-3">
              <SettingsField label={t("settings.actbot.code")} hint={open ? t("settings.actbot.codeHint") : message ?? t("settings.actbot.codeHint")}>
                <input id="actbot-code" type="password" value={code} disabled={busy !== null} onChange={(e) => setCode(e.target.value)}
                  autoComplete="off" autoCapitalize="none" autoCorrect="off" spellCheck={false} placeholder="abe_…" className={SETTINGS_INPUT} />
              </SettingsField>
              <div className="flex items-center justify-end gap-2" data-settings-form-foot="">
                {reenroll && <button type="button" disabled={busy !== null} onClick={() => { setReenroll(false); setCode(""); }} className="settings-quiet mr-auto -ms-1.5 cursor-pointer">{t("common.cancel")}</button>}
                <button type="submit" disabled={!code.trim() || busy !== null} className="ui-button ui-button-md ui-button-primary rounded-full">
                  {busy === "enrolling" ? t("settings.actbot.enrollingNow") : t("settings.actbot.enroll")}
                </button>
              </div>
            </form>
          )}
          {view.enrolled && <>
            <SettingRow title={t("settings.actbot.agent")} subtitle={<code className="break-all font-mono text-[12px]">{view.agentPrincipalId}</code>}>
              {editable && !reenroll && <button type="button" className="ui-button" onClick={() => setReenroll(true)}>{t("settings.actbot.reenroll")}</button>}
            </SettingRow>
            <SettingRow title={t("settings.actbot.secretKey")}
              subtitle={view.secretKeyId ? <><code className="font-mono text-[12px]">{view.secretKeyId}</code> · {t("settings.actbot.secretKeyHint")}</> : t("settings.actbot.secretKeyPending")}>{null}</SettingRow>
          </>}
          {view.recent.length > 0 && (
            <SettingRow title={t("settings.actbot.recent")}
              subtitle={<span className="flex flex-col">{view.recent.slice(-3).map((r) => <span key={`${r.at}-${r.line}`} className="break-all">{new Date(r.at).toLocaleTimeString()} · {r.line}</span>)}</span>}>{null}</SettingRow>
          )}
        </>}
      </SettingsRows>
    </SettingsGroup>
  );
}
