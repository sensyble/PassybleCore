// The vault screen's Sync button: the pure part (no DOM, no Tauri).

import { withoutStop } from "../errors.js";
import { t, tn } from "../i18n.js";

// What a shared vault answers while it works as meant: this member only reads it, or its Team's plan has ended.
const NOT_A_FAILURE = new Set(["read_only_member", "subscription_inactive"]);

/**
 * The open shared vaults whose last sync failed, from the Teams and Family overview, as `{ failed, waiting }`, each
 * `[{ id, name, text }]`. The home vault's sync status says nothing about them, so without this a login changed in a
 * shared vault could stay on this PC while everything looks synced. `waiting`: the changes here go up once a
 * manager's app has synced. A vault that isn't open yet has its own notices. `reason(error)` words an error.
 */
export function sharedSync(overview, reason) {
  const failed = [];
  const waiting = [];
  for (const v of (overview && overview.vaults) || []) {
    if (!v || !v.open || !v.error || NOT_A_FAILURE.has(v.error.code)) continue;
    const row = { id: (v.vault && v.vault.id) || v.key, name: v.name };
    if (v.error.code !== "members_manager_only") failed.push({ ...row, text: t("sync.failed_one", { vault: v.name, reason: reason(v.error) }) });
    else if (v.pending) waiting.push({ ...row, text: t("teams.sync_waiting", { vault: v.name }) });
  }
  return { failed, waiting };
}

/** Clicks closer together than this count once (a double click is one sync). */
export const DEBOUNCE_MS = 1500;

/**
 * What the button shows. `available`: some open vault has sync set up (else it offers "Set up
 * sync"); `sync`: the sync status (`running`, `last_error`, `last_sync_ms`, `signed_out`,
 * `sign_in_needed`); `ago(ms)`: "just now", "5 min ago" (lib.js agoText).
 * `waiting`: `filesWaiting`, said in the title, never as a failure. `{ action: "sync" | "setup", busy, warn, title }`.
 */
export function syncButton(available, sync = {}, ago = () => "", waiting = []) {
  const b = syncButtonState(available, sync, ago);
  const files = b.action === "sync" && !b.busy && !b.warn ? waitingCount(waiting) : 0;
  return files ? { ...b, title: `${b.title}\n${tn("sync.files_waiting", files)}` } : b;
}

function syncButtonState(available, sync, ago) {
  if (!available) return { action: "setup", busy: false, warn: false, title: t("local_reminder.set_up_sync") };
  if (sync.running) return { action: "sync", busy: true, warn: false, title: t("settings.syncing") };
  if (sync.last_error) return { action: "sync", busy: false, warn: true, title: t("sync.failed_title", { error: withoutStop(sync.last_error) }) };
  if (sync.last_sync_ms) return { action: "sync", busy: false, warn: false, title: t("sync.synced_title", { ago: ago(sync.last_sync_ms) }) };
  return { action: "sync", busy: false, warn: false, title: t("settings.sync_now") };
}

/** The core's reason, made to follow a colon, as a sentence of its own (with the language's full stop). */
function sentence(text) {
  const s = String(text || "").trim();
  if (!s) return "";
  return s[0].toLocaleUpperCase() + s.slice(1) + (/[.!?。।]$/.test(s) ? "" : t("sync.files_safe").trim().slice(-1));
}

/**
 * Attached files that couldn't go up with their vault, from `status.files_waiting`
 * (`[{ vault_id, count, bytes, reason, message }]`; absent: none): `[{ vaultId, count, title, text }]`: why the
 * files wait and what helps (the core's words), or that they follow. `synced`: the last sync worked, so the items
 * themselves are safe, which `text` says first.
 */
export function filesWaiting(list, synced = false) {
  return (Array.isArray(list) ? list : [])
    .map((w) => ({ w, count: Number(w && w.count) || 0 }))
    .filter(({ count }) => count > 0)
    .map(({ w, count }) => ({
      vaultId: w.vault_id || null,
      count,
      title: tn("sync.files_waiting", count),
      text: [synced ? t("sync.files_safe") : "", sentence(w.message) || t("sync.files_next")].filter(Boolean).join(" "),
    }));
}

/** The entry of `waiting` (`filesWaiting`) for vault `id`; an item says no vault while only one is open. */
export function waitingFor(waiting, id) {
  const list = waiting || [];
  return (id ? list.find((w) => w.vaultId === id) : list.length === 1 ? list[0] : null) || null;
}

/** The files of all vaults together, or 0. */
export function waitingCount(waiting) {
  return (waiting || []).reduce((n, w) => n + w.count, 0);
}

/** Whether a click at `now` starts a sync: not while one runs, nor right after the last click. */
export function acceptClick(lastClick, running, now = Date.now()) {
  return !running && (!lastClick || now - lastClick >= DEBOUNCE_MS);
}

export function syncToast(result) {
  if (!result || result.no_sync) return null;
  const failed = result.failed || [];
  if (failed.length) {
    const f = failed[0];
    return { text: f.vault ? t("sync.failed_one", { vault: f.vault, reason: f.reason }) : f.reason, kind: "error" };
  }
  const [waits] = result.waiting || [];
  if (waits) return { text: t("teams.sync_waiting", { vault: waits.vault }), kind: "" };
  const c = result.changes;
  const changes = c ? (c.added || 0) + (c.updated || 0) + (c.deleted || 0) : 0;
  if (changes) return { text: t("settings.synced_toast", { added: c.added || 0, updated: c.updated || 0, deleted: c.deleted || 0 }), kind: "" };
  return { text: t("sync.done"), kind: "" };
}
