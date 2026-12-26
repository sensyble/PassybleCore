// The pure part of starting Windows Hello by itself: the unlock form (unlock.js) and the locked list (vault.js).

import { linkedForm } from "./account-keys-model.js";

/**
 * How `vault` opens without its password: `"hello"` (Windows Hello asks the user), `"remembered"` (a linked vault's
 * key kept on this PC without Windows Hello: opens at once, asking nothing) or null. Both start by themselves with the
 * same one-time grant. `linked`: its `vault_access`.
 */
export function quickUnlock(vault, linked, status) {
  const v = vault || {};
  const hello = !!(status && status.hello_available);
  if (!v.exists) return null;
  if (linked) {
    const form = linkedForm(linked, hello);
    return form.hello ? "hello" : form.remembered ? "remembered" : null;
  }
  return v.hello_enabled && v.hello_enrolled && v.hello_ready && hello ? "hello" : null;
}

// Vaults whose start by itself failed (their kept key stopped working, not a cancelled Windows Hello). They don't start
// by themselves again until they were opened another way: each try would only fail in front of the user again.
const failedStarts = new Set();

export const autoStartFailed = (vaultId) => failedStarts.has(vaultId);

export function noteFailedStart(vaultId) {
  if (vaultId) failedStarts.add(vaultId);
}

/** `vaultId` is open, however that went: it may start by itself after the next lock. */
export function forgetFailedStart(vaultId) {
  failedStarts.delete(vaultId);
}

/**
 * Whether the locked list may ask the app for its one-time grant after the user opened the window or brought it to
 * the front. `covered`: a dialog or menu is open. An unlock the browser asked for never starts by itself, nor does a
 * vault whose password is due.
 */
export function listMayAskHello({ status, linked = null, covered = false }) {
  if (!status || !status.locked || !status.soft_locked || covered) return false;
  if (status.unlock_requested || status.prefer_password) return false;
  const vault = (status.vaults || []).find((v) => v.active);
  return !!vault && !!quickUnlock(vault, linked, status);
}

/**
 * Whether the unlock form starts Windows Hello, or opens a remembered vault, by itself: "never", "now" (`auto`: the user just asked
 * for a password, a code or an edit), or "if-opened" (only when the user just opened the window,
 * or brought it to the front, per the app's one-time grant `take_auto_hello`: a hidden window, a lock or a resume
 * never start it, so a vault locked with the window in front stays locked until the user comes back to it).
 */
export function autoHelloMode({ auto, ready, active, usePassword, typed }) {
  if (auto === false || !ready || !active || usePassword || typed) return "never";
  if (auto === true) return "now";
  return "if-opened";
}

/**
 * "Forgot your password?": what the person may still have, in the order the dialog asks for it, only ways that exist.
 * A vault that opens with the Passyble password (`account`): `this_pc` (it keeps the account key), `code`, `other_device`
 * (with no key here, another device hands it over), `admin` (enrolled with a Team or Family), then `fresh`. One with its
 * own master password: `code`, `hello` (opens it, no more), `admin` (a Team's), then `none`. The last answer is always last.
 */
export function forgotWays({ account = false, kept = false, admin = false, hello = false } = {}) {
  if (account) return [kept ? "this_pc" : null, "code", kept ? null : "other_device", admin ? "admin" : null, "fresh"].filter(Boolean);
  return ["code", hello ? "hello" : null, admin ? "admin" : null, "none"].filter(Boolean);
}
