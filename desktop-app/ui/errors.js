// Errors as the user reads them, for every window. Rust words its own errors (src-tauri/src/errors.rs)
// and so do the windows; what is left is mapped here. Anything technical (a JavaScript exception, a
// Tauri transport error, raw OS or library text) becomes "This is a problem in Passyble", with the
// detail in the console only. A cancel the person made has no text at all. Whose side a message is on:
// error-sides.js.

import { t } from "./i18n.js";
import { isCancelText, offlineWords } from "./error-sides.js";

/** What a command needing the unlocked vault answers while locked (state.rs `VAULT_LOCKED`). */
export const LOCKED_ERROR = "The vault is locked";

/** `e` is the "vault is locked" answer of a command. */
export function isLockedError(e) {
  const text = typeof e === "string" ? e : e && typeof e.message === "string" ? e.message : "";
  return text.trim() === LOCKED_ERROR;
}

// Text no message for the user has: Tauri's own errors (a command or argument that doesn't
// exist), Rust and JavaScript internals, OS error codes and HRESULTs, library names. (Paths are
// fine: messages name the user's own files.)
const TECHNICAL = [
  /^(invalid args|command \S+ not found|unknown variant|missing field|invalid type|invalid value|expected )/i,
  /\b(os error|errno|hresult|panicked|unwrap|serde\w*|ureq|reqwest|rustls|tauri|webview2?|ipc|dpapi|stack trace)\b/i,
  /\b0x[0-9a-f]{8}\b/i,
  /\b(undefined|null) is not\b|\bis not a function\b|\bcannot read propert/i,
  /`[^`]*`/,
  // A Rust path (std::io), not an IPv6 address ([::1], fe80::1).
  /\b[a-z_]{2,}::[A-Za-z_]{2,}/,
];

/** The text of a rejected command or an error. */
const textOf = (e) => (typeof e === "string" ? e : e && typeof e.message === "string" ? e.message : "").trim();

/** Whether `e` says the person cancelled (Windows Hello, a sign-in in the browser): never told back to them. */
export const isCancelled = (e) => isCancelText(textOf(e));

/** Whether `e` is the text of `key`, in any language and with or without its final stop. For a key without placeholders. */
export const says = (e, key) => withoutStop(textOf(e)) === withoutStop(t(key));

/** Whether `text` looks like a developer's text rather than a sentence for the user. */
export function looksTechnical(text) {
  return TECHNICAL.some((re) => re.test(text));
}

function generic(detail) {
  // For whoever debugs it (devtools in debug builds); the user sees plain words.
  console.warn("Passyble error:", detail);
  return t("errors.generic");
}

const STOP = /[.\u3002\u0964]$/;

/** `text` without its final full stop, to be put inside another sentence or followed by one. */
export function withoutStop(text) {
  const s = offlineWords(String(text || "").trim());
  return /\.\.\.$/.test(s) ? s : s.replace(STOP, "");
}

/**
 * A message as every window shows it: a single sentence has no full stop, two or more end with one.
 * The core's, the server's and the app's own texts come with and without one.
 */
export function asMessage(text) {
  const s = offlineWords(String(text || "").trim());
  const bare = withoutStop(s);
  return /[.?!]["\u201d)\u00bb\u201c]?\s+\S|[\u3002\uff01\uff1f\u0964]["\u201d\u300d\uff09]?\s*\S|\n/.test(bare) ? withStop(s) : bare;
}

/** `s` with the full stop of its script, if nothing ends it. */
function withStop(s) {
  if (/[.?!:\u2026\u3002\uff01\uff1f\u0964]["\u201d)\u00bb\u201c\u300d\uff09]?$/.test(s) || s.includes("\n")) return s;
  return s + (s.includes("\u3002") ? "\u3002" : s.includes("\u0964") ? "\u0964" : ".");
}

/**
 * What `PassError` puts before the core's text, in English in every language: a message that comes with it wasn't
 * worded by errors.rs.
 */
const KINDS = /^(invalid input|network error|not found|conflict|crypto failure|sign-in required): /i;

/** A rejected command (or any error) as plain language, "" for a cancel. Catches what Rust (errors.rs) did not word. */
export function friendlyError(e) {
  // A JavaScript exception (TypeError, a DOMException, ...): a bug, never something to show.
  if (e instanceof Error && e.name !== "Error") return generic(e);
  let text = typeof e === "string" ? e : e && typeof e.message === "string" ? e.message : String(e);
  text = text.trim();
  const lower = text.toLowerCase();
  if (!text || /^(undefined|null|\[object \w+\])$/.test(lower)) return generic(e);
  if (isCancelText(text)) return "";
  // What the agent and `PassError` answer in English in every language: codes and error kinds, not the core's texts.
  if (text === LOCKED_ERROR) return t("errors.vault_locked");
  // What the Passyble password's commands answer for a missing piece (account_keys.rs).
  const accountKeys = {
    secret_key_needed: "account_keys.secret_key_needed",
    account_password_needed: "account_keys.enter_password",
    account_email_needed: "account_keys.email_needed",
    reauth_required: "account_keys.sign_in_again",
  };
  if (accountKeys[text]) return t(accountKeys[text]);
  if (lower === "wrong master password" || lower.startsWith("wrong master password or vault key")) {
    return t("errors.wrong_master_password");
  }
  if (/(dns failed|connection failed|timed out|connection refused)/.test(lower)) {
    const host = /:\/\/([^/\s'")]+)/.exec(text);
    return host ? t("errors.cant_reach_host", { host: host[1] }) : t("errors.cant_reach_server");
  }
  if (/^server certificate changed/.test(lower)) {
    return t("errors.certificate_changed_short");
  }
  text = text.replace(KINDS, "");
  // Server two-factor codes, should one get here unworded (errors.rs words them).
  if (/^(invalid input: )?2fa_required/.test(lower)) return t("errors.two_factor_required");
  if (/^(invalid input: )?2fa_invalid/.test(lower)) return t("errors.two_factor_invalid");
  if (looksTechnical(text)) return generic(text);
  if (!text) return generic(e);
  // A host at the start stays as it is typed: "nas.home has a problem".
  return asMessage(/^[^\s.:]+[.:]\S/.test(text) ? text : text.charAt(0).toUpperCase() + text.slice(1));
}
