// The pure part of an item's files (views/attachments.js): sizes as text, which actions a row offers, when
// "Add file" shows, file name checks, a row's state after Open or Save as, and the messages after adding
// files. No DOM, no Tauri (test/attachments-model.test.mjs).

import { formatNumber, t, tn } from "../i18n.js";

const KB = 1024;
const MB = 1024 * 1024;
const GB = 1024 * 1024 * 1024;

/** The limits Rust keeps (attachments_usage answers the real ones): 10 MB a file, 50 files an item, a note past 1 GB a vault. */
export const LIMITS = { maxFileBytes: 10 * MB, maxItemFiles: 50, warningBytes: GB };

/** Limits from an `attachments_usage` answer, the defaults for anything it leaves out. */
export function limitsOf(usage) {
  const u = usage || {};
  const n = (v, d) => (Number.isFinite(Number(v)) && Number(v) > 0 ? Number(v) : d);
  return {
    maxFileBytes: n(u.max_file_bytes, LIMITS.maxFileBytes),
    maxItemFiles: n(u.max_item_files, LIMITS.maxItemFiles),
    warningBytes: n(u.warning_bytes, LIMITS.warningBytes),
  };
}

/** "512 bytes", "12 KB", "2.4 MB", "1.2 GB". */
export function sizeText(bytes) {
  const n = Math.max(0, Number(bytes) || 0);
  const one = { minimumFractionDigits: 0, maximumFractionDigits: 1 };
  if (n < KB) return tn("attachments.size_bytes", n);
  if (n < MB) return t("common.size_kb", { size: formatNumber(Math.max(1, Math.round(n / KB))) });
  if (n < GB) return t("common.size_mb", { size: formatNumber(Math.round((n / MB) * 10) / 10, one) });
  return t("common.size_gb", { size: formatNumber(Math.round((n / GB) * 10) / 10, one) });
}

/**
 * What a row offers. `caps` from teams-model `itemCaps`: an item the user can edit gets everything; a
 * read-only one Open and Save as; a fill-only member nothing (Rust sends them no files anyway).
 */
export function rowActions(caps, { locked = false } = {}) {
  if (!caps || caps.fillOnly || locked) return [];
  if (!caps.edit) return ["open", "save_as"];
  return ["open", "save_as", "rename", "remove", "send"];
}

/** Whether the files section shows at all: never for a fill-only member. */
export function sectionShown(item, caps, { editor = false } = {}) {
  if (!item || !caps || caps.fillOnly) return false;
  if (editor) return caps.edit;
  const count = attachmentCount(item);
  return count > 0 || (caps.edit && !item.locked);
}

/** The number of files an item has: the list when it is there, else `attachment_count` (a soft-locked item). */
export function attachmentCount(item) {
  if (!item) return 0;
  if (Array.isArray(item.attachments) && item.attachments.length) return item.attachments.length;
  return Math.max(0, Number(item.attachment_count) || 0);
}

/**
 * "Add file": `{ show, disabled, hint }`. Only for an item the user can edit, unlocked; in the editor only
 * once the item is saved (`hint` "save_first" then). At the file limit the button stays, disabled ("full").
 */
export function addState({ caps, locked = false, saved = true, count = 0, maxItemFiles = LIMITS.maxItemFiles } = {}) {
  if (!caps || !caps.edit || caps.fillOnly || locked) return { show: false, disabled: true, hint: null };
  if (!saved) return { show: false, disabled: true, hint: "save_first" };
  if (count >= maxItemFiles) return { show: true, disabled: true, hint: "full" };
  return { show: true, disabled: false, hint: null };
}

const BAD_NAME = /[\\/:*?"<>|\u0000-\u001f\u007f]/;
const RESERVED = /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$/i;
export const NAME_MAX = 255;

/**
 * A new file name: `{ ok: true, name }` (trimmed) or `{ ok: false, error }` with the text to show. Names
 * that Windows can't save (characters, reserved names, a trailing dot) are refused here, so Save as works.
 */
export function checkName(name, { others = [] } = {}) {
  const value = String(name || "").trim();
  if (!value) return { ok: false, error: t("attachments.name_empty") };
  if (value.length > NAME_MAX) return { ok: false, error: t("attachments.name_too_long", { max: formatNumber(NAME_MAX) }) };
  if (BAD_NAME.test(value) || RESERVED.test(value) || /[. ]$/.test(value) || value === "." || value === "..") {
    return { ok: false, error: t("attachments.name_invalid") };
  }
  const lower = value.toLocaleLowerCase();
  if (others.some((o) => String(o || "").toLocaleLowerCase() === lower)) return { ok: false, error: t("attachments.name_taken") };
  return { ok: true, name: value };
}

/** The part of a name to select when renaming: the name without its extension ("report" of "report.pdf"). */
export function stemRange(name) {
  const value = String(name || "");
  const dot = value.lastIndexOf(".");
  return dot > 0 ? [0, dot] : [0, value.length];
}

/** A row's state after Open or Save as answered `r`: "unavailable" for `{ not_available }`, else "ready". */
export function resultState(r) {
  return r && r.not_available ? "unavailable" : "ready";
}

/** The icon for a file: a picture or a document. */
export function fileIcon(attachment) {
  const mime = String((attachment && attachment.mime) || "");
  const name = String((attachment && attachment.name) || "").toLowerCase();
  if (mime.startsWith("image/") || /\.(png|jpe?g|gif|webp|bmp|heic|svg)$/.test(name)) return "image";
  return "fileText";
}

/** The line under a file's name: its size and when it was added. `date` formats a time in ms. */
export function rowSubtitle(attachment, date = null) {
  const parts = [sizeText(attachment && attachment.size)];
  const at = attachment && Number(attachment.created_at);
  if (date && at > 0) parts.push(t("attachments.added_on", { date: date(at) }));
  return parts.join(" · ");
}

const NAMES_SHOWN = 3;
const nameList = (names) => {
  const list = (names || []).map(String);
  const shown = list.slice(0, NAMES_SHOWN).join(", ");
  return list.length > NAMES_SHOWN ? tn("attachments.names_more", list.length - NAMES_SHOWN, { names: shown }) : shown;
};

/**
 * What to tell the user after `attachment_add` answered `r`: `[{ kind: "" | "error", text }]`, the added
 * count first. Files over the size or count limit and files that couldn't be read each get a line.
 */
export function addMessages(r, limits = LIMITS) {
  if (!r) return [];
  const out = [];
  const added = Number(r.added) || 0;
  if (added) out.push({ kind: "", text: tn("attachments.added", added) });
  const tooLarge = r.too_large || [];
  if (tooLarge.length) {
    out.push({ kind: "error", text: tn("attachments.too_large", tooLarge.length, { names: nameList(tooLarge), max: sizeText(limits.maxFileBytes) }) });
  }
  const tooMany = r.too_many || [];
  if (tooMany.length) {
    out.push({ kind: "error", text: tn("attachments.too_many", tooMany.length, { names: nameList(tooMany), max: formatNumber(limits.maxItemFiles) }) });
  }
  const failed = r.failed || [];
  if (failed.length) out.push({ kind: "error", text: tn("attachments.add_failed", failed.length, { names: nameList(failed) }) });
  return out;
}

/** Whether the "files take more than 1 GB" note shows for a usage answer. */
export function overWarning(usage) {
  if (!usage) return false;
  if (typeof usage.over_warning === "boolean") return usage.over_warning;
  const { warningBytes } = limitsOf(usage);
  return Number(usage.bytes) > warningBytes;
}

/** The files of an answer (`{ attachments }`), or `fallback` when it has none. */
export function listOf(r, fallback = []) {
  return r && Array.isArray(r.attachments) ? r.attachments : fallback;
}
