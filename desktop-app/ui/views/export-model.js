// The pure part of Export (views/export.js): which formats there are, what each needs (a password for the
// file, or the master password and "I understand" for a plain one), and what to say once Rust wrote the
// file. No DOM, no Tauri (test/export-model.test.mjs).

import { t, tn } from "../i18n.js";

/** The formats in the order shown: `[key, label, text]`. `protect`: the export with files has a password. */
export function exportFormats(protect = true) {
  return [
    ["encrypted", t("export.encrypted"), t("export.encrypted_text")],
    ["archive", t(protect ? "export.archive" : "export.archive_plain"), t("export.archive_text")],
    ["json", t("export.json"), t("export.json_text")],
    ["csv", t("export.csv"), t("export.csv_text")],
    ["cxf", t("export.cxf"), t("export.cxf_text")],
  ];
}

/**
 * What the form asks for: "encrypted" (a password for the file) or "plain" (the master password and "I
 * understand"). An export with files is encrypted while `protect` is on (the default), plain without it.
 */
export function exportNeeds(format, protect = true) {
  if (format === "encrypted") return "encrypted";
  if (format === "archive") return protect ? "encrypted" : "plain";
  return "plain";
}

const count = (v) => (Array.isArray(v) ? v.length : Math.max(0, Number(v) || 0));

/**
 * The messages after `export_vault` answered `r` for `format`: `[{ kind: "" | "warn", text }]`. The
 * items written first; then the files in an export with files, files left out (not on this PC), entries
 * a Credential Exchange file left out, and the reminder to delete a plain export.
 */
export function exportMessages(format, r) {
  if (!r) return [];
  const items = count(r.items);
  const out = [{ kind: "", text: tn("export.done", items, { path: r.path || "" }) }];
  if (format === "archive") {
    const files = count(r.files);
    if (files) out.push({ kind: "", text: tn("export.files_included", files) });
    const missing = count(r.missing);
    if (missing) out.push({ kind: "warn", text: tn("export.files_missing", missing) });
  }
  if (format === "cxf") {
    const skipped = count(r.skipped);
    if (skipped) out.push({ kind: "warn", text: tn("export.cxf_skipped", skipped) });
  }
  if (!r.encrypted) out.push({ kind: "", text: t("export.delete_reminder") });
  return out;
}
