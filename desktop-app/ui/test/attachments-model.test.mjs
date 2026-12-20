// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// The pure part of an item's files: sizes as text, the actions a row offers per role, when "Add file"
// shows, file name checks, a row's state after Open or Save as, and the messages after adding files.
import assert from "node:assert/strict";
import test from "node:test";

import {
  addMessages,
  addState,
  attachmentCount,
  checkName,
  fileIcon,
  LIMITS,
  limitsOf,
  listOf,
  NAME_MAX,
  overWarning,
  resultState,
  rowActions,
  rowSubtitle,
  sectionShown,
  sizeText,
  stemRange,
} from "../views/attachments-model.js";

const owner = { edit: true, reveal: true, readOnly: false, fillOnly: false };
const viewer = { edit: false, reveal: true, readOnly: true, fillOnly: false };
const filler = { edit: false, reveal: false, readOnly: true, fillOnly: true };

test("sizes: bytes, KB, MB with one decimal, GB", () => {
  assert.equal(sizeText(0), "0 bytes");
  assert.equal(sizeText(1), "1 byte");
  assert.equal(sizeText(512), "512 bytes");
  assert.equal(sizeText(1024), "1 KB");
  assert.equal(sizeText(1500), "1 KB");
  assert.equal(sizeText(200 * 1024), "200 KB");
  assert.equal(sizeText(2.4 * 1024 * 1024), "2.4 MB");
  assert.equal(sizeText(10 * 1024 * 1024), "10 MB");
  assert.equal(sizeText(1.25 * 1024 * 1024 * 1024), "1.3 GB");
  assert.equal(sizeText(undefined), "0 bytes");
  assert.equal(sizeText(-5), "0 bytes");
});

test("limits: Rust's answer, the defaults for what it leaves out", () => {
  assert.deepEqual(limitsOf(null), LIMITS);
  assert.equal(LIMITS.maxFileBytes, 10 * 1024 * 1024);
  assert.equal(LIMITS.maxItemFiles, 50);
  assert.deepEqual(limitsOf({ max_file_bytes: 5, max_item_files: 3, warning_bytes: 9 }), { maxFileBytes: 5, maxItemFiles: 3, warningBytes: 9 });
  assert.equal(limitsOf({ max_item_files: 0 }).maxItemFiles, 50);
});

test("row actions: everything to edit, Open and Save as read-only, nothing fill-only or locked", () => {
  assert.deepEqual(rowActions(owner), ["open", "save_as", "rename", "remove", "send"]);
  assert.deepEqual(rowActions(viewer), ["open", "save_as"]);
  assert.deepEqual(rowActions(filler), []);
  assert.deepEqual(rowActions(owner, { locked: true }), []);
  assert.deepEqual(rowActions(null), []);
});

test("the section: never for fill-only, files or a way to add them otherwise", () => {
  const files = { id: "i", attachments: [{ id: "a" }] };
  const none = { id: "i", attachments: [] };
  assert.equal(sectionShown(files, filler), false);
  assert.equal(sectionShown(files, viewer), true);
  assert.equal(sectionShown(none, viewer), false, "read-only and no files: nothing to show");
  assert.equal(sectionShown(none, owner), true, "Add file");
  assert.equal(sectionShown({ id: "i", locked: true, attachments: [], attachment_count: 2 }, viewer), true, "soft-locked: the count");
  assert.equal(sectionShown({ id: "i", locked: true, attachments: [], attachment_count: 0 }, owner), false);
  assert.equal(sectionShown(null, owner, { editor: true }), false);
  assert.equal(sectionShown({ id: "" }, owner, { editor: true }), true, "the editor says to save first");
});

test("count: the list, else attachment_count", () => {
  assert.equal(attachmentCount({ attachments: [{}, {}] }), 2);
  assert.equal(attachmentCount({ attachments: [], attachment_count: 3 }), 3);
  assert.equal(attachmentCount({}), 0);
  assert.equal(attachmentCount(null), 0);
});

test("Add file: editable and unlocked, saved first, disabled at the limit", () => {
  assert.deepEqual(addState({ caps: owner }), { show: true, disabled: false, hint: null });
  assert.deepEqual(addState({ caps: owner, saved: false }), { show: false, disabled: true, hint: "save_first" });
  assert.deepEqual(addState({ caps: owner, count: 50 }), { show: true, disabled: true, hint: "full" });
  assert.deepEqual(addState({ caps: owner, count: 2, maxItemFiles: 2 }), { show: true, disabled: true, hint: "full" });
  assert.equal(addState({ caps: owner, locked: true }).show, false);
  assert.equal(addState({ caps: viewer }).show, false);
  assert.equal(addState({ caps: filler }).show, false);
  assert.equal(addState({}).show, false);
});

test("names: trimmed; empty, too long, Windows-unsafe and taken names refused", () => {
  assert.deepEqual(checkName("  report.pdf "), { ok: true, name: "report.pdf" });
  assert.equal(checkName("").ok, false);
  assert.equal(checkName("   ").error, "Enter a file name.");
  assert.equal(checkName("x".repeat(NAME_MAX)).ok, true);
  assert.equal(checkName("x".repeat(NAME_MAX + 1)).ok, false);
  for (const bad of ["a/b", "a\\b", "a:b", "a*b", "a?b", 'a"b', "a<b", "a>b", "a|b", "a\u0001b", "name.", "CON", "com1.txt", "..", "."]) {
    assert.equal(checkName(bad).ok, false, bad);
  }
  assert.equal(checkName("Résumé 2026 (final).docx").ok, true);
  assert.equal(checkName("Scan.PDF", { others: ["scan.pdf"] }).ok, false);
  assert.equal(checkName("scan.pdf", { others: ["other.pdf"] }).ok, true);
});

test("rename selects the name without its extension", () => {
  assert.deepEqual(stemRange("report.pdf"), [0, 6]);
  assert.deepEqual(stemRange("archive.tar.gz"), [0, 11]);
  assert.deepEqual(stemRange(".env"), [0, 4]);
  assert.deepEqual(stemRange("README"), [0, 6]);
  assert.deepEqual(stemRange(""), [0, 0]);
});

test("Open and Save as: not available yet, else ready", () => {
  assert.equal(resultState({ not_available: true }), "unavailable");
  assert.equal(resultState({ opened: true }), "ready");
  assert.equal(resultState({ saved: true, name: "a" }), "ready");
  assert.equal(resultState({ cancelled: true }), "ready");
  assert.equal(resultState(null), "ready");
});

test("icons and the line under a name", () => {
  assert.equal(fileIcon({ mime: "image/png", name: "a.png" }), "image");
  assert.equal(fileIcon({ mime: "", name: "Photo.JPG" }), "image");
  assert.equal(fileIcon({ mime: "application/pdf", name: "a.pdf" }), "fileText");
  assert.equal(fileIcon(null), "fileText");
  assert.equal(rowSubtitle({ size: 2048 }), "2 KB");
  assert.equal(rowSubtitle({ size: 2048, created_at: 1000 }, () => "1 Jan 2026"), "2 KB · Added 1 Jan 2026");
  assert.equal(rowSubtitle({ size: 2048, created_at: 0 }, () => "never"), "2 KB");
});

test("after adding: the count added, then too large, too many and unreadable files", () => {
  assert.deepEqual(addMessages(null), []);
  assert.deepEqual(addMessages({ added: 2, attachments: [] }), [{ kind: "", text: "Added 2 files" }]);
  const r = addMessages({ added: 1, too_large: ["big.iso"], too_many: ["a", "b", "c", "d", "e"], failed: ["locked.docx"] });
  assert.equal(r.length, 4);
  assert.equal(r[0].text, "Added 1 file");
  assert.equal(r[1].kind, "error");
  assert.equal(r[1].text, "big.iso is larger than 10 MB and wasn't added.");
  assert.equal(r[2].text, "5 files weren't added because an item can hold 50 files: a, b, c and 2 more");
  assert.equal(r[3].text, "Passyble couldn't read locked.docx.");
  const none = addMessages({ added: 0, too_large: ["x", "y"] }, { maxFileBytes: 5 * 1024 * 1024, maxItemFiles: 50 });
  assert.deepEqual(none, [{ kind: "error", text: "2 files are larger than 5 MB and weren't added: x, y" }]);
});

test("the 1 GB note: Rust's flag, else the bytes against the limit", () => {
  assert.equal(overWarning(null), false);
  assert.equal(overWarning({ over_warning: true, bytes: 1 }), true);
  assert.equal(overWarning({ over_warning: false, bytes: 2 ** 40 }), false);
  assert.equal(overWarning({ bytes: 2 * 1024 ** 3 }), true);
  assert.equal(overWarning({ bytes: 1024, warning_bytes: 1000 }), true);
  assert.equal(overWarning({ bytes: 512 }), false);
});

test("an answer's list, or the one before", () => {
  const before = [{ id: "a" }];
  assert.deepEqual(listOf({ attachments: [{ id: "b" }] }, before), [{ id: "b" }]);
  assert.deepEqual(listOf({ attachments: [] }, before), []);
  assert.equal(listOf(null, before), before);
  assert.equal(listOf({}, before), before);
});
