// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// An older copy of a shared vault: every warning that applies, nothing claimed that Core doesn't know, and nobody
// decided about beforehand. Demo data.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";

import { canConfirm, hasOldCopy, itemsMayBeChanged, managerUnknown, mustCompare, oldCopyFacts, oldCopyMember, oldCopyWarnings, removedOnes, toDecide } from "../views/old-copy-model.js";
import { friendlyError, withoutStop } from "../errors.js";
import { syncToast } from "../views/sync-model.js";
import { attentionCount, linkedState, namedChange, noticeLines } from "../views/teams-model.js";

const TEXTS = /^(oldcopy\.|teams\.(key_due_|sync_waiting$|error_members_manager_only$|notice_(own_key_undone|kept_file|not_removed)$))/;

const copy = (more = {}) => ({
  signed_by: "acc_ben", signer_status: "pinned", accepted_before: true, key_replaced_since: false, lists_behind: 2, written_at: 1764752400000,
  members: [{ account: "acc_me", role: "manage", you: true }, { account: "acc_ben", role: "manage" }, { account: "acc_dan", role: "view" }], ...more,
});

test("the row shows only with a backend that can open the copy", () => {
  const v = { name: "Ops", old_copy: true, error: { code: "rollback" } };
  assert.equal(hasOldCopy(v), true);
  assert.equal(hasOldCopy({ ...v, old_copy: undefined }), false);
  assert.equal(hasOldCopy({ ...v, error: { code: "untrusted" } }), false);
  assert.equal(hasOldCopy({ ...v, error: null }), false);
  assert.equal(attentionCount({ visible: true, vaults: [v] }), 1);
});

test("what isn't known is said as not known, and counts as the worse case", () => {
  assert.match(oldCopyFacts(copy())[0], /^2 changes older than what this PC knows$/);
  assert.match(oldCopyFacts(copy())[1], /says the file\. Nobody confirms that date\.$/);
  assert.deepEqual(oldCopyFacts({}), ["This PC can't tell how much older it is"]);
  const warnings = (more) => oldCopyWarnings(copy(more), "Ben").map((w) => `${w.cls}: ${w.text}`);
  assert.deepEqual(warnings(), []);
  assert.match(warnings({ key_replaced_since: true })[0], /^warn: The vault has got a new key since .* Somebody who left .* could have changed items/);
  assert.match(warnings({ accepted_before: false })[0], /^error: None of your devices .* fingerprint of Ben/);
  assert.match(warnings({ signer_status: "changed" })[0], /^error: Warning: these aren't the keys you compared with Ben/);
  assert.equal(warnings({ accepted_before: undefined, key_replaced_since: undefined }).length, 2);
  assert.equal(mustCompare(copy()), false);
  for (const more of [{ accepted_before: false }, { signer_status: "changed" }, { signer_status: "not_verified" }, { signer_status: null }]) assert.equal(mustCompare(copy(more)), true);
});

test("a new key is offered only to somebody who may manage the vault", () => {
  const of = (can) => [canConfirm(copy({ can_confirm: can })), managerUnknown(copy({ can_confirm: can }))];
  assert.deepEqual(of("yes"), [true, false]);
  assert.deepEqual(of("unknown"), [true, true]);
  for (const no of ["no", undefined, true]) assert.deepEqual(of(no), [false, false]);
});

test("changed items are asked about, except for the file only this device writes", () => {
  assert.equal(itemsMayBeChanged(copy({ key_replaced_since: true })), true);
  assert.equal(itemsMayBeChanged(copy({ key_replaced_since: true, own_file: false })), true);
  assert.equal(itemsMayBeChanged(copy({ key_replaced_since: true, own_file: true })), false);
  assert.equal(itemsMayBeChanged(copy()), false);
  const source = readFileSync(new URL("../views/old-copy.js", import.meta.url), "utf8");
  assert.match(source, /if \(items && !agreed\.checked\) throw/);
  assert.match(source, /itemsMayBeChanged: agreed\.checked/);
  assert.match(source, /"shared_old_copy_open", \{ key: vault\.key \}/, "what was shown is what opens");
});

test("changes that wait for a manager's app are no failure", () => {
  const v = { name: "Ops", open: true, error: { code: "members_manager_only", message: "x" } };
  assert.deepEqual(linkedState(v), { text: "Changes stay on this PC until a manager's app has synced", cls: "" });
  assert.equal(attentionCount({ visible: true, vaults: [v] }), 0);
  const waiting = { vault: "Ops", reason: "Changes stay on this PC until a manager's app has synced" };
  assert.deepEqual(syncToast({ synced: 1, waiting: [waiting] }), { text: "Changes to Ops stay on this PC until a manager's app has synced", kind: "" });
  assert.equal(syncToast({ failed: [{ vault: "Family", reason: "Can't reach the server" }], waiting: [waiting] }).kind, "error");
});

test("every part of a notice about the members list is said, with names", () => {
  const nameOf = (a) => ({ acc_ben: "Ben", acc_dan: "Dan", acc_dan2: "Dana" })[a] || a;
  const lines = (n) => noticeLines({ name: "Ops", ...n }, nameOf).map((l) => `${l.kind}: ${l.text}`);
  assert.deepEqual(lines({}), []);
  assert.deepEqual(lines({ own_key_change_undone: true }), ["own_key_undone: Your key change for Ops was undone, because you no longer manage this vault"]);
  assert.deepEqual(lines({ kept_file: true }), ["kept_file: Some changes made on this PC couldn't be added to Ops. A copy was kept."]);
  assert.deepEqual(lines({ reapplied: ["acc_ben added"], dropped: ["acc_dan2 removed", "acc_dan removed"], not_removed: ["acc_dan"], people: ["acc_ben", "acc_dan", "acc_dan2"] }), [
    "reapplied: Applied again: Ben added",
    "dropped: Not applied: Dana removed",
    "dropped: Not applied: Dan removed",
    "not_removed: Dan still has access to Ops",
  ]);
  assert.match(lines({ key_change_failed: true, no_access: ["acc_ben"] }).join("\n"), /^key_failed: .*\nno_access: .*Ben/s);
  assert.equal(namedChange("a.b removed, aXb stays", ["a.b"], () => "Ann"), "Ann removed, aXb stays");
});

test("an open older copy says it is open to read, on the overview and on its own page", () => {
  const page = readFileSync(new URL("../views/teams.js", import.meta.url), "utf8");
  assert.match(page, /t\(v\.open \? "oldcopy\.open_sub" : "oldcopy\.row_sub"\)/);
  assert.equal(page.match(/this\.oldCopyRow\(/g).length, 2);
});

/** Core refuses a change to the members whose upload can't follow; the reason must reach the person. */
test("why a change to the members didn't happen is always shown, in Core's words", () => {
  const locales = new URL("../../../core/locales/", import.meta.url);
  for (const f of readdirSync(locales).filter((n) => n.endsWith(".json"))) {
    const core = JSON.parse(readFileSync(new URL(f, locales), "utf8"));
    for (const key of ["share.no_upload", "share.members_not_allowed"]) {
      const text = core[key][0].toUpperCase() + core[key].slice(1);
      assert.equal(withoutStop(friendlyError(text)), text, `${f}: ${key}`);
    }
  }
});

test("the button says what opens", () => {
  const en = JSON.parse(readFileSync(new URL("../i18n/en.json", import.meta.url), "utf8"));
  assert.equal(en["oldcopy.view"], "View older copy");
  assert.equal(en["oldcopy.title"], "Older copy of {vault}");
});

test("the texts of these screens say this PC, never this device", () => {
  const en = JSON.parse(readFileSync(new URL("../i18n/en.json", import.meta.url), "utf8"));
  const texts = Object.entries(en).filter(([k]) => TEXTS.test(k));
  assert.deepEqual(texts.filter(([, v]) => /this device/i.test(JSON.stringify(v))), []);
});

test("a new key needs a decision about every member, and none is made for the person", () => {
  assert.deepEqual(toDecide(copy()).map((m) => m.account), ["acc_ben", "acc_dan"]);
  assert.equal(removedOnes(copy(), {}), null);
  assert.equal(removedOnes(copy(), { acc_ben: "keep" }), null);
  assert.equal(removedOnes(copy(), { acc_ben: "keep", acc_dan: "" }), null);
  assert.deepEqual(removedOnes(copy(), { acc_ben: "keep", acc_dan: "remove" }), ["acc_dan"]);
  assert.deepEqual(removedOnes(copy(), { acc_ben: "keep", acc_dan: "keep" }), []);
  const source = readFileSync(new URL("../views/old-copy.js", import.meta.url), "utf8");
  assert.match(source, /const chosen = \{\};/);
  assert.match(source, /selectOf\(\[\["", t\("oldcopy\.choose"\)\].*, "", \{/);
  const dan = oldCopyMember({ account: "acc_dan", name: "Dan", role: "view", pin: "pinned", waiting: true, unusable_key: true });
  assert.deepEqual([dan.marks.map((m) => m.text), dan.waiting], [["Key can't be used"], "Dan has to sign in to Passyble again, and a manager then confirms the new key"]);
});

test("the texts are in every language", () => {
  const dir = new URL("../i18n/", import.meta.url);
  const en = JSON.parse(readFileSync(new URL("en.json", dir), "utf8"));
  const keys = Object.keys(en).filter((k) => TEXTS.test(k));
  assert.ok(keys.length > 30);
  for (const f of readdirSync(dir).filter((n) => /^[a-z]{2}(-[A-Z]{2})?\.json$/.test(n) && n !== "en.json")) {
    const catalog = JSON.parse(readFileSync(new URL(f, dir), "utf8"));
    for (const k of keys) assert.ok(catalog[k] && JSON.stringify(catalog[k]) !== JSON.stringify(en[k]), `${f}: ${k}`);
  }
});
