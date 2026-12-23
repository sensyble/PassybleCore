// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// An older copy of a shared vault: every warning that applies, nothing claimed that Core doesn't know, and nobody
// decided about beforehand. Demo data.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";

import { canConfirm, hasOldCopy, itemsMayBeChanged, managerUnknown, mustCompare, oldCopyFacts, oldCopyMember, oldCopyWarnings, removedOnes, toDecide } from "../views/old-copy-model.js";
import { attentionCount, linkedState, noticeLines, waitingText } from "../views/teams-model.js";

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
});

test("a vault that waits says so calmly, and its members can't be changed", () => {
  const v = { name: "Ops", open: true, old_copy: true, error: { code: "rollback" }, waiting_for: "newer_list" };
  assert.match(waitingText(v), /^Another of your devices has seen a newer members list\. Changes stay on this PC until it arrives\.$/);
  assert.match(waitingText({ ...v, waiting_for: "manager" }), /that this PC refused\. .* until a manager's app has put the members back\.$/);
  assert.deepEqual([null, {}, { waiting_for: null }].map(waitingText), ["", "", ""]);
  assert.deepEqual(linkedState(v), { text: "Changes stay on this PC", cls: "" });
  assert.equal(attentionCount({ visible: true, vaults: [v] }), 0);
  const page = readFileSync(new URL("../views/teams.js", import.meta.url), "utf8");
  assert.match(page, /info\.can_manage && !waits/);
  assert.match(page, /class: "btn danger", type: "button", disabled: !!waits/);
  const admin = readFileSync(new URL("../views/teams-admin.js", import.meta.url), "utf8");
  assert.match(admin, /!v\.waiting_for && v\.access \? rowButton\(t\("admin\.access"\)/);
  assert.equal(admin.match(/v\.access && !v\.waiting_for/g).length, 2);
});

test("a list that doesn't count names who signed it and who was only in it", () => {
  const nameOf = (a) => ({ acc_max: "Max", acc_ed: "Ed", acc_dan: "Dan" })[a] || a;
  const lines = (list) => noticeLines({ name: "Ops", refused: [{ signed_by: "acc_max", kept_ours: true, members_only_there: [], managers_only_there: [], ...list }] }, nameOf);
  const kept = lines({ replaced: true, members_only_there: ["acc_ed"], managers_only_there: ["acc_dan"] });
  assert.deepEqual(kept.map((l) => l.kind), ["refused", "refused_people", "refused_people", "detail", "detail"]);
  assert.equal(kept[0].text, "Max tried to change the members of Ops. The members stay as they were.");
  assert.match(kept[1].text, /a manager can add these people again: Ed$/);
  assert.match(kept[2].text, /a manager can make these people managers again: Dan$/);
  assert.equal(kept[3].text, "This PC refused a members list signed by Max.");
  const gaveUp = lines({ kept_ours: false });
  assert.match(gaveUp[0].text, /^Max changed the members of Ops, but that change doesn't count\./);
  assert.match(gaveUp[1].text, /^This PC had a members list signed by Max\. It gave that list up/);
  for (const ours of [true, false]) {
    const [calm, ...more] = lines({ at_the_same_time: true, kept_ours: ours });
    assert.equal(calm.kind, "refused_calm", "no warning icon");
    assert.equal(more.length, 0, "nothing about a refused list");
    assert.match(calm.text, /at the same time.* Nothing is wrong\.$/);
  }
  assert.deepEqual(noticeLines({ name: "Ops" }, nameOf), []);
});

test("lists of one person that are refused again and again say the way out", () => {
  const nameOf = (a) => ({ acc_max: "Max", acc_ed: "Ed", acc_dan: "Dan" })[a] || a;
  const list = (more = {}) => ({ signed_by: "acc_max", kept_ours: true, members_only_there: ["acc_ed"], ...more });
  const kinds = (refused) => noticeLines({ name: "Ops", refused }, nameOf).map((l) => l.kind);
  assert.deepEqual(kinds([list(), list()]), ["refused", "refused_people", "detail"], "said once");
  const again = noticeLines({ name: "Ops", refused: [list(), list({ members_only_there: ["acc_dan"] }), list({ replaced: true })] }, nameOf);
  assert.deepEqual(again.map((l) => l.kind), ["refused", "refused_people", "refused_again", "detail", "detail"]);
  assert.match(again[1].text, /: Ed, Dan$/);
  assert.match(again[2].text, /^Max has tried this again and again\. .* remove them from Ops\. That also ends their right to upload changes\.$/);
  // Changes at the same time are no attempts, and another person's don't count for this one.
  assert.ok(!kinds([list(), list(), list({ at_the_same_time: true })]).includes("refused_again"));
  assert.ok(!kinds([list(), list(), list({ signed_by: "acc_dan" })]).includes("refused_again"));
});

test("the button says what opens", () => {
  const en = JSON.parse(readFileSync(new URL("../i18n/en.json", import.meta.url), "utf8"));
  assert.equal(en["oldcopy.view"], "View older copy");
  assert.equal(en["oldcopy.title"], "Older copy of {vault}");
});

test("the texts of these screens say this PC, never this device", () => {
  const en = JSON.parse(readFileSync(new URL("../i18n/en.json", import.meta.url), "utf8"));
  const texts = Object.entries(en).filter(([k]) => /^(oldcopy\.|teams\.(key_due|waiting|refused)_)/.test(k));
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
  const keys = Object.keys(en).filter((k) => /^(oldcopy\.|teams\.(key_due|waiting|refused)_)/.test(k));
  assert.ok(keys.length > 30);
  for (const f of readdirSync(dir).filter((n) => /^[a-z]{2}(-[A-Z]{2})?\.json$/.test(n) && n !== "en.json")) {
    const catalog = JSON.parse(readFileSync(new URL(f, dir), "utf8"));
    for (const k of keys) assert.ok(catalog[k] && JSON.stringify(catalog[k]) !== JSON.stringify(en[k]), `${f}: ${k}`);
  }
});
