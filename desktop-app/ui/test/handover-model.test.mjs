// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// What happens to vaults only one member manages when they leave a Team: the texts for each state, that nothing is
// picked or answered for the person, and that a list without a handover claims nothing about who signed it. Demo data.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { activityText, offboardSummary, orgActivity } from "../views/admin-model.js";
import {
  askMember, choiceLine, choiceNote, departureRows, handoverAttention, handoverOf, handsOver, keptAfter, leaveRows, onlyManager,
  outcomeLines, questionTexts, rowText, shownOnLeave, stuckText, toChoose, vaultState,
} from "../views/handover-model.js";
import { attentionCount, linkedErrorText, noticeLines } from "../views/teams-model.js";
import { noAccessText } from "../views/teams-pq-model.js";

const UI = fileURLToPath(new URL("..", import.meta.url));
const en = JSON.parse(readFileSync(join(UI, "i18n", "en.json"), "utf8"));
const source = (name) => readFileSync(join(UI, "views", name), "utf8").replace(/\r\n/g, "\n");

const VAULTS = [{ vault_id: "v1", label: "Sales logins", status: "ready" }, { vault_id: "v2", label: "Legal", status: "retry" }];
const view = (more = {}) => ({ state: "allow", revision: "hcr_1", owner_id: "acc_ana", owner: "Ana", new_owner: false, account_recovery: false, unsent: false, vaults: VAULTS, ...more });
const stays = (list) => list.map((v) => ({ ...v, status: "stays" }));

test("an older backend or service: nothing of it is shown", () => {
  for (const o of [null, {}, { visible: true }, { handover: null }]) {
    assert.deepEqual(handoverOf(o).questions, []);
    assert.equal(handoverAttention(o), 0);
    assert.equal(handsOver(o, "grp_1"), false);
    assert.deepEqual(toChoose(o), []);
  }
  assert.equal(onlyManager(null, "v1", "Sales logins", "Acme"), null);
  assert.equal(attentionCount({ visible: true }), 0);
});

test("the choice's page says what is so, and why something isn't ready", () => {
  const text = (status, more) => vaultState(view(more), { label: "x", status }).text;
  assert.equal(text("ready"), "Ready for Ana");
  assert.equal(text("retry"), "Not ready yet. Passyble tries again on its own.");
  assert.equal(text("compare"), "Not ready. Compare Ana's fingerprint first, or Ana gets nothing.");
  assert.equal(vaultState(view(), { status: "compare" }).compare, true);
  assert.equal(text("owner_update"), "Not ready. Ana needs to update Passyble first.");
  // Whatever a vault's status says: without an "allow" nobody gets it.
  for (const state of ["refuse", "not_chosen"]) {
    for (const status of ["ready", "retry", "stays"]) assert.equal(text(status, { state }), "Stays without a manager");
  }
  assert.equal(choiceNote(view(), "Acme"), null);
  assert.equal(choiceNote(view({ state: "not_chosen" }), "Acme").text, "Not chosen yet. Until you choose, nobody gets these vaults.");
  assert.equal(choiceNote(view({ state: "not_chosen", new_owner: true }), "Acme").text, "Ana is the new owner of Acme. Choose again what happens to your vaults.");
  assert.match(choiceNote(view({ state: "refuse", unsent: true }), "Acme").text, /^Nobody gets these vaults\./);
  assert.equal(choiceLine(view({ state: "refuse" })), "Nobody gets your vaults");
});

test("the banner asks only somebody who has such a vault and hasn't chosen", () => {
  const o = (v) => ({ visible: true, handover: { teams: ["grp_1"], orgs: { grp_1: v } } });
  assert.equal(toChoose(o(view({ state: "not_chosen", vaults: stays(VAULTS) }))).length, 1);
  assert.equal(attentionCount(o(view({ state: "not_chosen", vaults: stays(VAULTS) }))), 1);
  assert.equal(toChoose(o(view({ state: "not_chosen", vaults: [] }))).length, 0);
  assert.equal(toChoose(o(view({ state: "refuse" }))).length, 0);
});

test("the only manager of a vault reads what happens to it", () => {
  const line = (v) => onlyManager(v, "v1", "Sales logins", "Acme");
  assert.equal(line(view({ state: "not_chosen" })), "You are the only manager of Sales logins. Choose what happens to it if you leave Acme.");
  assert.equal(line(view()), "You are the only manager. If you leave Acme, Sales logins goes to Ana.");
  assert.equal(line(view({ state: "refuse", vaults: stays(VAULTS) })), "You are the only manager. If you leave Acme, Sales logins stays without a manager.");
  // Allowed, but Ana can't get it as things are.
  assert.match(line(view({ vaults: [{ ...VAULTS[0], status: "compare" }] })), /stays without a manager/);
  assert.equal(onlyManager(view(), "other", "Other", "Acme"), null);
});

test("leaving tells the backend exactly what was on the screen", () => {
  const rows = leaveRows(view());
  assert.deepEqual(rows.map((r) => rowText(r, "Ana")), ["Sales logins: goes to Ana", "Legal: goes to Ana"]);
  assert.deepEqual(shownOnLeave(view(), rows), { state: "allow", owner_id: "acc_ana", to_owner: ["v1", "v2"], stays: [] });
  // "Leave anyway" is about the ones that couldn't be prepared.
  const kept = leaveRows(view(), ["v2"]);
  assert.equal(rowText(kept[1], "Ana"), "Legal: stays without a manager");
  assert.deepEqual(shownOnLeave(view(), kept).stays, ["v2"]);
  for (const state of ["refuse", "not_chosen"]) assert.ok(leaveRows(view({ state })).every((r) => !r.goes));
  const [row] = leaveRows(view({ vaults: [{ ...VAULTS[0], status: "compare" }] }));
  assert.deepEqual([row.goes, row.why], [false, "Not ready. Compare Ana's fingerprint first, or Ana gets nothing."]);
});

test("a vault left behind that is ready meanwhile is asked about again, and leaving works", () => {
  // The check of `leave` in teams_handover.rs.
  const changed = (now, shown) => now.vaults.some((v) => !shown.to_owner.includes(v.vault_id) && (v.status === "ready" || !shown.stays.includes(v.vault_id)));
  const ready = view({ vaults: VAULTS.map((v) => ({ ...v, status: "ready" })) });
  // "Leave anyway" for Legal, which became ready since.
  let kept = ["v2"];
  assert.equal(changed(ready, shownOnLeave(view(), leaveRows(view(), kept))), true);
  kept = keptAfter(kept, { left: false, view: ready, failed: [] });
  const rows = leaveRows(ready, kept);
  assert.equal(rowText(rows[1], "Ana"), "Legal: goes to Ana");
  assert.equal(changed(ready, shownOnLeave(ready, rows)), false);
  // Another vault that couldn't be prepared: what the person agreed to stands.
  assert.deepEqual(keptAfter(["v2"], { left: false, failed: ["Sales logins"] }), ["v2"]);
  assert.match(source("teams-handover.js"), /view = r\.view;\s+kept = keptAfter\(kept, r\);/);
});

test("removing somebody names who gets what", () => {
  const rows = departureRows({ vaults: ["Sales logins", "Legal"], to_owner: ["Sales logins"], unmanaged: ["Legal"] });
  assert.deepEqual(rows.map((r) => rowText(r, "Ana")), ["Sales logins: goes to Ana", "Legal: stays without a manager"]);
  assert.deepEqual(departureRows(null), []);
  assert.deepEqual(outcomeLines({ owner: "Ana", to_owner: ["Sales logins"], unmanaged: ["Legal"] }), ["Ana gets: Sales logins.", "Without a manager: Legal."]);
  assert.deepEqual(outcomeLines({}), []);
  const s = offboardSummary({ to_owner: ["Sales logins"], unmanaged: [], transfers: [["shv_1", "manage"]] });
  assert.deepEqual([s.toOwner, s.transfers], [["Sales logins"], []]);
  // A Family, or an older service: as before.
  assert.equal(offboardSummary({ transfers: [["shv_1", "manage"]] }).transfers.length, 1);
});

const question = (more = {}) => ({
  kind: "handover", key: "acme/eng", vault_id: "v1", org: "grp_1", id: "h1", label: "Sales logins", person: "Ben", person_pin: "pinned",
  had_copy: true, anchored: true, confirm: "c", members: [], ...more,
});

test("before taking a vault over: every warning that applies, none that doesn't", () => {
  const texts = (more) => questionTexts(question(more), "Acme").warnings.map((w) => w.text);
  assert.deepEqual(texts(), []);
  assert.deepEqual(texts({ person_pin: "not_verified" }), ["You haven't compared fingerprints with Ben. Ask Ben whether they left you this vault."]);
  assert.match(texts({ person_pin: "changed" })[0], /aren't the ones you compared/);
  assert.match(texts({ had_copy: false })[0], /^You weren't in this vault before/);
  assert.match(texts({ anchored: false })[0], /can't check its whole history/);
  // Not said by the backend is not known.
  assert.equal(texts({ anchored: undefined, person_pin: undefined, had_copy: undefined }).length, 3);
});

test("a list without a handover says only that the person signed it and is no longer in it", () => {
  for (const pin of ["pinned", "not_verified", "changed"]) {
    const q = questionTexts(question({ kind: "takeover", id: null, person_pin: pin }), "Acme");
    const all = [q.row, q.title, q.text, q.submit, ...q.warnings.map((w) => w.text)].join(" ");
    assert.match(all, /signed this vault's list of members and is no longer in it/);
    assert.doesNotMatch(all, /left you|left the|handed|gave you|leaves|removed/i);
  }
  assert.equal(questionTexts(question({ kind: "takeover" })).submit, "Open vault");
  // No Team known: no blank in the sentence.
  assert.doesNotMatch(questionTexts(question({ kind: "takeover" })).note, /admin of/);
});

test("everybody not compared is marked, whoever they are", () => {
  const marks = (m) => askMember({ role: "edit", pin: "pinned", new: false, you: false, waiting: false, ...m }).marks.map((x) => x.text);
  assert.deepEqual(marks({}), []);
  assert.deepEqual(marks({ new: true, pin: "not_verified" }), ["New to you", "Not compared"]);
  assert.deepEqual(marks({ pin: "changed" }), ["Different keys than you compared"]);
  assert.deepEqual(marks({ pin: undefined }), ["Not compared"]);
  assert.deepEqual(marks({ you: true, new: true, pin: "not_verified" }), []);
  assert.equal(askMember({ role: "manage", shown_role: "view", you: true }).role, "Can view");
  assert.equal(askMember({ name: "Dan", role: "view", waiting: true }).waiting, "Gets access once Dan's Passyble is up to date");
  // Not locked out, only not confirmed.
  assert.deepEqual(marks({ unsigned_key: true }), ["New key not confirmed"]);
});

test("a handover that can't be used is given up only by the person", () => {
  assert.match(stuckText({ person: "Ben", label: "Legal", give_up: false }), /isn't ready yet/);
  assert.match(stuckText({ person: "Ben", label: "Legal", give_up: true, unreadable: true }), /can't be read anymore/);
  const page = source("teams.js");
  assert.match(page, /s\.give_up\s*\n?\s*\? rowButton\(t\("handover\.give_up"\)/);
  // One place sends it, after a confirmation that opens on Cancel.
  const views = readdirSync(join(UI, "views")).filter((f) => f.endsWith(".js"));
  assert.deepEqual(views.filter((f) => source(f).includes('"handover_dismiss"')), ["teams-handover.js"]);
  const giveUp = source("teams-handover.js").split("export async function giveUpHandover")[1];
  assert.ok(giveUp.indexOf("danger: true") > 0 && giveUp.indexOf("if (!ok) return false") < giveUp.indexOf('"handover_dismiss"'));
});

test("no question is answered by the code, and nothing is preselected", () => {
  const dialog = source("teams-handover.js");
  assert.equal(dialog.split('"handover_accept"').length, 2, "one call");
  assert.match(dialog, /later\.focus\(\)/);
  assert.match(dialog, /let picked = now\.state === "not_chosen" \? null : now\.state/);
  // A changed list is painted again and waits for its own click.
  assert.match(dialog, /if \(r\.question\) \{\s*paint\(r\.question, \{ changed: true \}\);\s*return;/);
});

test("the release secret has no place in the window", () => {
  for (const f of readdirSync(join(UI, "views"))) assert.doesNotMatch(source(f), /release_secret/, f);
});

test("the activity names both ends", () => {
  const events = [
    { event: "org_handover_released", at: 1, actor: "ana@example.com", data: { label: "Sales logins" } },
    { event: "org_vault_unmanaged", at: 2, actor: "", data: { label: "Legal" } },
  ];
  const said = orgActivity({ events }).events;
  assert.deepEqual(said.map((e) => activityText(e)), ["Sales logins was handed to the owner", "Legal was left without a manager"]);
  assert.deepEqual(said.map((e) => e.title), ["Vault handed to the owner", "Vault left without a manager"]);
});

test("members a change left without access are named, in the notice and at the change", () => {
  const nameOf = (a) => ({ acc_carl: "Carl" })[a];
  const text = "Carl can't open Legal now. Ask them to open an up-to-date Passyble once. A manager's Passyble then gives them access on its own.";
  assert.equal(noAccessText("Legal", ["acc_carl"], nameOf), text);
  assert.match(noAccessText("Legal", ["acc_carl", "acc_x"], nameOf), /^Carl, acc_x can't open/);
  const lines = noticeLines({ name: "Legal", rotated_after_leave: true, no_access: ["acc_carl"] }, nameOf);
  assert.deepEqual(lines.map((l) => l.kind), ["rotated", "no_access"]);
  assert.equal(lines[1].text, text);
  // An older backend says nothing about it.
  assert.deepEqual(noticeLines({ name: "Legal", rotated_after_leave: false }), []);
});

test("a key that couldn't be changed: who still has it, as far as known", () => {
  const nameOf = (a) => ({ acc_mal: "Mal" })[a] || a;
  const line = (more) => noticeLines({ name: "Legal", key_change_failed: true, ...more }, nameOf)[0];
  assert.equal(line().kind, "key_failed");
  assert.match(line().text, /^A manager who left Legal still has its key/);
  assert.match(line({ left: "Mallory", left_account: "acc_x" }).text, /^Mallory left Legal but still has its key/);
  assert.match(line({ left: null, left_account: "acc_mal" }).text, /^Mal left Legal/);
  // Never an account id.
  assert.equal(line({ left: null, left_account: "acc_x" }).text, line().text);
});

test("a vault that waits for the person says so, and every text is in every language", () => {
  assert.equal(linkedErrorText({ code: "not_confirmed" }), "Check who has access before you open this vault");
  const keys = Object.keys(en).filter((k) => /^(handover|errors\.handover_|teams\.no_access|teams\.notice_key_failed|admin\.new_key_)/.test(k));
  assert.ok(keys.length > 80);
  for (const f of readdirSync(join(UI, "i18n")).filter((n) => /^[a-z]{2}(-[A-Z]{2})?\.json$/.test(n))) {
    const catalog = JSON.parse(readFileSync(join(UI, "i18n", f), "utf8"));
    for (const k of keys) {
      assert.ok(catalog[k], `${f}: ${k}`);
      if (f !== "en.json") assert.notDeepEqual(catalog[k], en[k], `${f}: ${k} isn't translated`);
    }
  }
});
