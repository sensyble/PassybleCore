// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// A shared vault's quantum-resistance line: what it says, whom it names, when "Upgrade now" shows, and the
// confirmation naming who loses access. Demo accounts only.
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import test from "node:test";

import { setCatalog } from "../i18n.js";
import { namesText, newKeyConfirm, quantumLine, riskTexts, upgradeConfirm } from "../views/teams-pq-model.js";

const en = JSON.parse(readFileSync(new URL("../i18n/en.json", import.meta.url), "utf8"));
setCatalog("en", en, en);

test("a quantum-resistant vault says so, and names members still waiting", () => {
  const ok = quantumLine({ quantum_resistant: true, behind: [], can_upgrade: false, can_grant: false, known: true });
  assert.equal(ok.state, "resistant");
  assert.equal(ok.label, "Quantum-resistant");
  assert.equal(ok.upgrade, false);
  const waiting = quantumLine({ quantum_resistant: true, behind: ["acc_victor"], known: true });
  assert.equal(waiting.state, "waiting");
  assert.match(waiting.value, /acc_victor uses an older Passyble/);
  assert.equal(waiting.upgrade, false);
});

test("a member whose key isn't confirmed isn't said to be locked out", () => {
  const one = quantumLine({ quantum_resistant: true, behind: [], unsigned: ["Bob"], known: true });
  assert.equal(one.state, "unsigned");
  assert.equal(one.cls, "warn");
  assert.match(one.value, /^Bob may still be able to open this vault, but their new key isn't confirmed yet\. They should open Passyble once/);
  const two = quantumLine({ quantum_resistant: true, behind: [], unsigned: ["Bob", "Carol"], known: true });
  assert.equal(two.value, "These members may still be able to open this vault, but their new key isn't confirmed yet: Bob, Carol. They should open Passyble once, or they lose access the next time the members change.");
  // Both kinds: each member is in one sentence only.
  const both = quantumLine({ quantum_resistant: true, behind: ["Victor"], unsigned: ["Bob"], known: true });
  assert.equal(both.state, "waiting");
  assert.match(both.value, /^Victor uses an older Passyble and can't open this vault until they update\. Bob may still/);
});

test("the confirmation of a change names who may lose access by it", () => {
  const risks = [
    { vault_id: "v1", vault: "Engineering", members: ["acc_mia", "acc_bob", "acc_dan"], unsigned: ["acc_bob", "acc_dan"] },
    { vault_id: "v2", vault: "Ops", members: ["acc_mia", "acc_bob"], unsigned: ["acc_bob"] },
  ];
  const nameOf = (a) => ({ acc_bob: "Bob", acc_dan: "Dan" })[a];
  assert.deepEqual(riskTexts(risks, nameOf, { touches: (r) => r.members.includes("acc_dan"), leaving: "acc_dan" }), [
    "Bob may lose access to Engineering when its members or their access change, because their new key isn't confirmed yet. Ask them to open Passyble once first.",
  ]);
  assert.equal(riskTexts(risks, nameOf).length, 2);
  // Only the person who is removed anyway: nothing to say.
  assert.deepEqual(riskTexts(risks, nameOf, { touches: (r) => r.vault_id === "v2", leaving: "acc_bob" }), []);
  assert.deepEqual(riskTexts(undefined, nameOf), []);
  // Every dialog that changes who is in a vault shows it.
  const admin = readFileSync(new URL("../views/teams-admin.js", import.meta.url), "utf8");
  assert.equal(admin.match(/riskBanners\(this\.risks/g).length, 6);
  assert.match(admin, /risks: this\.risksOf\(\["everyone"/);
  // "New key" and its "Try again" ask first.
  assert.match(admin, /const risks = this\.risks\(\(r\) => r\.vault_id === id\);/);
  assert.equal(admin.match(/this\.newKey\(/g).length, 2);
  assert.equal(admin.match(/this\.applyAgain\(/g).length, 2);
});

test("the texts about unconfirmed keys and lost access are in every language", () => {
  const dir = new URL("../i18n/", import.meta.url);
  for (const f of readdirSync(dir).filter((n) => /^[a-z]{2}(-[A-Z]{2})?\.json$/.test(n) && n !== "en.json")) {
    const catalog = JSON.parse(readFileSync(new URL(f, dir), "utf8"));
    for (const k of ["teams.pq_unsigned", "teams.pq_member_unsigned", "teams.may_lose_access", "teams.no_access", "teams_rs.notice_lost_access"]) {
      assert.ok(catalog[k], `${f}: ${k}`);
      assert.notDeepEqual(catalog[k], en[k], `${f}: ${k} isn't translated`);
    }
  }
});

test("before the upgrade a manager sees who is behind and may upgrade now", () => {
  const behind = quantumLine({ quantum_resistant: false, behind: ["acc_bob", "acc_carol"], can_upgrade: true, known: true });
  assert.equal(behind.state, "behind");
  assert.equal(behind.label, "Not yet quantum-resistant");
  assert.equal(behind.value, "2 members use an older Passyble: acc_bob, acc_carol. This vault becomes quantum-resistant when they update.");
  assert.equal(behind.upgrade, true);
  // Everyone updated: the next sync upgrades it.
  assert.equal(quantumLine({ quantum_resistant: false, behind: [], can_upgrade: true, known: true }).state, "soon");
  // A member who doesn't manage the vault doesn't see names and can't upgrade.
  const member = quantumLine({ quantum_resistant: false, behind: [], can_upgrade: false, known: false });
  assert.equal(member.state, "classic");
  assert.equal(member.upgrade, false);
  assert.equal(quantumLine(null), null);
});

test("a new vault made with someone on an older Passyble starts classic and names them", () => {
  // shared_vault_info().pq of a vault just made for Bob (updated) and Victor (still on 0.1.4).
  const line = quantumLine({ quantum_resistant: false, behind: ["acc_victor"], can_upgrade: true, can_grant: false, known: true });
  assert.equal(line.state, "behind");
  assert.equal(line.label, "Not yet quantum-resistant");
  assert.equal(line.value, "acc_victor uses an older Passyble. This vault becomes quantum-resistant when they update.");
  assert.equal(line.upgrade, true);
});

test("long lists of names end with a count", () => {
  assert.equal(namesText(["a", "b"]), "a, b");
  assert.equal(namesText(["a", "b", "c", "d", "e"]), "a, b, c and 2 more");
  assert.equal(namesText([]), "");
});

test("the Upgrade now confirmation names everyone who loses access", () => {
  const c = upgradeConfirm("Engineering", { behind: ["acc_bob", "acc_carol", "acc_dan", "acc_erin"] });
  assert.equal(c.title, "Make Engineering quantum-resistant now?");
  assert.match(c.text, /^These 4 members use an older Passyble and lose access/);
  assert.match(c.text, /acc_bob, acc_carol, acc_dan, acc_erin/);
  assert.equal(upgradeConfirm("Ops", { behind: ["acc_bob"] }).text.startsWith("acc_bob uses an older Passyble and loses access"), true);
  assert.equal(upgradeConfirm("Ops", { behind: [] }).text, "Every member can open it after the upgrade.");
});

test("the new key confirmation names everybody it takes out, however many", () => {
  const five = ["Bob", "Carol", "Dan", "Erin", "Frank"];
  const c = newKeyConfirm("Engineering", five);
  assert.equal(c.title, "Make a new key for Engineering?");
  assert.match(c.text[0], /^Bob, Carol, Dan, Erin, Frank lost access and will be taken out of the members list\./);
  assert.equal(c.text.length, 2);
  assert.deepEqual(newKeyConfirm("Ops", []).text, [en["admin.access_rotation_note"]]);
});
