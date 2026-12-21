// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// A shared vault's quantum-resistance line: what it says, whom it names, when "Upgrade now" shows, and the
// confirmation naming who loses access. Demo accounts only.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { setCatalog } from "../i18n.js";
import { namesText, quantumLine, upgradeConfirm } from "../views/teams-pq-model.js";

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
