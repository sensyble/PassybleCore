// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// An item's page offers Share and a "..." with everything the list's right-click menu does, within the same rights.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { directShareAllowed, itemCaps, shareTargets } from "../views/teams-model.js";

const source = readFileSync(new URL("../views/vault.js", import.meta.url), "utf8").replace(/\r\n/g, "\n");
const method = (name) => {
  const start = source.indexOf(`\n  ${name}(`) + 1;
  assert.ok(start > 0, name);
  return source.slice(start, source.indexOf("\n  }\n", start) + 4);
};
const make = new Function("t", "shareTargets", "itemCaps", "directShareAllowed", "identityName", "isTypedKind", "keyLabel", "commandKeys", "isMac",
  `return { ${method("shareActions")}, ${method("itemMenuActions")} };`);

const home = { id: "v0", name: "Personal", kind: "home", role: "manage", home: true, can_edit: true, can_reveal: true };
const team = { id: "v1", name: "Sales logins", kind: "org", role: "edit", home: false, can_edit: true, can_reveal: true };
const view = (openVaults, teams = { visible: true }) => Object.assign(
  make((key) => key, shareTargets, itemCaps, directShareAllowed, () => "", () => false, (k) => k, () => "Delete", () => false),
  { openVaults, teams, multi: new Set(), selectionMenuActions: () => [["merge", "selection"]] });
const labels = (actions) => actions.map((a) => (a === "sep" ? a : a[1]));
const login = (vault) => ({ id: "i1", kind: "login", title: "Acme", username: "ana", has_password: true, vault_id: vault.id, vault });

test("the page's menu has what the list's menu has, without what the page shows as buttons", () => {
  const v = view([home, team]);
  const item = login(home);
  const list = labels(v.itemMenuActions(item));
  const page = labels(v.itemMenuActions(item, { page: true }));
  assert.deepEqual(page, ["vault.duplicate", "vault.merge_with", "sep", "share.move_to_vault", "share.copy_to_vault", "share.with_person", "sep", "vault.move_to_trash"]);
  for (const label of page) assert.ok(list.includes(label), label);
  v.multi = new Set(["i1", "i2"]);
  assert.deepEqual(labels(v.itemMenuActions(item, { page: true })), page, "items chosen in the list don't change the page's menu");
});

test("Share follows the rights: no targets, no Share; a viewer gets nothing that changes the item", () => {
  assert.deepEqual(labels(view([home], null).shareActions(login(home))), []);
  const viewer = { ...team, role: "fill", can_edit: false, can_reveal: false };
  const item = { ...login(viewer), vault: viewer };
  const v = view([home, viewer]);
  assert.deepEqual(labels(v.shareActions(item)), []);
  assert.deepEqual(labels(v.itemMenuActions(item, { page: true })), []);
  const blocked = view([home, team], { visible: true, password_policy: { blocked_vaults: ["v1"] } });
  assert.ok(!labels(blocked.shareActions(login(home))).includes("share.move_to_vault"));
});

test("the page draws them, again when the open vaults are known, and names both buttons", () => {
  assert.match(method("showDetail"), /this\.pageActions = h\(/);
  assert.match(method("showDetail"), /this\.paintPageActions\(\);/);
  assert.match(source, /async loadTeams\(\) \{[\s\S]*?this\.paintPageActions\(\);\n {2}\}/);
  const paint = method("paintPageActions");
  assert.match(paint, /"aria-label": text \? null : label/);
  assert.match(paint, /"aria-haspopup": "menu"/);
});
