// Several selected items moved or copied together, and a file added to an item that isn't saved yet.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { shareTargetsOfAll } from "../views/teams-model.js";

const read = (name) => readFileSync(new URL(name, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const part = (code, from, to) => {
  assert.ok(code.includes(from), from);
  return code.slice(code.indexOf(from), code.indexOf(to, code.indexOf(from)));
};

const HOME = { id: "home", name: "Personal", home: true, can_edit: true, can_reveal: true };
const ENG = { id: "eng", name: "Engineering", home: false, role: "edit", can_edit: true, can_reveal: true };
const VIEW = { id: "sup", name: "Support", home: false, role: "view", can_edit: false, can_reveal: true };
const FILL = { id: "dep", name: "Deploy", home: false, role: "fill", can_edit: false, can_reveal: false };
const vaults = [HOME, ENG, VIEW, FILL];

test("several items can go where at least one of them can, never past a right", () => {
  const mine = { vault_id: "home", vault: HOME };
  const viewed = { vault_id: "sup", vault: VIEW };
  const fill = { vault_id: "dep", vault: FILL };
  const ids = (items, mode, blocked) => shareTargetsOfAll(items, vaults, mode, blocked).map((v) => v.id);
  assert.deepEqual(ids([mine, viewed], "move"), ["eng"]);
  assert.deepEqual(ids([mine, viewed], "copy"), ["eng", "home"], "first the vault that takes most of them");
  assert.deepEqual(ids([viewed], "copy"), ["home", "eng"]);
  assert.deepEqual(ids([mine, viewed], "copy", ["eng"]), ["home"], "a Team that doesn't allow sharing takes nothing");
  assert.deepEqual(ids([fill], "copy"), []);
  assert.deepEqual(ids([viewed, fill], "move"), []);
});

test("one call for all of them, and one answer that names those that stayed", () => {
  const dialogs = read("../views/teams-dialogs.js");
  assert.match(dialogs, /invoke\("items_share", \{ itemIds: items\.map\(\(i\) => i\.id\), targetVaultId: target, mode: current \}\)/);
  assert.match(part(dialogs, "function shareFailures(", "\n}\n"), /failed\.map\(\(f\) =>\s+h\("li"[^\n]*f\.title[^\n]*f\.reason/);
  const vault = read("../views/vault.js");
  const menu = part(vault, "\n  selectionMenuActions() {", "\n  }\n");
  assert.match(menu, /share\.move_to_vault/);
  assert.match(menu, /share\.copy_to_vault/);
});

test("the command keeps the rules of the single one for every item", () => {
  const rust = read("../../src-tauri/src/teams_vaults.rs");
  for (const name of ["pub async fn item_share(", "pub async fn items_share("]) {
    const body = part(rust, name, "\n}\n");
    assert.match(body, /share_mode\(&app, &agent, &target_vault_id, &mode\)\?/, name);
    assert.match(body, /\.transfer_item\(/, name);
  }
  assert.match(part(rust, "fn share_mode(", "\n}\n"), /share_refusal/);
});

test("a new item is saved first, then its page asks for the file", () => {
  assert.match(read("../views/editor.js"), /onSaveFirst: \(\) => this\.save\(\{ addFile: true \}\)/);
  assert.match(read("../views/editor.js"), /this\.hooks\.onSaved\(saved, \{ addFile \}\)/);
  assert.match(read("../views/vault.js"), /if \(addFile && files && files\.item\.id === saved\.id && files\.canAdd\) files\.add\(\);/);
});
