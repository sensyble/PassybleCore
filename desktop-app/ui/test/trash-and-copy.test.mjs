// The trash's search and "Restore" for several, the copy keys, and Undo after a generated password.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { copyFieldFor, trashMatches } from "../views/items-model.js";
import { appKeyCommand, commandKeys } from "../views/app-keys.js";
import { quickAccessKey } from "../views/quickaccess-model.js";

const read = (name) => readFileSync(new URL(name, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const part = (code, from, to) => code.slice(code.indexOf(from), code.indexOf(to, code.indexOf(from)));
const press = (code, key, mods) => ({ code, key, ctrlKey: false, metaKey: false, altKey: false, shiftKey: false, ...mods });

test("the trash finds an item by every word of its title or user name", () => {
  const items = [
    { id: "1", kind: "login", title: "Bank", username: "ana@example.com" },
    { id: "2", kind: "login", title: "Bank", username: "ben@example.com" },
    { id: "3", kind: "note", title: "Alarm codes" },
  ];
  assert.deepEqual(trashMatches(items, "").map((i) => i.id), ["1", "2", "3"]);
  assert.deepEqual(trashMatches(items, " bank BEN ").map((i) => i.id), ["2"]);
  assert.deepEqual(trashMatches(items, "zebra"), []);
});

test("only what is in sight is restored together, in one call", () => {
  const trash = read("../views/trash.js");
  assert.match(part(trash, "\n  render() {", "\n  }\n"), /this\.chosen = new Set\(shown\.filter\(/);
  const restore = part(trash, "  async restoreChosen() {", "\n  }\n");
  assert.equal((restore.match(/invoke\(/g) || []).length, 1);
  assert.match(restore, /invoke\("trash_restore", \{ ids \}\)/);
  assert.match(trash, /"aria-label": t\("trash\.select_item", \{ title \}\)/);
});

test("the copy keys are those of Quick access where it has them", () => {
  for (const mac of [false, true]) {
    const mod = mac ? { metaKey: true } : { ctrlKey: true };
    const user = press("KeyC", "c", mod);
    const code = press("KeyC", "C", { ...mod, shiftKey: true });
    assert.equal(appKeyCommand(user, mac), "copy_username");
    assert.equal(quickAccessKey(user, mac), "username");
    assert.equal(appKeyCommand(code, mac), "copy_code");
    assert.equal(quickAccessKey(code, mac), "code");
    assert.equal(appKeyCommand(press("KeyP", "P", { ...mod, shiftKey: true }), mac), "copy_password");
    assert.equal(commandKeys("copy_password", mac), "Mod+Shift+P");
  }
});

test("a copy key copies what the member may see, else says why not", () => {
  const all = { reveal: true, edit: true };
  const login = { kind: "login", username: "ana", has_password: true, has_totp: true };
  assert.deepEqual(copyFieldFor(login, "username", all), { label: "Username" });
  assert.deepEqual(copyFieldFor(login, "password", all), { label: "Password" });
  assert.ok(copyFieldFor(login, "totp", all).label);
  const fillOnly = { reveal: false, edit: false };
  assert.ok(copyFieldFor(login, "password", fillOnly).why);
  assert.ok(copyFieldFor(login, "totp", fillOnly).why);
  assert.ok(copyFieldFor({ kind: "note", title: "x" }, "username", all).why);
});

test("Ctrl+C stays the page's own while text is selected", () => {
  const key = part(read("../views/vault.js"), "  copyKey(field) {", "\n  }\n");
  assert.match(key, /field === "username" && textSelected\(\)\) return false/);
  assert.match(key, /\.modal-backdrop/);
});

test("a generated password offers the one it replaced", () => {
  const editor = read("../views/editor.js");
  const gen = part(editor, "  async generate({", "\n  }\n");
  assert.ok(gen.indexOf("this.offerOldPassword(this.password.value)") < gen.indexOf("this.password.value = pw"));
  assert.match(part(editor, "  offerOldPassword(old) {", "\n  }\n"), /old === this\.lastGenerated\) return;[\s\S]*this\.password\.value = old;/);
});
