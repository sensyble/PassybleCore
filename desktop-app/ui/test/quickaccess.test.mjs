// Quick access while Passyble is locked: it lists without an unlock and copies usernames; anything else with an item goes
// through `quick_access_unlock`, which asks to unlock and finishes the action. The window's functions run on stand-ins.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const source = readFileSync(new URL("../quickaccess.js", import.meta.url), "utf8").replace(/\r\n/g, "\n");
const between = (from, to) => {
  const at = source.indexOf(from);
  assert.ok(at >= 0, from);
  return source.slice(at, source.indexOf(to, at) + to.length);
};

function quickAccess(items, answers = {}) {
  const calls = [];
  const said = [];
  const code = ["const COPIED = ", "function unlockFor(", "async function copy(", "function copied(", "function open(item)", "function act("]
    .map((from) => between(from, from.startsWith("const") ? ";\n" : "\n}\n"))
    .join("\n");
  const act = new Function("items", "invoke", "say", "t", "errorText", "isLockedError", "setTimeout", "clearTimeout", `
    let closing = null; const close = () => {};
    ${code}
    return act;`)(
    items,
    async (name, args) => { calls.push([name, args]); if (answers[name]) throw answers[name]; },
    (text, kind) => said.push([text, kind]), (key) => key, String, (e) => e === "The vault is locked", () => 1, () => {});
  return { act, calls, said };
}

const login = { id: "a", kind: "login", username: "me", has_password: true, has_totp: true };

test("locked: a password, a code or opening an item unlocks first, and says nothing yet", async () => {
  const qa = quickAccess([{ ...login, locked: true }, { id: "n", kind: "note", locked: true }]);
  for (const what of ["enter", "code", "open"]) await qa.act(0, what);
  await qa.act(1, "enter");
  assert.deepEqual(qa.calls, [
    ["quick_access_unlock", { id: "a", what: "password" }],
    ["quick_access_unlock", { id: "a", what: "totp" }],
    ["quick_access_unlock", { id: "a", what: "open" }],
    ["quick_access_unlock", { id: "n", what: "open" }],
  ]);
  assert.deepEqual(qa.said, []);
});

test("locked: the username is copied without an unlock", async () => {
  const qa = quickAccess([{ ...login, locked: true }]);
  await qa.act(0, "username");
  assert.deepEqual(qa.calls, [["copy_field", { id: "a", field: "username" }]]);
  assert.deepEqual(qa.said, [["quickaccess.copied_username", "ok"]]);
});

test("locked: nothing to copy is said at once, without an unlock", async () => {
  const qa = quickAccess([{ id: "a", kind: "login", locked: true }]);
  for (const what of ["enter", "username", "code"]) await qa.act(0, what);
  assert.deepEqual(qa.calls, []);
  assert.deepEqual(qa.said.map(([, kind]) => kind), ["error", "error", "error"]);
});

test("unlocked: copies and opens as before", async () => {
  const qa = quickAccess([login]);
  await qa.act(0, "enter");
  await qa.act(0, "open");
  assert.deepEqual(qa.calls, [["copy_field", { id: "a", field: "password" }], ["quick_access_open", { id: "a" }]]);
  assert.deepEqual(qa.said, [["quickaccess.copied_password", "ok"]]);
});

test("locked since the list was read: the copy goes through the unlock", async () => {
  const qa = quickAccess([login], { copy_field: "The vault is locked" });
  await qa.act(0, "enter");
  assert.deepEqual(qa.calls.at(-1), ["quick_access_unlock", { id: "a", what: "password" }]);
  assert.deepEqual(qa.said, []);
});
