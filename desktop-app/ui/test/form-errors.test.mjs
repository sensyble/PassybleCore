// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// What went wrong is in sight: errors stand in the bar with the buttons, go once a field is edited, and copy messages
// don't pile up.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const lib = read("../lib.js");
const css = read("../styles.css");
const fn = (name) => {
  const start = lib.search(new RegExp(`^export function ${name}\\(`, "m"));
  assert.ok(start >= 0, name);
  return lib.slice(start, lib.indexOf("\n}\n", start) + 3).replace(/^export /, "");
};

test("no dialog puts its error above the action bar, which would cover it", () => {
  for (const file of readdirSync(new URL("../views/", import.meta.url)).filter((f) => f.endsWith(".js"))) {
    assert.doesNotMatch(read(`../views/${file}`), /\n\s+(this\.)?error,\n\s+h\("div", \{ class: "row( modal-actions)?" \}/, file);
  }
  assert.match(css, /\.row > \.error-text \{ flex: 1 0 100%/);
  assert.match(css, /\.modal \{[^}]*scroll-padding: 24px 0 128px/);
});

test("a refused field is marked, focused and brought back into sight once the error stands there", () => {
  const frames = [];
  const { invalid } = new Function("requestAnimationFrame", `${fn("markInvalid")}\n${fn("invalid")}\nreturn { invalid };`)((f) => frames.push(f));
  const did = [];
  const input = { setAttribute: (k, v) => did.push(`${k}=${v}`), removeAttribute() {}, addEventListener() {}, focus: () => did.push("focus"), scrollIntoView: (o) => did.push(`scroll ${o.block}`) };
  const e = invalid(input, "Too short");
  assert.ok(e instanceof Error);
  assert.equal(e.message, "Too short");
  for (const f of frames) f();
  assert.deepEqual(did, ["aria-invalid=true", "focus", "scroll nearest"]);
});

test("editing a field clears the last error", () => {
  const clearErrorOnEdit = new Function(`${fn("clearErrorOnEdit")}\nreturn clearErrorOnEdit;`)();
  const lines = [{ textContent: "a" }, { textContent: "b" }];
  let input;
  const root = { addEventListener: (type, f, capture) => { assert.deepEqual([type, capture], ["input", true]); input = f; }, querySelectorAll: () => [lines[0]] };
  clearErrorOnEdit(root);
  input();
  assert.deepEqual(lines.map((l) => l.textContent), ["", "b"]);
  clearErrorOnEdit(root, lines[1]);
  input();
  assert.equal(lines[1].textContent, "");
  assert.match(read("../views/editor.js"), /clearErrorOnEdit\(form, this\.error\)/);
});

test("a copy message takes the last one's place; an Undo and an error stay", () => {
  const shown = [];
  const node = (text) => ({ text, append() {}, remove() { shown.splice(shown.indexOf(this), 1); } });
  const host = { append: (el) => shown.push(el) };
  const h = (tag, props, ...kids) => node(props.text ?? (kids[0] && kids[0].text));
  const src = `let toastHost = host; const problemReporter = null; const grouped = new Map();\n${fn("toast")}\n${fn("copyToast")}\nreturn { toast, copyToast };`;
  const api = new Function("host", "h", "t", "icon", "asMessage", "setTimeout", "clearTimeout", src)(host, h, (k) => k, () => null, (m) => m, () => 0, () => {});
  api.toast("Moved to trash", "", 0, { action: { label: "Undo", onClick() {} } });
  api.toast("It failed", "error");
  api.copyToast("Username copied");
  api.copyToast("Password copied");
  assert.deepEqual(shown.map((el) => el.text), ["Moved to trash", "It failed", "Password copied"]);
});

test("a login's password and username have a row each", () => {
  const editor = read("../views/editor.js");
  const user = editor.indexOf('{ for: "e-user"');
  assert.doesNotMatch(editor.slice(user - 160, user), /class: "two"/);
});

test("an identity's two titles have different names, in every language", () => {
  for (const file of readdirSync(new URL("../i18n/", import.meta.url)).filter((f) => f.endsWith(".json"))) {
    const texts = JSON.parse(read(`../i18n/${file}`));
    assert.notEqual(texts["identity.honorific"], texts["editor.title"], file);
  }
});

test("every website can be copied, a long title wraps, Create stays in sight in a short window", () => {
  const vault = read("../views/vault.js");
  assert.match(vault, /invoke\("copy_secret", \{ text: u \}\)\.then\(\(\) => copyToast\(/);
  assert.doesNotMatch(vault, /class: "ellipsis selectable", text: item\.title/);
  assert.match(css, /\.pane-header \.item-title \{ overflow-wrap: anywhere; \}/);
  assert.match(css, /\.onboard form:last-child > \.row:last-child \{ position: sticky;/);
});
