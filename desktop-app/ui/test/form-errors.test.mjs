// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// What went wrong is in sight: a field's error stands under it, the app's or the service's answer in the bar with the
// buttons, both go once a field is edited, and copy messages don't pile up.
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

/** lib.js `invalid`, `markInvalid`, `clearInvalid` and `errorText` with a form of `names`' fields, enough of a DOM for them. */
function fieldErrors(...names) {
  const frames = [];
  const did = [];
  const lines = [];
  const form = { listeners: [], addEventListener: (type, f, o) => form.listeners.push([type, f, o]) };
  form.querySelectorAll = (sel) => (sel === ".field-error" ? [...lines] : inputs.filter((i) => i.attrs["aria-invalid"] === "true"));
  form.edit = () => form.listeners.splice(0).forEach(([, f]) => f());
  const inputs = names.map((name) => {
    const input = {
      attrs: {},
      setAttribute: (k, v) => { input.attrs[k] = v; },
      getAttribute: (k) => input.attrs[k] ?? null,
      hasAttribute: (k) => k in input.attrs,
      removeAttribute: (k) => { delete input.attrs[k]; },
      focus: () => did.push(`focus ${name}`),
      closest: (sel) => (sel === ".field" ? { scrollIntoView: (o) => did.push(`scroll ${name} ${o.block}`) } : sel.startsWith("form") ? form : { after: (line) => lines.push({ ...line, under: name }) }),
    };
    return input;
  });
  const h = (tag, props) => { const line = { text: props.text, id: props.id, remove() { lines.splice(lines.findIndex((l) => l.id === props.id), 1); } }; return line; };
  const src = `let fieldErrors = 0;\n${["clearInvalid", "markInvalid", "invalid"].map(fn).join("\n")}\n${lib.match(/^export const errorText = .*$/m)[0].replace("export ", "")}\nreturn { invalid, errorText };`;
  const api = new Function("requestAnimationFrame", "h", "asMessage", "friendlyError", src)((f) => frames.push(f), h, (m) => m, (e) => e.message);
  return { ...api, form, inputs, lines, did, frames };
}

test("a refused field says why right under itself, has the focus and is in sight; the form's own line stays empty", () => {
  const f = fieldErrors("password");
  const e = f.invalid(f.inputs[0], "Too short");
  assert.ok(e instanceof Error);
  assert.equal(e.message, "Too short");
  assert.equal(f.errorText(e), "", "it isn't said twice");
  assert.equal(f.errorText(new Error("The disk is full")), "The disk is full");
  for (const frame of f.frames) frame();
  assert.deepEqual(f.did, ["focus password", "scroll password nearest"]);
  assert.deepEqual(f.lines.map((l) => [l.under, l.text]), [["password", "Too short"]]);
  assert.deepEqual(f.inputs[0].attrs, { "aria-invalid": "true", "aria-describedby": f.lines[0].id });
  f.form.edit();
  assert.deepEqual([f.lines.length, f.inputs[0].attrs], [0, {}], "an edit takes it away");
});

test("one field error at a time, and no empty line where the field says it already", () => {
  const f = fieldErrors("a", "b");
  f.invalid(f.inputs[0], "First");
  f.invalid(f.inputs[1], "Second");
  assert.deepEqual(f.lines.map((l) => l.under), ["b"]);
  assert.deepEqual(f.inputs[0].attrs, {});
  f.invalid(f.inputs[1]);
  assert.deepEqual([f.lines.length, f.inputs[1].attrs], [0, { "aria-invalid": "true" }]);
});

test("a check about one field never goes to the form's own line", () => {
  // Left: what isn't about one field (a choice from a list, a file, the server's trust question).
  const OTHER = ["editor.conflict_unsaved", "oldcopy.undecided", "onboarding.choose_restore", "signin.not_trusted", "admin.csv_nothing", "errors.teams_access_changed", "share.no_targets", "send.need_file"];
  for (const file of readdirSync(new URL("../views/", import.meta.url)).filter((f) => f.endsWith(".js"))) {
    for (const [, key] of read(`../views/${file}`).matchAll(/throw new Error\(t\("([^"]+)"/g)) assert.ok(OTHER.includes(key), `${file}: ${key}`);
  }
});

test("the Passyble password's dialogs ask for the Passyble password, not the master password", () => {
  const keys = read("../views/account-keys.js") + read("../views/account-reset.js");
  assert.deepEqual([...keys.matchAll(/invalid\((\w+)\.input, t\("unlock\.enter_password"\)\)/g)].map((m) => m[1]), ["master"]);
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
  const api = new Function("host", "h", "t", "icon", "asMessage", "isCancelText", "isRed", "reportable", "setTimeout", "clearTimeout", src)(host, h, (k) => k, () => null, (m) => m, () => false, () => true, () => null, () => 0, () => {});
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
