// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// The item form: its 2FA secret is dots like the password, Save is quiet until something changed, and what the form
// shows goes by its own width, not the window's.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const editor = read("../views/editor.js");
const css = read("../styles.css");
const method = (name) => {
  const start = editor.search(new RegExp(`^  (async |get |set )?${name}\\(`, "m"));
  assert.ok(start >= 0, name);
  return editor.slice(start, editor.indexOf("\n  }\n", start) + 4);
};

test("the 2FA secret is hidden like a password, and its current code only shows with it", async () => {
  assert.match(editor, /secretInput\(\{ id: "e-totp"/);
  assert.match(editor, /function secretInput\([^)]*\) \{\n\s+const input = h\("input", \{ class: "input mono", type: "password"/);
  let answer = { valid: true, issuer: "GitHub", account: "alex", code: "123456" };
  const t = (key, params = {}) => `${key} ${JSON.stringify(params)}`;
  const { checkTotp } = new Function("invoke", "t", "errorText", "formatCode", `return { ${method("checkTotp")} };`)(async () => answer, t, String, (c) => c);
  const form = { totp: { value: "otpauth://x", type: "password" }, totpStatus: {}, checkTotp };
  await form.checkTotp();
  assert.match(form.totpStatus.textContent, /^editor\.totp_works_who .*GitHub/);
  assert.doesNotMatch(form.totpStatus.textContent, /123456/);
  form.totp.type = "text";
  await form.checkTotp();
  assert.match(form.totpStatus.textContent, /123456/);
  answer = { valid: true, code: "123456" };
  form.totp.type = "password";
  await form.checkTotp();
  assert.match(form.totpStatus.textContent, /^editor\.totp_works /);
  for (const file of readdirSync(new URL("../i18n/", import.meta.url)).filter((f) => f.endsWith(".json"))) {
    const texts = JSON.parse(read(`../i18n/${file}`));
    for (const key of ["editor.totp_works", "editor.totp_works_who"]) assert.ok(texts[key] && !texts[key].includes("{code}"), `${file} ${key}`);
  }
});

test("Save is quiet while an item has no changes, ready once it has, and always ready for a new one", () => {
  const { paintSave } = new Function("t", `return { ${method("paintSave")} };`)((k) => k);
  const state = (item, edited, saving = false) => {
    const form = { item, edited, saving, saveBtn: {}, paintSave };
    form.paintSave();
    return [form.saveBtn.disabled, form.saveBtn.title];
  };
  assert.deepEqual(state({ id: "a" }, false), [true, "settings.no_changes"]);
  assert.deepEqual(state({ id: "a" }, true), [false, ""]);
  assert.deepEqual(state({ id: "" }, false), [false, ""], "it says what is missing");
  assert.deepEqual(state({ id: "a" }, true, true), [true, ""], "one Save at a time");
  assert.match(method("dirty"), /edited/);
  assert.match(editor, /set dirty\(on\) \{\n\s+this\.edited = on;\n\s+this\.paintSave\(\);/);
  assert.match(editor, /action === "cancel" \|\| \(this\.item\.id && !this\.dirty\)/, "Ctrl+S without a change writes nothing");
  assert.match(editor, /if \(onChange && input\.value\.trim\(\)\) onChange\(\);/, "a tag still being typed is a change");
});

test("the type switch keeps its words and custom fields stack by the form's width", () => {
  assert.match(css, /\.editor \{[^}]*container-type: inline-size/);
  assert.doesNotMatch(css, /\.seg-label \{ display: none/);
  assert.match(css, /@container \(max-width: \d+px\) \{\s*\.custom-fields/);
});

test("a new SSH key offers only what works: Copy and Export wait for a key", () => {
  assert.match(method("paintSshKey"), /this\.sshCopy\.hidden = !String/);
  assert.match(method("paintSshKey"), /this\.sshExport\.hidden = !has;/);
});
