// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// A dialog about something that can't be undone opens on its safe button, so Enter and Esc both keep things as they
// are. `modal`, `confirmDialog`, `trustDialog` (lib.js) and `formDialog` (teams-dialogs.js) run here on a small
// stand-in for the page.
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const UI = fileURLToPath(new URL("..", import.meta.url));
const read = (name) => readFileSync(join(UI, name), "utf8").replace(/\r\n/g, "\n");

/** One top-level function of a file, without `export`. */
function fn(source, name) {
  const start = source.search(new RegExp(`^(export )?(async )?function ${name}\\(`, "m"));
  assert.ok(start >= 0, `no function ${name}`);
  return source.slice(start, source.indexOf("\n}\n", start) + 3).replace(/^export /, "");
}

function page() {
  const listeners = [];
  const doc = { activeElement: null, addEventListener: (type, f) => listeners.push(f), removeEventListener: (type, f) => listeners.splice(listeners.indexOf(f), 1) };
  class Node {
    constructor(tag, props = {}, children = []) {
      Object.assign(this, { tag, props, children: [], dataset: {}, disabled: !!props.disabled, parent: null, textContent: props.text || "" });
      this.append(...children);
    }
    append(...nodes) {
      for (const n of nodes.flat(Infinity)) if (n instanceof Node) { n.parent = this; this.children.push(n); }
    }
    all() { return [this, ...this.children.flatMap((c) => c.all())]; }
    contains(n) { return this.all().includes(n); }
    remove() { if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this); this.parent = null; }
    get isConnected() { return this === doc.body || !!(this.parent && this.parent.isConnected); }
    has(cls) { return String(this.props.class || "").split(" ").includes(cls); }
    closest(sel) { return sel.startsWith(".") && this.has(sel.slice(1)) ? this : this.parent ? this.parent.closest(sel) : null; }
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
    querySelectorAll(sel) {
      if (sel.startsWith(".modal-actions")) return this.all().filter((n) => n.tag === "button" && !n.disabled && n.closest(".modal-actions"));
      if (sel === "button[data-held]") return this.all().filter((n) => n.dataset.held);
      return this.all().filter((n) => ["input", "select", "textarea"].includes(n.tag) && !["checkbox", "radio"].includes(n.props.type));
    }
    addEventListener() {}
    focus() { if (!this.disabled) doc.activeElement = this; }
    /** Enter on a focused button: its click, or its form's submit. */
    press() {
      if (this.props.on && this.props.on.click) this.props.on.click({});
      else if (this.props.type === "submit") {
        let form = this.parent;
        while (form.tag !== "form") form = form.parent;
        return form.props.on.submit({ preventDefault() {} });
      }
      return undefined;
    }
  }
  doc.body = new Node("body");
  doc.querySelectorAll = () => doc.body.all().filter((n) => n.has("modal-backdrop"));
  const h = (tag, props = {}, ...children) => new Node(tag, props, children);
  const env = {
    document: doc,
    h,
    mount: (el, ...children) => { el.children = []; el.append(...children); },
    icon: () => null,
    t: (key) => key,
    tx: (key) => key,
    errorText: (e) => e.message,
    fingerprint: (pin) => pin,
  };
  const lib = read("lib.js");
  const source = [
    ...["modal", "clearErrorOnEdit", "keepFocusInside", "holdDialog", "confirmDialog", "confirmDiscard", "askSave", "trustDialog"].map((name) => fn(lib, name)),
    fn(read("views/teams-dialogs.js"), "formDialog"),
    "return { modal, confirmDialog, confirmDiscard, askSave, trustDialog, formDialog, holdDialog };",
  ].join("\n");
  const api = new Function(...Object.keys(env), source)(...Object.values(env));
  const escape = () => {
    const e = { key: "Escape", preventDefault() {}, stopPropagation() {} };
    for (const f of [...listeners]) f(e);
  };
  return { ...api, doc, h, escape, enter: () => doc.activeElement.press(), open: () => doc.querySelectorAll().length };
}

test("Enter and Esc on \"Discard your changes?\" keep the edits", async () => {
  for (const key of ["enter", "escape"]) {
    const p = page();
    const answer = p.confirmDiscard();
    assert.equal(p.doc.activeElement.textContent, "editor.keep_editing");
    p[key]();
    assert.equal(await answer, false, key);
    assert.equal(p.open(), 0);
  }
});

test("\"Save your changes?\": Enter and Esc keep editing, the buttons save or drop", async () => {
  for (const key of ["enter", "escape"]) {
    const p = page();
    const answer = p.askSave();
    assert.equal(p.doc.activeElement.textContent, "editor.keep_editing");
    p[key]();
    assert.equal(await answer, "keep", key);
    assert.equal(p.open(), 0);
  }
  for (const [text, value] of [["common.save", "save"], ["editor.dont_save", "discard"]]) {
    const p = page();
    const answer = p.askSave();
    p.doc.body.all().find((n) => n.tag === "button" && n.textContent === text).press();
    assert.equal(await answer, value);
  }
});

test("a danger or safe question opens on Cancel, a harmless one on its answer", async () => {
  for (const options of [{ danger: true }, { safe: true }]) {
    const p = page();
    const answer = p.confirmDialog({ title: "x", confirm: "go", ...options });
    p.enter();
    assert.equal(await answer, false);
  }
  const p = page();
  const answer = p.confirmDialog({ title: "x", confirm: "go" });
  p.enter();
  assert.equal(await answer, true);
});

test("a server's certificate isn't trusted by pressing Enter", async () => {
  const p = page();
  const answer = p.trustDialog({ host: "pass.example.com", pin: "ab" });
  p.enter();
  assert.equal(await answer, false);
});

test("a danger form opens on Cancel, even with a field in it", async () => {
  const p = page();
  let ran = 0;
  const answer = p.formDialog({ title: "x", danger: true, body: [p.h("select")], onSubmit: () => { ran += 1; } });
  p.enter();
  assert.equal(await answer, null);
  assert.equal(ran, 0);
  const q = page();
  const trust = q.formDialog({ title: "x", safe: true, submit: "Trust", onSubmit: () => { ran += 1; } });
  q.enter();
  assert.equal(await trust, null);
  assert.equal(ran, 0);
  assert.match(read("views/teams-dialogs.js"), /function openTrustDialog[\s\S]*?safe: true/);
});

test("a form runs once and can't be closed before its answer", async () => {
  const p = page();
  let ran = 0;
  let finish;
  const answer = p.formDialog({ title: "x", body: [], submit: "Go", onSubmit: () => { ran += 1; return new Promise((r) => { finish = r; }); } });
  const go = p.doc.activeElement;
  go.press();
  go.press();
  p.escape();
  assert.equal(p.open(), 1);
  assert.equal(ran, 1);
  finish("made");
  assert.equal(await answer, "made");
});

function scripts(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return name === "test" ? [] : scripts(path);
    return name.endsWith(".js") ? [path] : [];
  });
}

test("every question that deletes, removes, discards, leaves or refuses is asked the safe way", () => {
  const loose = [];
  let asked = 0;
  for (const file of scripts(UI)) {
    const source = readFileSync(file, "utf8").replace(/\r\n/g, "\n");
    for (const m of source.matchAll(/confirmDialog\(\{[\s\S]*?\}\);/g)) {
      const confirm = (/confirm: t\("([^"]+)"/.exec(m[0]) || [])[1] || "";
      if (!/trash|delete|remove|discard|leave|withdraw|revoke|refuse|deny|owner|purge/i.test(`${confirm} ${(/iconName: "(\w+)"/.exec(m[0]) || [])[1] || ""}`)) continue;
      asked += 1;
      if (!/(danger|safe): (true|[a-z(])/.test(m[0]) || /safe: false/.test(m[0])) loose.push(`${file}: ${confirm}`);
    }
  }
  assert.deepEqual(loose, []);
  assert.ok(asked >= 15, `only ${asked} found`);
});

/** `openKitDialog` (account-keys.js) on the stand-in: what holds it open, and its buttons. */
function kitDialog(kit, options) {
  const { doc, h } = page();
  let escape;
  let open = true;
  const box = h("div");
  doc.body.append(box);
  const names = ["modal", "mount", "h", "icon", "t", "invoke", "toast", "copyToast", "errorText", "kitCard", "printKit", "button", "confirmCodeField"];
  const run = new Function(...names, `${fn(read("views/account-keys.js"), "openKitDialog")}\nreturn openKitDialog;`);
  const values = {
    h,
    t: (key) => key,
    icon: () => null,
    mount: (el, ...children) => el.append(...children),
    modal: (o) => { escape = o.escape; return { box, close: () => { open = false; } }; },
    kitCard: () => h("div"),
    button: (text) => h("button", { text }),
    confirmCodeField: () => h("div", { class: "field" }, h("input")),
    invoke: async () => {},
  };
  run(...names.map((n) => values[n]))(kit, options);
  const bar = box.all().find((n) => n.has("modal-actions"));
  return { doc, bar, buttons: bar.all().filter((n) => n.tag === "button"), inputs: bar.all().filter((n) => n.tag === "input"), escapes: () => escape(), isOpen: () => open };
}

test("looking at the Emergency Kit again closes at once; a new one asks for the tick beside Done", () => {
  const again = kitDialog({ secret_key: "A1" }, { again: true });
  assert.equal(again.escapes(), true);
  assert.deepEqual(again.buttons.map((b) => [b.textContent, b.disabled]), [["common.close", false]]);
  assert.equal(again.inputs.length, 0, "nothing to confirm");
  assert.equal(again.doc.activeElement, again.buttons[0]);
  again.buttons[0].press();
  assert.equal(again.isOpen(), false);

  for (const kit of [{ secret_key: "A1" }, { secret_key: "A1", recovery_code: "AAAAA-BBBBB" }]) {
    const fresh = kitDialog(kit, {});
    assert.equal(fresh.escapes(), false, "Esc waits too");
    assert.deepEqual(fresh.buttons.map((b) => [b.textContent, b.disabled]), [["common.done", true]]);
    assert.equal(fresh.inputs.length, 1, "in the bar that is always in sight");
  }
  for (const file of ["views/account-keys.js", "views/setup.js"]) {
    for (const [call] of read(file).matchAll(/openKitDialog\(kit, \{[^}]*\}\)/g)) assert.equal(call.includes("again: true"), call.includes("kit_intro_again"), `${file}: ${call}`);
  }
});

test("turning the backup off keeps the copy on Drive; only the dialog that asks for the vault's name deletes it", () => {
  const settings = read("views/settings.js");
  assert.match(settings, /invoke\("google_drive_disable"\);/);
  assert.match(settings, /confirmDialog\(\{ title: t\("google\.stop_title"\)[^\n]*safe: true \}\)/);
  const js = readdirSync(join(UI, "views")).filter((f) => f.endsWith(".js")).map((f) => read(`views/${f}`)).join("\n");
  assert.doesNotMatch(js, /deleteCopy|stop_delete/);
  assert.equal([...js.matchAll(/invoke\("google_drive_remove"/g)].length, 1);
  assert.match(js, /invoke\("google_drive_remove", \{ confirmName: input\.value \}\)/);
  const rust = readFileSync(join(UI, "..", "src-tauri", "src", "gdrive.rs"), "utf8").replace(/\r\n/g, "\n");
  assert.match(rust, /pub async fn google_drive_disable\(app: AppHandle\) -> Res<Value> \{\n    crate::commands::blocking\(move \|\| imp::disable\(&app, false\)\)/);
  assert.match(rust, /if !super::name_confirmed\(confirm_name, &entry\.name\) \{[^}]*\}\n        disable\(app, true\)/);
});

test("the small windows are as high as their content, and may be: both have the permissions for it", () => {
  assert.match(read("prompt.js"), /fitHeight\(root, \{ width: 440,/);
  assert.match(read("qrscan.js"), /fitHeight\(root, \{ width: 480, max: 540 \}\)/);
  const caps = JSON.parse(readFileSync(join(UI, "..", "src-tauri", "capabilities", "default.json"), "utf8")).capabilities;
  for (const label of ["prompt", "qrscan"]) {
    const cap = caps.find((c) => c.windows.includes(label));
    for (const p of ["core:window:allow-set-size", "core:window:allow-center"]) assert.ok(cap.permissions.includes(p), `${label} ${p}`);
  }
});

test("a dialog dims the title bar with the page, not its window buttons", () => {
  const css = read("styles.css");
  assert.match(css, /body:has\(\.modal-backdrop\) \.titlebar::after \{[^}]*background: var\(--scrim\); pointer-events: none;/);
  assert.match(css, /\.tb-buttons \{ position: relative; z-index: 1;/);
  assert.doesNotMatch(css, /\.tb-tools \{ pointer-events: none; opacity/);
});
