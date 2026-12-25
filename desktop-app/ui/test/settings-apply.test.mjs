// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// Settings apply at once: one after another, put back when Rust refuses, the vault's name when its field is left.
// Only fields that must be complete first (WebDAV, developer extension IDs) have a Save button.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const source = read("../views/settings.js");
const method = (name) => {
  const start = source.search(new RegExp(`^  ${name}\\(`, "m"));
  assert.ok(start >= 0, name);
  return source.slice(start, source.indexOf("\n  }\n", start) + 4);
};

/** `SettingsView`'s own saving, with `answer(update)` for Rust. */
function view(answer) {
  const calls = [];
  const toasts = [];
  const invoke = async (cmd, args) => {
    if (cmd !== "set_settings") return { fresh: true };
    calls.push(args.update);
    return answer(args.update);
  };
  const make = new Function("invoke", "toast", "errorText", "t", "h", "mount",
    `return { ${["applyNow", "liveSwitch", "liveSelect"].map(method).join(",\n")} };`);
  const v = make(invoke, (text, kind = "") => toasts.push([text, kind]), (e) => e.message, (k) => k, () => ({}), () => {});
  return Object.assign(v, { calls, toasts, redrawn: [], message: { scrollIntoView() {} }, redraw(name) { this.redrawn.push(name); } });
}
function control(props) {
  const el = { ...props, addEventListener: (type, f) => { el.change = f; } };
  return el;
}

test("changes are saved one after another", async () => {
  const order = [];
  const v = view(async (u) => {
    order.push(`start ${u.n}`);
    await new Promise((r) => setTimeout(r, u.n === 1 ? 20 : 0));
    order.push(`end ${u.n}`);
    return { notes: [] };
  });
  v.applyNow({ n: 1 });
  await v.applyNow({ n: 2 });
  assert.deepEqual(order, ["start 1", "end 1", "start 2", "end 2"]);
  assert.deepEqual(v.toasts, [["common.saved", ""], ["common.saved", ""]]);
  assert.deepEqual(v.s, { fresh: true });
});

test("a switch saves its own field only, and goes back when that fails", async () => {
  let fail = false;
  const v = view(async () => { if (fail) throw new Error("no"); return {}; });
  const box = control({ checked: true });
  v.liveSwitch(box, (on) => ({ keep_list_when_locked: on }), { redraw: "keepList" });
  box.change();
  await v.applying;
  assert.deepEqual(v.calls, [{ keep_list_when_locked: true }]);
  assert.deepEqual(v.redrawn, ["keepList"]);
  fail = true;
  box.checked = false;
  box.change();
  await v.applying;
  assert.equal(box.checked, true);
  assert.deepEqual(v.toasts.at(-1), ["no", "error"]);
  fail = false;
  box.checked = false;
  box.change();
  await v.applying;
  assert.equal(v.calls.length, 3, "a failed save doesn't stop the next one");
});

test("a list goes back to its last saved choice", async () => {
  let fail = false;
  const v = view(async () => { if (fail) throw new Error("no"); return {}; });
  const el = control({ value: "5" });
  v.liveSelect(el, (value) => ({ minutes: value }));
  el.value = "10";
  el.change();
  await v.applying;
  fail = true;
  el.value = "60";
  el.change();
  await v.applying;
  assert.equal(el.value, "10");
});

test("no Save bar: a Save button stands only under fields that belong together", () => {
  assert.doesNotMatch(source, /settings\.save"/);
  assert.equal(source.match(/this\.saveRow\(/g).length, 2);
  assert.match(source, /const DAV_FIELDS = \["davUrl", "davUser", "davPass"\];/);
});

test("the vault's file only moves after a question that says where", () => {
  assert.match(source, /const ok = await confirmDialog\(\{ title: t\(title\), text: t\(text, \{ path \}\)[^\n]*safe: true \}\);\n\s+if \(ok && !this\.destroyed\) this\.applyNow\(\{ vault_path: path \}/);
});

test("Account is the first section, and the extension's link opens it", () => {
  assert.match(source, /main: h\("div", \{ class: "settings" \},\n\s+this\.sectionOf\("account", this\.accountSection\(\)\),/);
  assert.match(read("../main.js"), /listen\("show-account"[^\n]*(\n[^\n]*){0,3}section: "account"/);
});
