// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// A change made anywhere (the browser extension, the command line tool, a passkey Windows asked for) shows in the open
// windows by itself. main.js and quickaccess.js need a window, so their functions run here on small stand-ins.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const read = (file) => readFileSync(new URL(file, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const between = (source, from, to) => {
  const start = source.indexOf(from);
  const end = source.indexOf(to, start);
  assert.ok(start >= 0 && end >= 0, from);
  return source.slice(start, end + to.length);
};

/** The main window's listeners with a view that counts what it reads again. */
function mainWindow() {
  const source = between(read("../main.js"), "function vaultChanged() {", "}, LISTS_CHANGED_MS);\n}).catch(() => {});\n");
  const handlers = {};
  const timers = [];
  const view = {
    searchSeq: 0,
    reads: [],
    reload(options) { this.searchSeq += 1; this.reads.push(options); },
    loadPins() { this.pins = (this.pins || 0) + 1; },
    loadFinds() {},
    loadGenerated() { this.generated = (this.generated || 0) + 1; },
  };
  const listen = (name, fn) => { handlers[name] = fn; return Promise.resolve(); };
  new Function("listen", "setTimeout", "view", source)(listen, (fn) => timers.push(fn), view);
  return { view, tell: (name) => handlers[name](), run: () => { while (timers.length) timers.shift()(); }, timers };
}

test("a save by anyone else: the main window reads its list again, once for a burst and without counting as activity", () => {
  const { view, tell, run, timers } = mainWindow();
  tell("lists-changed");
  tell("lists-changed");
  assert.equal(timers.length, 1);
  run();
  assert.deepEqual(view.reads, [{ quiet: true }]);
  assert.equal(view.pins, 1);
  assert.equal(view.generated, 1);
});

test("this window's own save, or one the extension told of: its list was just read, nothing twice", () => {
  const { view, tell, run } = mainWindow();
  tell("lists-changed");
  view.reload();
  run();
  assert.equal(view.reads.length, 1);
  tell("lists-changed");
  tell("vault-changed");
  assert.equal(view.reads.length, 2, "at once, no timer");
  run();
  assert.equal(view.reads.length, 2);
});

test("a change after that read is not lost", () => {
  const { view, tell, run } = mainWindow();
  tell("lists-changed");
  view.reload();
  tell("lists-changed");
  run();
  assert.equal(view.reads.length, 2);
});

test("quick access: the open list follows a change, the same item stays selected; hidden it does nothing", async () => {
  const source = read("../quickaccess.js");
  const code = `${between(source, "function runSearch(options) {", "\n}\n")}\n${between(source, "async function search({ again", "\n}\n")}\n${between(source, "function vaultChanged() {", "\n}\n")}`;
  const calls = [];
  let answer = [{ id: "a" }, { id: "b" }, { id: "c" }];
  const document = { focused: true, hasFocus() { return this.focused; } };
  const qa = new Function("invoke", "quickAccessRows", "input", "document", "renderList", "say", "errorText", "lockedPill", `
    let items = []; let selected = 0; let searchSeq = 0; let searching = null;
    ${code}
    return { runSearch, vaultChanged, select: (i) => { selected = i; }, get item() { return items[selected]; }, get searching() { return searching; } };`)(
    async (name, args) => { calls.push([name, args]); if (answer instanceof Error) throw answer; return answer; },
    (rows) => rows, { value: "" }, document, () => {}, () => { throw new Error("nothing to say"); }, String, {});
  await qa.runSearch();
  assert.deepEqual(calls, [["list_items", { quiet: false }]]);
  qa.select(1);
  answer = [{ id: "new" }, { id: "a" }, { id: "b" }];
  qa.vaultChanged();
  await qa.searching;
  assert.equal(qa.item.id, "b");
  assert.deepEqual(calls.at(-1), ["list_items", { quiet: true }], "no activity: the automatic lock comes as ever");
  answer = new Error("locked");
  qa.vaultChanged();
  await qa.searching;
  assert.equal(qa.item.id, "b", "a failed look changes nothing");
  document.focused = false;
  qa.vaultChanged();
  assert.equal(calls.length, 3);
});

test("Recently generated: the same list stays as it is, with a password shown in it", () => {
  const source = read("../views/generated.js");
  assert.match(source, /if \(now === shownList\) return;\n\s+shownList = now;/);
  assert.match(read("../views/vault.js"), /loadGenerated\(\) \{\n\s+if \(this\.mode === "generator" && this\.generated\) this\.generated\.load\(\);/);
});
