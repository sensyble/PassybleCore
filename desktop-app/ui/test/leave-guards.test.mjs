// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// Unsaved changes and late answers. In the app, Tauri's dialog plugin replaces `window.confirm` with a function
// that answers with a promise, so `if (!confirm(...)) return` never stopped anything and edits were dropped
// without a question. Commands can also finish in another order than they were sent.
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const UI = fileURLToPath(new URL("..", import.meta.url));
const read = (name) => readFileSync(join(UI, name), "utf8").replace(/\r\n/g, "\n");

function scripts(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return name === "test" ? [] : scripts(path);
    return name.endsWith(".js") ? [path] : [];
  });
}

/** `source` without comments (good enough for this code: no comment markers inside strings but `://`). */
const code = (source) => source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");

test("no window uses the browser's own confirm, alert or prompt", () => {
  const found = scripts(UI).flatMap((file) =>
    code(readFileSync(file, "utf8")).split("\n")
      .filter((line) => /(^|[^.\w])(window\.)?(confirm|alert|prompt)\(/.test(line) && !/^\s*(async )?(confirm|alert|prompt)\([\w, ]*\) \{/.test(line))
      .map((line) => `${file}: ${line.trim()}`));
  assert.deepEqual(found, []);
});

/** The body of method `name` in `source`. */
function method(source, name) {
  const start = source.search(new RegExp(`^  (async )?${name}\\(`, "m"));
  assert.ok(start >= 0, `no method ${name}`);
  return source.slice(start, source.indexOf("\n  }\n", start));
}

/** `VaultView`'s own `unsaved` and `leave`, on a plain object, with `answer` for the question. */
function leaver({ dirty, answer }) {
  const vault = read("views/vault.js");
  const asked = [];
  const make = new Function("askSave", "confirmDiscard", `return { ${method(vault, "unsaved")}\n  }, ${method(vault, "leave")}\n  } };`);
  const ask = (kind) => () => { asked.push(kind); return answer(); };
  const view = make(ask("save"), ask("discard"));
  Object.assign(view, { mode: "edit", editor: { dirty, saved: true, saves: 0, async save() { this.saves += 1; return this.saved; } }, settingsView: null });
  return { view, asked };
}

test("leaving a clean editor happens at once, a changed one only after Save or Don't save", async () => {
  const clean = leaver({ dirty: false, answer: () => Promise.resolve(false) });
  let left = 0;
  clean.view.leave(() => { left += 1; });
  assert.equal(left, 1);
  assert.equal(clean.asked.length, 0);

  const keep = leaver({ dirty: true, answer: () => Promise.resolve("keep") });
  left = 0;
  await keep.view.leave(() => { left += 1; });
  assert.equal(left, 0, "Keep editing keeps the editor");

  const save = leaver({ dirty: true, answer: () => Promise.resolve("save") });
  left = 0;
  await save.view.leave(() => { left += 1; });
  assert.deepEqual([save.view.editor.saves, left], [1, 1]);
  save.view.editor.saved = false;
  await save.view.leave(() => assert.fail("a Save that failed keeps the form"));
  assert.equal(save.view.editor.saves, 2);

  const discard = leaver({ dirty: true, answer: () => Promise.resolve("discard") });
  left = 0;
  await discard.view.leave(() => discard.view.leave(() => { left += 1; }));
  assert.equal(left, 1);
  assert.deepEqual(discard.asked, ["save"], "one question, also when a step goes through another guarded one");
  assert.equal(discard.view.editor.saves, 0);

  const other = leaver({ dirty: false, answer: () => Promise.resolve(true) });
  Object.assign(other.view, { mode: "teams", editor: null, teamsView: { unsaved: () => true } });
  left = 0;
  await other.view.leave(() => { left += 1; });
  assert.deepEqual([other.asked, left], [["discard"], 1], "elsewhere there is no Save to offer");
});

test("one question at a time, and Settings' changes count too", async () => {
  let resolve;
  const { view, asked } = leaver({ dirty: true, answer: () => new Promise((r) => { resolve = r; }) });
  const first = view.leave(() => {});
  assert.equal(view.leave(() => assert.fail("a second click must wait")), undefined);
  assert.equal(asked.length, 1);
  resolve("keep");
  await first;
  Object.assign(view, { mode: "settings", editor: null, settingsView: { dirty: true, unsaved() { return this.dirty; } } });
  assert.equal(view.unsaved(), true);
  view.settingsView.dirty = false;
  assert.equal(view.unsaved(), false);
  // A Team's policies picked and not saved.
  Object.assign(view, { mode: "teams", settingsView: null, teamsView: { unsaved: () => true } });
  assert.equal(view.unsaved(), true);
});

test("every way out of the editor and Settings goes through the question", () => {
  const vault = read("views/vault.js");
  for (const name of ["select", "newItem", "goHome", "showGenerator", "showTrash", "showHealth", "showSettings", "showImport", "showTeams", "switchTo", "addVault", "openMerge", "duplicateItem"]) {
    assert.match(method(vault, name), /this\.leave\(/, name);
  }
  assert.match(vault, /onClose: \(\) => this\.leave\(\(\) => this\.showEmpty\(\)\)/);
});

test("an older answer never replaces a newer one", () => {
  const guards = {
    "main.js": /if \(seq !== refreshSeq \|\| switchingVault\) return;/,
    "prompt.js": /if \(seq !== refreshSeq\) return;/,
    "totp.js": /if \(seq !== showSeq\) return;/,
    "quickpick.js": /const seq = \+\+searchSeq;\n  const next = await invoke\("quickpick_state"\)[^\n]*\n  if \(seq !== searchSeq\) return;/,
    "views/settings.js": /if \(this\.destroyed \|\| seq !== this\.loadSeq\) return;/,
    "views/teams.js": /if \(this\.destroyed \|\| seq !== this\.loadSeq\) return;/,
    "views/trash.js": /if \(seq !== this\.loadSeq \|\|/,
    "views/developer.js": /if \(seq !== this\.loadSeq\) return;/,
    "views/aitools.js": /if \(seq !== this\.loadSeq\) return;/,
  };
  for (const [file, guard] of Object.entries(guards)) assert.match(read(file), guard, file);
});

test("Enter in the pickers waits for the search that is on its way", () => {
  assert.match(read("quickpick.js"), /if \(searching\) searching\.then\(\(\) => \{ if \(!searching\) choose\(selected\); \}\);/);
  assert.match(read("quickaccess.js"), /else if \(searching\) searching\.then\(\(\) => \{ if \(!searching\) act\(selected, what\); \}\);/);
});

test("the decisions of an import's review count as unsaved until they are carried out", async () => {
  const source = read("views/import.js");
  const view = (answer) => {
    const asked = [];
    const make = new Function("confirmDiscard", `return { ${method(source, "unsaved")}\n  }, ${method(source, "leave")}\n  }, ${method(source, "close")}\n  } };`);
    const v = make(() => { asked.push(1); return Promise.resolve(answer); });
    let closed = 0;
    Object.assign(v, { asked, review: { touched: false }, paste: null, destroy() { this.destroyed = true; }, hooks: { onClose: () => { closed += 1; } }, closed: () => closed });
    return v;
  };
  const looked = view(false);
  await looked.close();
  assert.deepEqual([looked.asked.length, looked.closed()], [0, 1], "only looked at: no question");
  const kept = view(false);
  kept.review.touched = true;
  assert.equal(kept.unsaved(), true);
  await kept.close();
  assert.deepEqual([kept.asked.length, kept.closed()], [1, 0]);
  const dropped = view(true);
  dropped.review = null;
  dropped.paste = { isConnected: true, value: "otpauth-migration://offline?data=x" };
  await dropped.close();
  assert.deepEqual([dropped.asked.length, dropped.closed()], [1, 1]);

  // Every decision marks the review, and an import that went through isn't asked about.
  assert.equal(source.match(/this\.changed\(\);/g).length, 3);
  assert.equal(source.match(/this\.onChange\(\);/g).length, 1);
  assert.match(method(source, "commit"), /await invoke\("import_commit", args\);\n\s+this\.review = null;/);
  const vault = leaver({ dirty: false, answer: () => Promise.resolve(false) }).view;
  Object.assign(vault, { mode: "import", editor: null, importView: { unsaved: () => true } });
  assert.equal(vault.unsaved(), true);
});

test("Quit asks once about unsaved changes, and the X says they are still open", async () => {
  const main = read("main.js");
  const start = main.indexOf("let askingQuit = false;");
  const body = main.slice(start, main.indexOf("\n}\n", start) + 3);
  const run = (answers) => {
    const sent = [];
    const asked = [];
    const answerQuit = new Function("invoke", "confirmDialog", "t", `${body}\nreturn answerQuit;`)(
      async (command, args) => { sent.push([command, args.ask]); }, () => { asked.push(1); return answers.shift(); }, (k) => k);
    return { answerQuit, sent, asked };
  };
  const clean = run([]);
  await clean.answerQuit(false);
  assert.deepEqual([clean.sent, clean.asked.length], [[["quit_answer", false]], 0]);
  const keep = run([Promise.resolve(false)]);
  await keep.answerQuit(true);
  assert.deepEqual(keep.sent, [["quit_answer", true]], "Keep editing: Passyble stays");
  let resolve;
  const twice = run([new Promise((r) => { resolve = r; })]);
  const first = twice.answerQuit(true);
  await twice.answerQuit(true);
  assert.equal(twice.asked.length, 1, "Quit chosen again brings the same question up");
  resolve(true);
  await first;
  assert.deepEqual(twice.sent.at(-1), ["quit_answer", false]);
  assert.match(main, /listen\("main-hidden", \(\) => \{\n {2}if \(view && view\.unsaved && view\.unsaved\(\)\) invoke\("unsaved_kept"\)/);
});
