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
  const make = new Function("confirmDiscard", `return { ${method(vault, "unsaved")}\n  }, ${method(vault, "leave")}\n  } };`);
  const view = make(() => { asked.push(1); return answer(); });
  Object.assign(view, { mode: "edit", editor: { dirty }, settingsView: null });
  return { view, asked };
}

test("leaving a clean editor happens at once, a changed one only after Discard", async () => {
  const clean = leaver({ dirty: false, answer: () => Promise.resolve(false) });
  let left = 0;
  clean.view.leave(() => { left += 1; });
  assert.equal(left, 1);
  assert.equal(clean.asked.length, 0);

  const keep = leaver({ dirty: true, answer: () => Promise.resolve(false) });
  left = 0;
  await keep.view.leave(() => { left += 1; });
  assert.equal(left, 0, "Keep editing keeps the editor");

  const discard = leaver({ dirty: true, answer: () => Promise.resolve(true) });
  left = 0;
  await discard.view.leave(() => discard.view.leave(() => { left += 1; }));
  assert.equal(left, 1);
  assert.equal(discard.asked.length, 1, "one question, also when a step goes through another guarded one");
});

test("one question at a time, and Settings' changes count too", async () => {
  let resolve;
  const { view, asked } = leaver({ dirty: true, answer: () => new Promise((r) => { resolve = r; }) });
  const first = view.leave(() => {});
  assert.equal(view.leave(() => assert.fail("a second click must wait")), undefined);
  assert.equal(asked.length, 1);
  resolve(false);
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
