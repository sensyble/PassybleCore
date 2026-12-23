// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// Typing in the editor counts as use for the auto-lock.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { EVERY_MS, watchInput } from "../activity.js";

const read = (name) => readFileSync(new URL(`../${name}`, import.meta.url), "utf8");

function target() {
  const handlers = {};
  return {
    addEventListener: (name, fn) => { handlers[name] = fn; },
    fire: (name, isTrusted = true) => handlers[name] && handlers[name]({ isTrusted }),
  };
}

test("keys and clicks are told, at most every few seconds", () => {
  const el = target();
  let at = 1000;
  let told = 0;
  watchInput(el, () => { told += 1; }, () => at);
  el.fire("keydown");
  el.fire("keydown");
  el.fire("mousedown");
  assert.equal(told, 1, "the first key at once, the rest wait");
  at += EVERY_MS;
  el.fire("keydown");
  assert.equal(told, 2);
  at -= 60 * 60 * 1000;
  el.fire("keydown");
  assert.equal(told, 3, "a clock set back doesn't stop it");
  assert.ok(EVERY_MS <= 10_000, "well under the shortest auto-lock, one minute");
});

test("a script's own events and the moving mouse are not use", () => {
  const el = target();
  let told = 0;
  watchInput(el, () => { told += 1; });
  el.fire("keydown", false);
  el.fire("mousemove");
  assert.equal(told, 0);
});

test("only the main window watches, and Rust starts the time again", () => {
  assert.match(read("main.js"), /watchInput\(window, \(\) => invoke\("note_input"\)/);
  for (const other of ["prompt.js", "quickpick.js", "quickaccess.js", "totp.js", "qrscan.js"]) assert.doesNotMatch(read(other), /note_input/, other);
  const rust = readFileSync(new URL("../../src-tauri/src/commands.rs", import.meta.url), "utf8").replace(/\r\n/g, "\n");
  assert.match(rust, /pub fn note_input\(app: AppHandle\) \{\n {4}if let Some\(agent\) = app_state\(&app\)\.agent\(\) \{\n {8}agent\.note_activity\(\);/);
});
