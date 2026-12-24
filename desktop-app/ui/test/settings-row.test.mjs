// The rows of Settings (lib.js settingsRow).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const read = (name) => readFileSync(new URL(name, import.meta.url), "utf8").replace(/\r\n/g, "\n");

test("a settings switch is named after its row, and the row toggles it, also with an (i) in it", () => {
  const lib = read("../lib.js");
  const row = lib.slice(lib.indexOf("export function settingsRow("), lib.indexOf("export function markInvalid("));
  assert.match(row, /if \(isSwitch\) \{[\s\S]*?row\.htmlFor = control\.id;[\s\S]*?setAttribute\("aria-label", title\)/);
});
