// "New login" is offered before the existing logins: it must not sit below a long list.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const read = (file) => readFileSync(new URL(file, import.meta.url), "utf8");
const inOrder = (source, first, then) => {
  const [a, b] = [source.indexOf(first), source.indexOf(then)];
  assert.ok(a >= 0 && b >= 0, "both are there");
  assert.ok(a < b, `${first} comes first`);
};

test("QR code review: the new login row is above the matches", () => {
  inOrder(read("../qrscan.js"), "row(NEW_LOGIN,", "matches.map((m) => row(");
});

test("passkey prompt: the new login option is first, a match stays preselected", () => {
  const prompt = read("../prompt.js");
  inOrder(prompt, 't("prompt.create_login")', "candidates.map((c) =>");
  assert.match(prompt, /select\.value = candidates\[0\]\?\.id \?\? "";/);
});
