// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// Unsaved edits: written shortly after a change and before a lock, back in the form after the unlock, and gone once
// they were saved or discarded.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { DraftKeeper, draftOf, layDraft, newDrafts } from "../views/drafts-model.js";
import { mergeEdit, takeTheirs } from "../views/editor-model.js";
import { copyCommand, generatedFrom } from "../views/generator-model.js";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const method = (source, name) => {
  const start = source.search(new RegExp(`^  (async )?${name}\\(`, "m"));
  assert.ok(start >= 0, name);
  return source.slice(start, source.indexOf("\n  }\n", start) + 4);
};
const wait = (ms) => new Promise((r) => { setTimeout(r, ms); });

function keeper(put) {
  const log = [];
  let text = "";
  const k = new DraftKeeper({
    input: () => ({ title: text }),
    put: async (d) => { log.push(["put", d.id, d.title]); return put(d, log.length); },
    discard: async (id) => { log.push(["discard", id]); },
    delay: 5,
  });
  return { k, log, type(t) { text = t; k.changed(); } };
}

test("a change is written once shortly after, with the id of the last answer", async () => {
  const { k, log, type } = keeper(() => "d1");
  type("a");
  type("ab");
  assert.deepEqual(log, []);
  await wait(40);
  type("abc");
  await wait(40);
  assert.deepEqual(log, [["put", "", "ab"], ["put", "d1", "abc"]]);
  assert.equal(k.kept, true);
});

test("one write at a time, and a lock's flush waits for the newest text", async () => {
  let answer;
  const { k, log, type } = keeper((d, n) => (n === 1 ? new Promise((r) => { answer = r; }) : "d1"));
  type("a");
  const flushed = k.flush();
  type("ab");
  await wait(30);
  assert.equal(log.length, 1, "the second waits for the first one's id");
  const second = k.flush();
  answer("d1");
  await Promise.all([flushed, second]);
  assert.deepEqual(log.at(-1), ["put", "d1", "ab"]);
});

test("a save or a discard takes the draft along, also one that is on its way", async () => {
  let answer;
  const { k, log, type } = keeper(() => new Promise((r) => { answer = r; }));
  type("a");
  k.flush();
  const over = k.end();
  answer("d7");
  await over;
  assert.deepEqual(log.at(-1), ["discard", "d7"]);
  type("b");
  await wait(30);
  assert.equal(log.length, 2, "nothing is written after the end");
});

test("a write that fails keeps no promise, and the next change tries again", async () => {
  let fail = true;
  const { k, type } = keeper(() => { if (fail) throw new Error("locked"); return "d1"; });
  type("a");
  await k.flush();
  assert.equal(k.kept, false, "the lock says that the edit was discarded");
  fail = false;
  type("ab");
  await k.flush();
  assert.equal(k.kept, true);
});

test("a draft is laid over the form part by part", () => {
  const form = { id: "i1", title: "Acme", username: "ana", password: "old", tags: ["Work"], totp: "x", card: { number: "1", pin: "2" } };
  const laid = layDraft(form, { password: "new", tags: ["Home"], card: { number: "9" } }, { password: "old", tags: ["Work"], totp: "x", card: { number: "1", pin: "2" } });
  assert.deepEqual(laid, { id: "i1", title: "Acme", username: "ana", password: "new", tags: ["Home"], totp: "", card: { number: "9" } });
  assert.equal(form.password, "old");
});

test("an item changed since: what only the draft changed goes in, what both changed is asked", () => {
  const form = { title: "Acme", username: "newer", password: "old", urls: [], fields: [], tags: [] };
  const lay = (base, mine) => {
    const before = layDraft(form, base, mine);
    return mergeEdit({ loaded: before, fresh: form, base: before, mine: layDraft(form, mine, base) });
  };
  const alone = lay({ password: "old" }, { password: "mine" });
  assert.deepEqual([alone.theirs, alone.item.password, alone.item.username], [[], "mine", "newer"]);
  const both = lay({ username: "ana" }, { username: "mine" });
  assert.deepEqual(both.theirs, [{ key: "username", value: "newer", both: true }]);
  const draftForm = method(read("../views/vault.js"), "draftForm");
  assert.match(draftForm, /if \(!rows\.length\) return merged\.item;/);
  assert.match(draftForm, /return choice === "save" \? takeTheirs\(merged\.item, form, theirKeys\(rows\)\) : null;/);
});

test("both changed: the user sees both values and picks, part by part", () => {
  const fresh = { kind: "login", title: "Newer", username: "newer", password: "p", urls: ["https://b.example"], url_rules: [], fields: [], tags: [] };
  const mine = { ...fresh, title: "Mine", username: "mine", urls: ["https://a.example"] };
  assert.equal(takeTheirs(mine, fresh, []).username, "mine", "the user's own stays unless they say otherwise");
  const taken = takeTheirs(mine, fresh, ["username", "urls"]);
  assert.deepEqual([taken.title, taken.username, taken.urls], ["Mine", "newer", ["https://b.example"]]);
  assert.equal(mine.username, "mine");
  const card = takeTheirs({ card: { number: "1", pin: "2" } }, { card: { number: "3", pin: "4" } }, ["card.pin"]);
  assert.deepEqual(card.card, { number: "1", pin: "4" });
  const ssh = takeTheirs({ ssh_key: { private_key: "A", public_key: "a", fingerprint: "fa", comment: "me" } },
    { ssh_key: { private_key: "B", public_key: "b", fingerprint: "fb", comment: "laptop" } }, ["ssh_key.private_key"]);
  assert.deepEqual(ssh.ssh_key, { private_key: "B", public_key: "b", fingerprint: "fb", comment: "me" }, "one key never comes from two versions");

  const editor = read("../views/editor.js");
  const choice = editor.slice(editor.indexOf("function conflictChoice"), editor.indexOf("export function openChangedDialog"));
  assert.match(choice, /option\("mine", t\("editor\.conflict_mine"\), row\.mine\)/);
  assert.match(choice, /option\("theirs", t\("editor\.conflict_theirs"\), row\.text\)/);
  assert.match(method(editor, "send"), /item = takeTheirs\(item, fresh, theirKeys\(rows\)\);/);
});

test("another vault under Save in moves the draft: Save and Discard leave nothing behind", async () => {
  // As Core does it: a put with a known id and another vault moves that draft.
  const store = new Map();
  let vault = "home";
  let made = 0;
  const k = new DraftKeeper({
    input: () => ({ title: "Bank", vault_id: vault }),
    put: async (d) => { const id = d.id || `d${++made}`; store.set(id, d); return id; },
    discard: async (id) => { store.delete(id); },
    delay: 1,
  });
  k.changed();
  await wait(15);
  vault = "work";
  k.changed();
  await wait(15);
  assert.deepEqual([...store].map(([id, d]) => [id, d.vault_id]), [["d1", "work"]], "the same draft, in the other vault");
  // Changed once more and saved before that was written.
  vault = "home";
  k.changed();
  await k.end();
  await wait(15);
  assert.equal(store.size, 0);
  const editor = read("../views/editor.js");
  assert.match(editor, /this\.saveVault = this\.vaultSelect\.value; mark\(\);/, "the choice alone writes the draft");
  assert.match(method(editor, "keepDrafts"), /vault_id: this\.item\.id \? this\.vaultId : this\.saveVault \|\| "",/);
});

test("a new item's draft starts from the empty form, so what is preset makes none", () => {
  const editor = read("../views/editor.js");
  assert.match(editor, /this\.untouched = JSON\.parse\(JSON\.stringify\(this\.collect\(\)\)\);/);
  assert.match(method(editor, "keepDrafts"), /base: this\.untouched,/);
});

test("the drafts are read again before an item is edited: a first write would replace one", () => {
  const edit = method(read("../views/vault.js"), "edit");
  assert.ok(edit.includes("await this.loadDrafts();"));
  assert.ok(edit.indexOf("await this.loadDrafts();") < edit.indexOf("draftOf(this.drafts, item.id)"));
  assert.ok(edit.indexOf("draftOf(this.drafts, item.id)") < edit.indexOf("new Editor("));
});

test("offered drafts say how long and where they are kept, and several go at once", () => {
  const paint = method(read("../views/vault.js"), "paintDrafts");
  assert.match(paint, /t\("draft\.kept"\)/);
  assert.match(paint, /this\.discardDraft\(\.\.\.list\)/);
  for (const lang of ["en", "de", "es", "fr", "hi", "id", "ja", "ko", "zh-CN"]) {
    assert.match(JSON.parse(read(`../i18n/${lang}.json`))["draft.kept"], /7/, lang);
  }
});

test("an item's draft is offered on it, a new item's on the start page", () => {
  const drafts = [{ id: "a", item_id: "i1" }, { id: "b", item_id: "" }];
  assert.equal(draftOf(drafts, "i1").id, "a");
  assert.equal(draftOf(drafts, "i2"), null);
  assert.equal(draftOf(drafts, undefined), null);
  assert.deepEqual(newDrafts(drafts).map((d) => d.id), ["b"]);
});

test("every end of the editor drops the draft, a lock keeps it", () => {
  const editor = read("../views/editor.js");
  for (const name of ["cancel", "send", "save"]) assert.match(method(editor, name), /this\.dropDraft\(\);/, name);
  const vault = read("../views/vault.js");
  assert.match(method(vault, "leave"), /this\.editor\.dropDraft\(\);/);
  assert.match(method(vault, "onSoftLock"), /this\.setEditAside\(\);/);
  assert.match(method(vault, "destroy"), /this\.setEditAside\(\);/);
  assert.match(method(vault, "onUnlocked"), /this\.bringEditBack\(\);/);
  assert.match(method(vault, "lockNow"), /await this\.keepEdit\(\);/);
  assert.match(method(vault, "lockCompletely"), /await this\.keepEdit\(\);/);
  assert.equal(vault.match(/invoke\("lock"/g).length, 2, "every Lock of the window writes the edit first");
  // A tag that is being typed must not be ended by a draft.
  assert.match(method(editor, "keepDrafts"), /this\.collect\(\{ peek: true \}\)/);
});

test("the generator keeps passwords, never PINs, and names where one was used", () => {
  assert.equal(copyCommand({ pin: true }), "copy_secret");
  assert.equal(copyCommand({ pin: false }), "copy_generated");
  assert.equal(generatedFrom({ site: "shop.example.com", source: "page" }), "From the browser, shop.example.com", "what the browser said, not a fact");
  assert.equal(generatedFrom({ site: "", source: "tray" }), "Tray menu");
  assert.equal(generatedFrom({ site: "", source: "other" }), "Passyble");
});
