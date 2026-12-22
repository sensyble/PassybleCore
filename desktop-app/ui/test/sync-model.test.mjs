// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// The vault screen's Sync button.
import assert from "node:assert/strict";
import test from "node:test";

import { DEBOUNCE_MS, acceptClick, filesWaiting, syncButton, syncToast, waitingCount, waitingFor } from "../views/sync-model.js";

test("the button offers Set up sync when no vault has sync", () => {
  const b = syncButton(false, { running: true });
  assert.equal(b.action, "setup");
  assert.equal(b.busy, false);
  assert.match(b.title, /Set up sync/);
});

test("the button turns while syncing, warns after a failure, says when it last synced", () => {
  assert.deepEqual(syncButton(true, { running: true }).busy, true);
  const failed = syncButton(true, { last_error: "Can't reach the server." });
  assert.equal(failed.warn, true);
  assert.match(failed.title, /Can't reach the server/);
  const synced = syncButton(true, { last_sync_ms: 1000 }, () => "just now");
  assert.match(synced.title, /Synced just now/);
  assert.equal(synced.action, "sync");
  assert.equal(syncButton(true, {}).title, "Sync now");
});

test("a double click is one sync", () => {
  assert.ok(acceptClick(0, false, 10_000));
  assert.ok(!acceptClick(10_000, false, 10_000 + DEBOUNCE_MS - 1));
  assert.ok(acceptClick(10_000, false, 10_000 + DEBOUNCE_MS));
  assert.ok(!acceptClick(0, true, 10_000));
});

test("the toast says what the sync did", () => {
  assert.equal(syncToast({ no_sync: true }), null);
  assert.equal(syncToast({ synced: 1, failed: [] }).text, "Synced just now");
  const failed = syncToast({ synced: 1, failed: [{ vault: "Family", reason: "Offline." }] });
  assert.equal(failed.kind, "error");
  assert.match(failed.text, /Family/);
  assert.match(failed.text, /Offline/);
  const changed = syncToast({ synced: 1, failed: [], changes: { added: 2, updated: 0, deleted: 1 } });
  assert.equal(changed.kind, "");
  assert.match(changed.text, /2/);
});

test("files that wait: the items are safe, why the files wait and what helps; never a warning", () => {
  const list = [{ vault_id: "v1", count: 2, bytes: 10, reason: "storage_full", message: "the storage is full. Free up space and they upload by themselves" }];
  const [w] = filesWaiting(list, true);
  assert.deepEqual({ id: w.vaultId, n: w.count, title: w.title }, { id: "v1", n: 2, title: "2 attached files wait to upload" });
  assert.equal(w.text, "Your passwords and other items are synced. The storage is full. Free up space and they upload by themselves.");
  const b = syncButton(true, { last_sync_ms: 1000 }, () => "just now", [w]);
  assert.equal(b.warn, false);
  assert.match(b.title, /Synced just now[^\n]*\n2 attached files wait/);
  assert.doesNotMatch(syncButton(true, { last_error: "Offline." }, () => "", [w]).title, /wait/, "a failed sync says that first");
});

test("files that wait: nothing says the items are synced when the last sync failed or isn't known", () => {
  assert.equal(filesWaiting([{ vault_id: "v1", count: 1, message: "" }])[0].text, "The files upload at the next sync.");
  assert.equal(filesWaiting([{ vault_id: "v1", count: 1, message: "the storage can't be reached. They upload at the next sync" }])[0].text, "The storage can't be reached. They upload at the next sync.");
});

test("files that wait: an older app without the list, no files, and which vault", () => {
  assert.deepEqual(filesWaiting(undefined), []);
  assert.deepEqual(filesWaiting([{ vault_id: "v1", count: 0 }, null]), []);
  const two = filesWaiting([{ vault_id: "v1", count: 1 }, { vault_id: "v2", count: 3 }]);
  assert.equal(waitingCount(two), 4);
  assert.equal(waitingFor(two, "v2").count, 3);
  assert.equal(waitingFor(two, null), null, "not guessed with several vaults");
  assert.equal(waitingFor(two.slice(0, 1), null).count, 1);
  assert.equal(waitingFor(two, "v3"), null);
});
