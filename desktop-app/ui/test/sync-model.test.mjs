// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// The vault screen's Sync button.
import assert from "node:assert/strict";
import test from "node:test";

import { DEBOUNCE_MS, acceptClick, filesWaiting, sharedSync, syncButton, syncToast, waitingCount, waitingFor } from "../views/sync-model.js";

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

test("a shared vault that stopped syncing is said on the main screen, though the home vault is fine", async () => {
  const { readFileSync } = await import("node:fs");
  const { attentionCount, linkedErrorText } = await import("../views/teams-model.js");
  const vault = (code, more = {}) => ({ key: `k-${code}`, name: "Sales logins", open: true, vault: { id: `v-${code}` }, error: code ? { code } : null, ...more });
  const overview = (...vaults) => ({ visible: true, vaults });

  const offline = sharedSync(overview(vault("network")), linkedErrorText);
  assert.equal(offline.failed.length, 1);
  assert.match(offline.failed[0].text, /^Couldn't sync Sales logins: ./);
  assert.deepEqual(sharedSync(overview(vault(null)), linkedErrorText), { failed: [], waiting: [] });
  assert.deepEqual(sharedSync(null, linkedErrorText), { failed: [], waiting: [] });
  // Reading only, an ended plan and a vault that never opened are states with their own words, not failures.
  for (const v of [vault("read_only_member", { pending: true }), vault("subscription_inactive"), vault("not_confirmed", { open: false })]) {
    assert.deepEqual(sharedSync(overview(v), linkedErrorText), { failed: [], waiting: [] }, v.error.code);
  }
  // Waiting for a manager's app matters only with changes of one's own.
  assert.equal(sharedSync(overview(vault("members_manager_only", { pending: true })), linkedErrorText).waiting.length, 1);
  assert.equal(sharedSync(overview(vault("members_manager_only", { pending: false })), linkedErrorText).waiting.length, 0);

  // The dot on Teams: what doesn't pass by itself, each vault once.
  assert.equal(attentionCount(overview(vault("network"))), 0);
  assert.equal(attentionCount(overview(vault("account_suspended"))), 1);
  assert.equal(attentionCount(overview(vault("untrusted"))), 1);
  assert.equal(attentionCount({ ...overview(), held: [{ name: "Legal", reason: "sso_required" }] }), 1);

  const view = readFileSync(new URL("../views/vault.js", import.meta.url), "utf8");
  assert.match(view, /shared\.failed\.length\)[\s\S]{0,200}pill warn/);
  const rust = readFileSync(new URL("../../src-tauri/src/teams_vaults.rs", import.meta.url), "utf8");
  assert.match(rust, /v\["pending"\] = json!\(pending\.is_some_and\(\|v\| v\.sync_pending\(\)\)\)/);
});

test("a shared vault's own page and row say that changes wait here", async () => {
  const { linkedState } = await import("../views/teams-model.js");
  const v = { open: true, last_sync_ms: 5, pending: true };
  assert.deepEqual(linkedState(v, () => "now"), { text: "Changes pending", cls: "" });
  assert.match(linkedState({ ...v, error: { code: "network" } }).text, / · Changes pending$/);
  assert.match(linkedState({ ...v, pending: false }, () => "now").text, /now/);
});
