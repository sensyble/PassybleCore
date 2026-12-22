// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// When the unlock form starts Windows Hello by itself: only for something the user just did, never
// for a hidden window (a start with Windows), a lock, a resume from sleep or Hello turning available
// after Windows sign-in.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { autoHelloMode, listMayAskHello, quickUnlock } from "../views/unlock-model.js";

const form = (extra = {}) => ({ auto: undefined, ready: true, active: true, usePassword: false, typed: false, ...extra });

test("the window's unlock screen waits for the user to open the window", () => {
  assert.equal(autoHelloMode(form()), "if-opened");
});

test("the vault view's unlock dialog for a secret the user asked for starts at once", () => {
  assert.equal(autoHelloMode(form({ auto: true })), "now");
});

test("never when Windows Hello can't unlock now, for another vault, or after the user chose the password", () => {
  assert.equal(autoHelloMode(form({ auto: false })), "never");
  assert.equal(autoHelloMode(form({ ready: false })), "never");
  assert.equal(autoHelloMode(form({ ready: false, auto: true })), "never");
  assert.equal(autoHelloMode(form({ active: false })), "never");
  assert.equal(autoHelloMode(form({ usePassword: true })), "never");
  assert.equal(autoHelloMode(form({ typed: true })), "never");
});

const unlockSource = readFileSync(new URL("../views/unlock.js", import.meta.url), "utf8");

test("the form never decides on its own that the window is on screen", () => {
  // A hidden Tauri window's webview reports itself visible: no visibility checks, the app's
  // one-time grant decides.
  assert.doesNotMatch(unlockSource, /visibilityState|visibilitychange/);
  assert.match(unlockSource, /invoke\("take_auto_hello"\)/);
  assert.match(unlockSource, /listen\("main-opened"/);
});

test("a lock no longer arms Windows Hello", () => {
  assert.doesNotMatch(unlockSource, /listen\("lock-state"/);
});

test("hello-available only refreshes the form; it starts nothing without the grant", () => {
  const main = readFileSync(new URL("../main.js", import.meta.url), "utf8");
  assert.match(main, /listen\("hello-available", refresh\)/);
  // A form that turns ready asks for the grant like any other (maybeAutoHello), nothing more.
  assert.match(unlockSource, /if \(ready && this\.wasReady === false\) this\.maybeAutoHello\(\);/);
});

const vault = { id: "v", active: true, exists: true, hello_enabled: true, hello_enrolled: true, hello_ready: true };
const soft = (extra = {}) => ({ locked: true, soft_locked: true, hello_available: true, vaults: [vault], ...extra });

test("the locked list asks for the grant only when Windows Hello can open the vault now", () => {
  assert.equal(listMayAskHello({ status: soft() }), true);
  assert.equal(listMayAskHello({ status: soft({ locked: false }) }), false, "already unlocked");
  assert.equal(listMayAskHello({ status: soft({ soft_locked: false }) }), false, "the unlock form asks itself");
  assert.equal(listMayAskHello({ status: soft(), covered: true }), false, "a dialog or menu is open");
  assert.equal(listMayAskHello({ status: soft({ unlock_requested: true }) }), false, "the browser asked, not the user");
  assert.equal(listMayAskHello({ status: soft({ prefer_password: true }) }), false, "the password is due");
  assert.equal(listMayAskHello({ status: soft({ hello_available: false }) }), false);
  assert.equal(listMayAskHello({ status: soft({ vaults: [{ ...vault, exists: false }] }) }), false);
  assert.equal(listMayAskHello({ status: null }), false);
});

test("a vault that opens without asking anybody never opens by itself", () => {
  const remembered = { kind: "account", kept: "remember", kept_ready: true };
  assert.equal(quickUnlock(vault, remembered, soft()), "remembered");
  assert.equal(quickUnlock(vault, { ...remembered, kept: "hello" }, soft()), "hello");
  assert.equal(listMayAskHello({ status: soft(), linked: remembered }), false);
  assert.equal(autoHelloMode(form({ asks: false })), "never");
  assert.equal(autoHelloMode(form({ asks: false, auto: true })), "now", "the user asked for a secret");
});

test("the locked list starts Windows Hello only with the app's grant, on main-opened", () => {
  const main = readFileSync(new URL("../main.js", import.meta.url), "utf8");
  const view = readFileSync(new URL("../views/vault.js", import.meta.url), "utf8");
  assert.match(main, /listen\("main-opened", \(\) => view && view\.windowOpened && view\.windowOpened\(\)\)/);
  const body = view.slice(view.indexOf("async windowOpened()"), view.indexOf("Runs `action` with the vault unlocked, after"));
  assert.match(body, /const granted = await invoke\("take_auto_hello"\);\s+if \(granted && /);
  assert.doesNotMatch(body, /visibilityState|hasFocus/);
});
