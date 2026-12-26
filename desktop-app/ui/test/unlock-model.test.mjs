// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// When the unlock form starts Windows Hello by itself: only for something the user just did, never
// for a hidden window (a start with Windows), a lock, a resume from sleep or Hello turning available
// after Windows sign-in.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { autoHelloMode, autoStartFailed, forgetFailedStart, forgotWays, listMayAskHello, noteFailedStart, quickUnlock } from "../views/unlock-model.js";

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

test("a remembered vault opens by itself with the same grant and the same guards as Windows Hello", () => {
  const remembered = { kind: "account", kept: "remember", kept_ready: true };
  const list = (extra = {}, more = {}) => listMayAskHello({ status: soft(extra), linked: remembered, ...more });
  assert.equal(quickUnlock(vault, remembered, soft()), "remembered");
  assert.equal(quickUnlock(vault, { ...remembered, kept: "hello" }, soft()), "hello");
  assert.equal(quickUnlock(vault, { ...remembered, kept_ready: false }, soft()), null);
  assert.equal(list(), true);
  assert.equal(list({ hello_available: false }), true, "it needs no Windows Hello");
  assert.equal(list({}, { covered: true }), false, "a dialog or menu is open");
  assert.equal(list({ prefer_password: true }), false, "the password is due");
  assert.equal(list({ unlock_requested: true }), false, "the browser asked, not the user");
  // The form: only with the app's grant ("if-opened"), so not at a lock with the window in front.
  assert.equal(autoHelloMode(form()), "if-opened");
  assert.doesNotMatch(unlockSource, /asks:/);
});

test("the choice to remember says that Passyble then opens without asking", () => {
  const keys = readFileSync(new URL("../views/account-keys.js", import.meta.url), "utf8");
  assert.match(keys, /s\.device_key === "remember" \? t\("account_keys\.remember_note"\)/);
  for (const lang of ["en", "de", "es", "fr", "hi", "id", "ja", "ko", "zh-CN"]) {
    const catalog = JSON.parse(readFileSync(new URL(`../i18n/${lang}.json`, import.meta.url), "utf8"));
    assert.ok(catalog["account_keys.remember_note"], lang);
  }
});

test("the command-line prompt offers Allow once next to Allow this terminal until locked, like the SSH and AI ones", () => {
  const prompt = readFileSync(new URL("../prompt.js", import.meta.url), "utf8");
  const part = (name) => prompt.slice(prompt.indexOf(`function ${name}(`)).split("\n}\n")[0].split("\r\n}\r\n")[0];
  for (const name of ["renderCli", "renderSshSign", "renderAiRun"]) {
    const body = part(name);
    assert.match(body, /const once = h\("button", \{ class: "btn primary"[^\n]*answer\(\{ decision: "once" \}\)/, name);
    assert.match(body, /class: "btn", type: "button", text: t\("prompt\.\w+_allow_until_lock"\)/, name);
    assert.match(body, /decisions\(deny, untilLock, once\)/, name);
    assert.match(body, /deny\.focus\(\)/, name);
  }
  assert.match(part("renderCli"), /const untilLock = data\.can_remember\s+\?/);
  // One layout for the three: a row, or a column when the row would wrap (also once the font came).
  assert.match(part("decisions"), /class: "spacer" \}\), deny, untilLock, once\)/);
  assert.match(part("stackDecisions"), /classList\.add\("stacked"\)/);
  assert.match(part("render"), /renderCounter\(\);\s+stackDecisions\(\);\s+fitWindow\(\);/);
  assert.match(part("render"), /document\.fonts\.ready\.then/);
});

test("the locked list starts Windows Hello only with the app's grant, on main-opened", () => {
  const main = readFileSync(new URL("../main.js", import.meta.url), "utf8");
  const view = readFileSync(new URL("../views/vault.js", import.meta.url), "utf8");
  assert.match(main, /listen\("main-opened", \(\) => view && view\.windowOpened && view\.windowOpened\(\)\)/);
  const body = view.slice(view.indexOf("async windowOpened()"), view.indexOf("Runs `action` with the vault unlocked, after"));
  assert.match(body, /const granted = await invoke\("take_auto_hello"\);\s+if \(granted && /);
  assert.doesNotMatch(body, /visibilityState|hasFocus/);
});

test("a vault whose start by itself failed waits until it was opened another way", () => {
  noteFailedStart("a");
  assert.ok(autoStartFailed("a"));
  assert.ok(!autoStartFailed("b"), "other vaults still start");
  forgetFailedStart("b");
  assert.ok(autoStartFailed("a"), "opening another vault changes nothing");
  forgetFailedStart("a");
  assert.ok(!autoStartFailed("a"));
  noteFailedStart(null);
  assert.ok(!autoStartFailed(null));

  const view = readFileSync(new URL("../views/vault.js", import.meta.url), "utf8");
  const list = view.slice(view.indexOf("async windowOpened()"), view.indexOf("Runs `action` with the vault unlocked, after"));
  assert.ok(list.indexOf("autoStartFailed(vault.id)") > 0 && list.indexOf("autoStartFailed(vault.id)") < list.indexOf('invoke("take_auto_hello")'), "asked before the grant is used up");
  assert.match(view, /if \(!status\.locked\) for \(const v of status\.vaults \|\| \[\]\) if \(v\.active\) forgetFailedStart\(v\.id\);/);
  const form = readFileSync(new URL("../views/unlock.js", import.meta.url), "utf8");
  assert.match(form, /this\.usePassword = !!status\.prefer_password \|\| autoStartFailed\(vault\.id\);/);
  assert.match(form, /if \(!isHelloCancelled\(e\)\) noteFailedStart\(this\.vault\.id\);/, "a cancelled Windows Hello is not a failure");
});

test("Forgot your password? asks for what is left: only ways that exist, starting fresh last", () => {
  assert.deepEqual(forgotWays({ account: true, kept: true }), ["this_pc", "code", "fresh"]);
  assert.deepEqual(forgotWays({ account: true }), ["code", "other_device", "fresh"], "no key here: another device can hand it over");
  assert.deepEqual(forgotWays({ account: true, kept: true, admin: true }), ["this_pc", "code", "admin", "fresh"]);
  // A vault with its own master password: nobody can reset it, so its last answer says that.
  assert.deepEqual(forgotWays(), ["code", "none"]);
  assert.deepEqual(forgotWays({ hello: true, admin: true }), ["code", "hello", "admin", "none"]);
  assert.ok(!forgotWays({ hello: true, kept: true }).includes("fresh"), "new account keys don't open it");
});

test("one door: the unlock screen and the Passyble password lead to the same question, and nothing on the way got weaker", () => {
  const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
  const unlock = read("../views/unlock.js");
  const keys = read("../views/account-keys.js");
  const recovery = read("../views/recovery.js");
  assert.match(unlock, /linked && linked\.locked \? t\("account_reset\.unlock_link"\) : t\("unlock\.forgot"\)/);
  assert.match(unlock, /openForgotDialog\(\{ email: [^\n]*kept: !!this\.linked\.kept/);
  assert.match(unlock, /openForgotVaultDialog\(this\.vault, \{[^\n]*onHello: this\.helloReady\(\) \? /);
  assert.match(keys, /button\(t\("unlock\.forgot"\), \(\) => openForgotDialog\(/);
  // The steps behind each answer are the ones there were: a fresh sign-in for both resets, the 72-hour page for the last.
  assert.match(keys, /withFreshSignIn\(\(\) => invoke\("account_recovery_reset"/);
  assert.match(keys, /withFreshSignIn\(\(\) => invoke\("account_reset_from_device"/);
  assert.match(keys, /fresh: \(\) => choice\("alert", t\("forgot\.none_fresh"\), t\("account_reset\.forgot_fresh_text"\), \(\) => \{\n\s+m\.close\(\);\n\s+openStartFreshDialog\(\{ email \}\);/);
  assert.match(read("../views/account-reset.js"), /t\("account_reset\.what_wait"\)[\s\S]*t\("account_reset\.what_locked"\)[\s\S]*t\("account_reset\.what_told"\)[\s\S]*t\("account_reset\.other_ways"\)/);
  assert.match(recovery, /code: \(\) => choice\([^\n]*openRecoveryUnlockDialog\(vault, \{ onUnlocked \}\)/);
  // Printed and saved codes name the button as it is.
  for (const lang of ["en", "de", "es", "fr", "hi", "id", "ja", "ko", "zh-CN"]) {
    const texts = JSON.parse(read(`../i18n/${lang}.json`));
    for (const key of ["recovery.print_how", "recovery.file_text"]) assert.ok(texts[key].includes(texts["unlock.forgot"]), `${lang} ${key}`);
  }
});
