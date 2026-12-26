// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// Password health: one row per login with all its reasons, worst first, the tips, the checks in order, what "Change to
// https" saves, when the master password tip shows.
import assert from "node:assert/strict";
import test from "node:test";

import { readFileSync } from "node:fs";

import { allBreaches, breachWatch, CHECKS, fineCount, healthChecks, httpsChanges, masterTipDialog, methodText, methodTexts, passwordRows, showMasterTip, tipRows, websiteIndex } from "../views/health-model.js";

const item = (id, extra = {}) => ({ id, title: id, username: "", domain: "", score: 3, reuse_count: 1, ...extra });

function report(extra = {}) {
  return {
    checked: 6,
    healthy: 2,
    weak: [item("weak", { score: 0 })],
    reused: [[item("r1", { reuse_count: 2 }), item("r2", { reuse_count: 2 })]],
    old: [],
    contains_name: [],
    insecure: [item("http", { urls: ["http://shop.example"], can_use_https: true })],
    no_two_factor: [item("fine1", { methods: ["totp", "sms"], docs_url: "https://example.com/2fa" })],
    passkeys: [],
    no_password: [item("empty")],
    duplicates: [[item("d1"), item("d2"), item("d3")]],
    ...extra,
  };
}

test("checks: the order, the counts, password problems first", () => {
  assert.deepEqual(CHECKS.map((c) => c.id), [
    "breached", "weak", "reused", "insecure", "contains_name", "old",
    "no_two_factor", "no_password", "duplicates", "passkeys",
  ]);
  assert.ok(CHECKS.slice(0, 6).every((c) => c.problem));
  assert.ok(CHECKS.slice(6).every((c) => !c.problem));

  const before = healthChecks(report());
  assert.equal(before.find((c) => c.id === "breached"), undefined, "no breach check yet");
  const count = Object.fromEntries(before.map((c) => [c.id, c.count]));
  assert.deepEqual(count, {
    weak: 1, reused: 2, insecure: 1, contains_name: 0, old: 0,
    no_two_factor: 1, no_password: 1, duplicates: 1, passkeys: 0,
  });

  const after = healthChecks(report(), [item("fine2")]);
  assert.equal(after[0].id, "breached");
  assert.equal(after[0].count, 1);

  const legacy = healthChecks({ checked: 1, healthy: 1, weak: [], reused: [], old: [] });
  assert.deepEqual(legacy.map((c) => c.count), [0, 0, 0, 0, 0, 0, 0, 0, 0]);
});

const ids = (rows) => rows.map((r) => r.item.id);
const reasons = (row) => row.reasons.map((r) => r.id);

test("one row per login with all its reasons, worst first", () => {
  const shop = item("shop", { title: "Shop", domain: "shop.example", score: 1 });
  const mail = item("mail", { title: "Mail" });
  const r = report({
    checked: 10,
    weak: [shop, item("weak", { score: 0 })],
    reused: [[shop, mail]],
    contains_name: [shop],
    insecure: [{ ...shop, urls: ["http://shop.example"], can_use_https: true }],
    old: [{ ...mail, password_changed_at: 5 }],
  });
  const rows = passwordRows(r, new Map([["shop", 9], ["strong", 40], ["fine", 0]]), (id) => (id === "strong" ? item("strong") : null));
  assert.deepEqual(ids(rows), ["shop", "strong", "weak", "mail"], "in a breach, then weak, then reused; more reasons first");
  assert.deepEqual(reasons(rows[0]), ["breached", "weak", "reused", "contains_name", "insecure"]);
  assert.equal(rows[0].reasons[0].count, 9);
  assert.deepEqual(rows[0].reasons[2].others.map((o) => o.id), ["mail"], "which login shares it");
  assert.deepEqual(reasons(rows[3]), ["reused", "old"]);
  assert.equal(fineCount(r, rows), 6);
  assert.equal(fineCount({ checked: 1 }, rows), 0, "never below 0");
  // Among breached ones the more reasons, then the more often seen.
  assert.deepEqual(ids(passwordRows(report({ weak: [], reused: [], insecure: [] }), new Map([["a", 1], ["b", 7]]), (id) => item(id))), ["b", "a"]);
});

test("a find of the automatic checks is a reason like any other, and a login nobody knows makes no row", () => {
  const watch = breachWatch({ enabled: true, found: [{ id: "weak", title: "Weak one", count: 4, checked_at: 1 }, { id: "gone", title: "", count: 1, checked_at: 1 }] });
  const rows = passwordRows(report({ insecure: [] }), allBreaches(null, watch));
  assert.deepEqual(ids(rows), ["weak", "r1", "r2"]);
  assert.deepEqual(reasons(rows[0]), ["breached", "weak"]);
  assert.equal(rows[0].item.title, "weak", "the report's entry, with its website and username");
});

test("a website without https is a tip while the password itself is fine", () => {
  const r = report();
  const rows = passwordRows(r, null);
  assert.deepEqual(ids(rows), ["weak", "r1", "r2"]);
  const tips = tipRows(r, rows);
  assert.deepEqual(ids(tips), ["http", "empty", "fine1"]);
  assert.ok(tips[0].insecure.can_use_https);
  // On the list already: its row offers https there.
  const both = report({ weak: [item("http", { score: 0 })] });
  assert.ok(!ids(tipRows(both, passwordRows(both, null))).includes("http"));
  // One row for a login with two tips.
  const two = tipRows(report({ passkeys: [item("fine1", { docs_url: "https://x" })], insecure: [] }));
  assert.deepEqual(two.map((x) => [x.item.id, !!x.two_factor, !!x.passkey]), [["empty", false, false], ["fine1", true, true]]);
});

test("the button leads to the first address that is a website; Rust opens http and https only", () => {
  assert.equal(websiteIndex(["windows:putty.exe", "androidapp://x", "https://shop.example/login"]), 2);
  assert.equal(websiteIndex(["shop.example"]), 0);
  assert.equal(websiteIndex(["windows:a.exe"]), -1);
  assert.equal(websiteIndex(null), -1);
  const health = readFileSync(new URL("../views/health.js", import.meta.url), "utf8");
  assert.match(health, /invoke\("open_item_url", \{ id: item\.id, field: `url\.\$\{/);
  assert.doesNotMatch(health, /window\.open|href/);
  const rust = readFileSync(new URL("../../src-tauri/src/commands.rs", import.meta.url), "utf8");
  assert.match(rust, /pub fn open_item_url[\s\S]*?let url = web_address\(&url\)\.ok_or_else/);
});

test("Edit starts at the password, and the list comes back after it", () => {
  const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
  const vault = read("../views/vault.js");
  assert.match(vault, /onEdit: \(id\) => this\.editById\(id, \{ focus: "password", after: \(\) => this\.openHealth\(\) \}\)/);
  assert.match(read("../views/editor.js"), /this\.startAt === "password"[^\n]*\n\s+this\.password\.focus\(\);/);
  // Asked again on the way (a lock, a failed read): the same edit.
  assert.match(vault, /withUnlock\(\(\) => this\.edit\(item, kind, \{ draft, fill, focus, after \}\)\)/);
  assert.match(read("../main.js"), /view\.loadHealth\(\)/, "changed in the browser: the row goes too");
});

test("what the breach check sends and never sends stays one click away, and comes before the first check", () => {
  const health = readFileSync(new URL("../views/health.js", import.meta.url), "utf8");
  assert.match(health, /info: t\("health\.privacy_note"\)/);
  assert.match(health, /t\("health\.notice_title"\), on: \{ click: \(\) => this\.aboutBreachCheck\(\) \}/);
  assert.match(health, /breachNoticeNeeded\(this\.report\) && !\(await this\.breachNotice\(\)\)\) return;/);
  const en = JSON.parse(readFileSync(new URL("../i18n/en.json", import.meta.url), "utf8"));
  assert.match(en["health.privacy_note"], /Only the first 5 characters[^.]*[\s\S]*your passwords never leave this PC\./);
  assert.match(en["health.notice_text"], /never sends a password, a full hash, an email address, a username or a website/);
});

test("two-factor methods: names, known ones only, at most three", () => {
  assert.equal(methodText("totp"), "Authenticator app");
  assert.equal(methodText("security_key"), "Security key");
  assert.equal(methodText("sms"), "Text message");
  assert.equal(methodText("nope"), "");
  assert.equal(methodText("toString"), "");
  assert.deepEqual(methodTexts(["totp", "nope", "sms", "email", "call"]), ["Authenticator app", "Text message", "Email"]);
  assert.deepEqual(methodTexts(undefined), []);
});

test("change to https: only http:// addresses, the rest kept", () => {
  assert.deepEqual(httpsChanges(["http://shop.example/login?a=1", " HTTP://Shop.example ", "https://x.example", "ftp://y"]), [
    { from: "http://shop.example/login?a=1", to: "https://shop.example/login?a=1" },
    { from: "HTTP://Shop.example", to: "https://Shop.example" },
  ]);
  assert.deepEqual(httpsChanges(null), []);
});

test("master password tip: only while Rust says so and until Dismiss", () => {
  assert.equal(showMasterTip(report({ master_password_tip: true })), true);
  assert.equal(showMasterTip(report({ master_password_tip: false })), false);
  assert.equal(showMasterTip(report()), false);
  assert.equal(showMasterTip(null), false);
  // Dismiss in this view hides it at once, before the next report says so too.
  assert.equal(showMasterTip(report({ master_password_tip: true }), true), false);
  assert.equal(showMasterTip(report({ master_password_tip: "yes" })), false);
});

test("master password tip: the change dialog of the vault or of the Passyble Server account", () => {
  assert.equal(masterTipDialog(report({ master_password_tip: true })), "vault");
  assert.equal(masterTipDialog(report({ master_password_tip: true, master_password_server: true })), "server");
  assert.equal(masterTipDialog(null), "vault");
});

test("automatic breach checks: off unless Rust says on, found items with a count, most seen first", () => {
  assert.deepEqual(breachWatch(null), { enabled: false, found: [], unread: 0 });
  assert.deepEqual(breachWatch({ enabled: "yes" }), { enabled: false, found: [], unread: 0 });
  const w = breachWatch({
    enabled: true,
    found: [
      { id: "a", title: "Mail", count: 3, checked_at: 10 },
      { id: "b", title: "Shop", count: 900, checked_at: 5 },
      { id: "c", title: "Zero", count: 0, checked_at: 5 },
      { id: "d", title: "Tie", count: 3, checked_at: 20 },
      null,
      { title: "no id", count: 1 },
    ],
  });
  assert.equal(w.enabled, true);
  assert.deepEqual(w.found.map((f) => f.id), ["b", "d", "a"]);
  assert.deepEqual(w.found[2], { id: "a", title: "Mail", count: 3, checked_at: 10 });
});

test("every breach known: both checks together, the higher count wins", () => {
  const w = breachWatch({ enabled: true, found: [{ id: "weak", title: "W", count: 4, checked_at: 1 }, { id: "fine1", title: "F", count: 2, checked_at: 1 }] });
  assert.equal(allBreaches(null, breachWatch(null)), null);
  const known = allBreaches(new Map([["fine1", 7], ["r1", 0]]), w);
  assert.deepEqual([...known.entries()].sort(), [["fine1", 7], ["r1", 0], ["weak", 4]]);
  assert.equal(allBreaches(null, w).get("fine1"), 2);
});
