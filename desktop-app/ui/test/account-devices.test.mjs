// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// Settings → Account → Devices: every state of the list, a sign-out that asks and says what stays, and the two steps for a
// lost device.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const source = read("../views/account-devices.js");
const LANGS = ["en", "de", "es", "fr", "hi", "id", "ja", "ko", "zh-CN"];
const texts = Object.fromEntries(LANGS.map((lang) => [lang, JSON.parse(read(`../i18n/${lang}.json`))]));

/** The page with everything it draws as plain objects: `invoke` answers for Rust, `confirm` for the user. */
function page({ invoke, confirm = async () => true }) {
  const seen = { asked: [], toasts: [], signedOut: 0 };
  const h = (tag, props = {}, ...children) => ({ tag, ...props, children: children.flat(Infinity).filter(Boolean) });
  const env = {
    h, t: (key, params) => (params && params.device ? `${key}(${params.device})` : key), icon: () => null, formatDate: String, lastUsedText: () => "used",
    mount: (el, ...children) => { el.children = children.flat(Infinity).filter(Boolean); },
    settingsRow: (icon, title, o = {}) => ({ row: true, title: [title].flat().map((x) => (x && x.text) || x).filter(Boolean), value: o.value, control: o.control || null }),
    settingsGroup: (title, body) => ({ title, children: [body] }), loadingRow: () => ({ loading: true }), emptyNote: (i, title) => ({ empty: title }),
    errorText: (e) => e.message, toast: (...a) => seen.toasts.push(a), invoke,
    confirmDialog: (o) => { seen.asked.push(o); return confirm(o); },
    openAddDeviceDialog() {}, openChangeDialog() {}, keepsAccountKey: (s) => !!(s && s.set),
  };
  const body = source.replace(/^import [^\n]*\n/gm, "").replace(/^export /gm, "");
  const View = new Function(...Object.keys(env), `${body}; return AccountDevices;`)(...Object.values(env));
  const v = new View({ onSignedOut: () => { seen.signedOut += 1; } });
  return { v, seen };
}
const here = { id: "a", name: "Passyble on DESK", kind: "computer", current: true, last_used_at: 1 };
const phone = { id: "b", name: "Pixel", kind: "android", current: false, last_used_at: 1 };
const site = { id: "c", name: "", kind: "web", current: false, last_used_at: 1 };

test("this device is named and has no Sign out; every other one has", async () => {
  const { v } = page({ invoke: async () => ({ signed_out: false, devices: [here, phone, site] }) });
  await v.load();
  const rows = v.list.children;
  assert.deepEqual(rows.map((r) => !!r.control), [false, true, true]);
  assert.ok(rows[0].title.includes("devices.this_device"));
  assert.deepEqual(rows.map((r) => r.value), ["devices.kind_computer", "devices.kind_android · used", "devices.kind_web · used"]);
  assert.deepEqual(rows[2].title, ["devices.unnamed"]);
});

test("signing out asks once, says what stays, and only then does it", async () => {
  const calls = [];
  let yes = false;
  const { v, seen } = page({ invoke: async (cmd, args) => { calls.push([cmd, args]); return { devices: [here, phone] }; }, confirm: async () => yes });
  await v.signOut(phone, {});
  assert.deepEqual(calls, [], "Cancel changes nothing");
  assert.deepEqual([seen.asked[0].title, seen.asked[0].text, seen.asked[0].safe], ["devices.sign_out_title(Pixel)", "devices.account_sign_out_text", true]);
  yes = true;
  await v.signOut(phone, {});
  await v.signOut(site, {});
  assert.deepEqual(calls[0], ["account_device_sign_out", { id: "b" }]);
  assert.equal(calls[1][0], "account_devices", "the list is read again");
  assert.equal(seen.asked[2].text, "devices.account_sign_out_web", "no vault on the account website");
});

test("not signed in, offline and an answer that comes too late", async () => {
  const out = page({ invoke: async () => ({ signed_out: true }) });
  await out.v.load();
  assert.equal(out.v.el.children[0].children[0].empty, "account.signed_out");
  assert.equal(out.seen.signedOut, 1);
  const off = page({ invoke: async () => { throw new Error("No connection"); } });
  await off.v.load();
  assert.deepEqual([off.v.list.children[0].title, off.v.list.children[0].value], [["devices.load_failed"], "No connection"]);
  assert.equal(off.v.lost.children.length, 0, "nothing to sign out: no steps that need it");
  const answers = [];
  const late = page({ invoke: () => new Promise((r) => answers.push(r)) });
  const first = late.v.load();
  const second = late.v.load();
  answers[1]({ devices: [here] });
  answers[0]({ devices: [here, phone] });
  await Promise.all([first, second]);
  assert.equal(late.v.list.children.length, 1);
});

test("a lost device: sign it out, then the Passyble password where there is one, and what that can't do", async () => {
  const { v } = page({ invoke: async () => ({ devices: [here, phone] }) });
  await v.load();
  const steps = () => v.lost.children[0].children[1].children[0].children.length;
  assert.equal(steps(), 1);
  v.account({ set: true });
  assert.equal(steps(), 2);
  // What the sign-out of a session does and doesn't do (account_devices.rs): said in every language, with its two halves.
  for (const lang of LANGS) {
    assert.match(texts[lang]["devices.account_sign_out_text"], /Passyble Cloud/, lang);
    assert.match(texts[lang]["devices.account_sign_out_text"], /Google Drive/, lang);
  }
  assert.match(texts.en["devices.account_sign_out_text"], /A vault that is already on it stays there and still opens/);
  assert.match(texts.en["devices.lost_copy"], /even after you change the password/);
});

test("the commands are allowed in the main window only", () => {
  const caps = JSON.parse(read("../../src-tauri/capabilities/default.json")).capabilities;
  for (const p of ["allow-account-devices", "allow-account-device-sign-out"]) assert.deepEqual(caps.filter((c) => c.permissions.includes(p)).map((c) => c.identifier), ["main"], p);
});
