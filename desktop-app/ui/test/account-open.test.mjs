// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// "Open a vault": the row for the Passyble account's vaults keeps its place while the account answers. And a vault kept
// in the account names the account, not Passyble Server, when it is signed out; a weak Passyble password keeps its name.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { masterTipDialog } from "../views/health-model.js";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const source = read("../views/onboarding.js");
const body = source.slice(source.indexOf("  accountVaultRows(from"), source.indexOf("  /** Several to choose from"));

/** The row as it is shown, each time it changes. */
async function rows(status, elsewhere) {
  const seen = [];
  const env = {
    invoke: async (cmd) => (cmd === "account_status" ? status : elsewhere()),
    h: () => ({ hidden: false }),
    mount: (box, button) => seen.push(button),
    t: (key) => key,
    tn: (key, n) => `${key} ${n}`,
    shortId: (v) => v.key.split("/").pop(),
    accountReason: (e) => (e.message === "approve" ? "onboarding.account_open_approve" : "onboarding.account_open_failed"),
  };
  const Page = new Function(...Object.keys(env), `return class { ${body} }`)(...Object.values(env));
  const page = new Page();
  page.choice = (icon, title, text, onClick) => ({ title, text, onClick, classList: { add() {} } });
  page.openAccountVault = (v) => (page.opened = v.key);
  page.pickAccountVault = (list) => (page.opened = list.map((v) => v.key));
  const box = page.accountVaultRows();
  await new Promise((r) => setTimeout(r));
  return { box, seen, page };
}

const inn = { signed_in: true };
const home = { key: "u-1/personal", home: true };
const other = { key: "u-1/v-abc", home: false };

test("signed out: no row", async () => {
  const { box, seen } = await rows({ signed_in: false }, () => assert.fail("not asked"));
  assert.deepEqual([box.hidden, seen.length], [true, 0]);
});

test("signed in: one row from the start, whatever the account answers", async () => {
  for (const [answer, text, opens] of [
    [[], "onboarding.account_open_none", null],
    [[home], "onboarding.account_open_text", "u-1/personal"],
    [[other], "onboarding.account_open_other", "u-1/v-abc"],
    [[other, home], "onboarding.account_open_count 2", ["u-1/personal", "u-1/v-abc"]],
  ]) {
    const { seen, page } = await rows(inn, () => answer);
    assert.deepEqual(seen.map((b) => b.text), ["onboarding.account_open_looking", text]);
    assert.equal(seen[0].disabled, true);
    assert.equal(seen[1].disabled, !opens);
    if (!opens) continue;
    seen[1].onClick();
    assert.deepEqual(page.opened, opens);
  }
});

test("an error answer can be tried again", async () => {
  let fail = true;
  const { seen } = await rows(inn, () => {
    if (fail) throw new Error("offline");
    return [home];
  });
  assert.equal(seen.at(-1).text, "onboarding.account_open_failed");
  fail = false;
  await seen.at(-1).onClick();
  assert.equal(seen.at(-1).text, "onboarding.account_open_text");
});

test("every sign-out text of a server vault has its twin for a vault in the account", () => {
  const devices = read("../views/devices.js");
  const twofactor = read("../views/twofactor.js");
  const vault = read("../views/vault.js");
  const settings = read("../views/settings.js");
  for (const [text, own, account] of [
    [devices, "devices.signed_out_title", "devices.account_out_title"],
    [devices, "devices.signed_out_info", "devices.account_out_info"],
    [devices, "devices.this_pc_signed_out", "devices.this_pc_account_out"],
    [twofactor, "twofactor.signed_out", "twofactor.account_out"],
    [twofactor, "devices.signed_out_title", "devices.account_out_title"],
    [settings, "devices.signed_out_title", "devices.account_out_title"],
    [vault, "vault.pill_signed_out_title", "vault.pill_account_out_title"],
  ]) {
    // The server's text only ever as the other half of the account's.
    assert.equal(text.split(`"${own}"`).length, text.split(`"${account}" : "${own}"`).length, own);
    assert.ok(text.includes(`"${account}"`), account);
  }
  for (const lang of ["en", "de", "es", "fr", "hi", "id", "ja", "ko", "zh-CN"]) {
    const texts = JSON.parse(read(`../i18n/${lang}.json`));
    for (const key of ["devices.account_out_title", "devices.account_out_info", "devices.this_pc_account_out", "twofactor.account_out",
      "vault.pill_account_out_title", "errors.account_signed_out", "account_keys.password_too_weak", "master_pw.ok_account"]) {
      assert.ok(texts[key] && !texts[key].includes("Passyble Server"), `${lang} ${key}`);
    }
  }
});

test("a new Passyble password is not called a master password", () => {
  for (const file of ["../views/account-keys.js", "../views/account-reset.js"]) {
    for (const call of read(file).match(/newPasswordFields\(t\("account_keys\.(new_)?password"\)[^;]*/g)) {
      assert.ok(call.includes("account: true"), call);
    }
  }
  assert.ok(read("../views/master-password-model.js").includes('account ? "master_pw.ok_account" : "master_pw.ok"'));
});

test("the add chooser has the same row, and its way back leads there", () => {
  const choose = source.slice(source.indexOf("\n  choose() {"), source.indexOf("async accountVault()"));
  assert.match(choose, /accountVaultRows\(\(\) => this\.choose\(\), \(title, text, onClick\) => tile\("user", title, text, onClick\)\)/);
});

test("only what the person can act on is said as the reason", () => {
  const part = source.slice(source.indexOf("const ACTIONABLE"), source.indexOf('/** "More options"'));
  const says = (e, key) => e === key;
  const reason = new Function("says", "t", `${part}; return accountReason;`)(says, (key) => key);
  assert.equal(reason("errors.account_vault_approval"), "onboarding.account_open_approve");
  assert.equal(reason("errors.teams_sign_in_again"), "errors.teams_sign_in_again");
  assert.equal(reason("error sending request: connection refused"), "onboarding.account_open_failed");
});

test("a vault that isn't the home one is not named Personal", () => {
  assert.ok(source.includes('vault.home ? t("onboarding.name_placeholder_first") : t("onboarding.account_open_another")'));
  assert.ok(source.includes("name: name.value() || unnamed,"));
});

test("Settings, the health tip and the Team rule name the account for its vault", () => {
  const settings = read("../views/settings.js");
  for (const key of ["settings.devices_account_title", "settings.devices_account_sub", "settings.account_security_info", "settings.account_activity_info", "account.title"]) {
    assert.ok(settings.includes(`"${key}"`), key);
  }
  assert.equal(masterTipDialog({ account_password: true, master_password_server: true }), "account");
  const health = read("../views/health.js");
  assert.ok(health.includes('account ? "health.account_password_tip" : "health.master_tip"'));
  assert.ok(read("../views/teams.js").includes('v.account ? "policy.violation_account_strength_sub"'));
});
