// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// "Sign in again" of a signed-out vault: a Passyble Server vault asks for the server's password, a vault in the Passyble
// account signs in to the account in the browser.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const source = readFileSync(new URL("../views/signin.js", import.meta.url), "utf8").replace(/\r\n/g, "\n");
const body = source.slice(source.indexOf("export async function openSignInAgainDialog")).replace("export ", "");

function run(vaults, answers = {}) {
  const seen = { calls: [], dialogs: [], toasts: [], done: 0 };
  const env = {
    invoke: async (cmd) => {
      seen.calls.push(cmd);
      if (cmd === "status") return { vaults };
      if (answers[cmd]) throw new Error(answers[cmd]);
      return {};
    },
    openChangePasswordDialog: (o) => seen.dialogs.push(o), toast: (text) => seen.toasts.push(text), t: (key) => key, errorText: (e) => e.message,
  };
  const open = new Function(...Object.keys(env), `${body}; return openSignInAgainDialog;`)(...Object.values(env));
  return open({ onDone: () => { seen.done += 1; } }).then(() => seen);
}

test("a vault on a Passyble Server asks for its password", async () => {
  const seen = await run([{ active: true, account_vault: null }]);
  assert.equal(seen.dialogs[0].signIn, true);
  assert.deepEqual(seen.calls, ["status"]);
});

test("a vault in the Passyble account signs in to the account, then syncs again", async () => {
  const seen = await run([{ active: false, account_vault: null }, { active: true, account_vault: "u-1/personal" }]);
  assert.deepEqual(seen.calls, ["status", "account_sign_in", "teams_refresh"]);
  assert.equal(seen.dialogs.length, 0);
  assert.equal(seen.done, 1);
});

test("cancelled says nothing, a failure says why", async () => {
  const vaults = [{ active: true, account_vault: "u-1/personal" }];
  assert.deepEqual((await run(vaults, { account_sign_in: "cancelled" })).toasts, ["account.waiting"]);
  const failed = await run(vaults, { account_sign_in: "no answer" });
  assert.deepEqual([failed.toasts, failed.done], [["account.waiting", "no answer"], 0]);
});
