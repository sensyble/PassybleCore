// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// What the windows show for an error: own sentences as they are, known core texts mapped, and
// nothing technical (exceptions, transport errors, OS errors, HRESULTs) ever on screen.
import assert from "node:assert/strict";
import test from "node:test";

import { asMessage, friendlyError, LOCKED_ERROR, withoutStop } from "../errors.js";
import { t } from "../i18n.js";

const GENERIC = t("errors.generic");

// The detail goes to the console; keep the test output quiet.
console.warn = () => {};

test("sentences from Rust and the windows are shown as they are", () => {
  assert.equal(friendlyError(t("errors.file_not_saved")), t("errors.file_not_saved"));
  assert.equal(friendlyError(new Error(t("errors.password_too_short"))), t("errors.password_too_short"));
  const missing = t("errors.path_missing", { path: "C:\\Users\\me\\Documents\\pass.vault" });
  assert.equal(friendlyError(missing), missing);
  assert.equal(friendlyError(t("errors.cant_reach_host", { host: "[::1]:8443" })), t("errors.cant_reach_host", { host: "[::1]:8443" }));
});

test("known core and agent texts are mapped", () => {
  assert.equal(friendlyError(LOCKED_ERROR), t("errors.vault_locked"));
  assert.equal(friendlyError("wrong master password"), t("errors.wrong_master_password"));
  assert.equal(
    friendlyError("network error: sign in: https://pass.example.com/api: Dns Failed"),
    t("errors.cant_reach_host", { host: "pass.example.com" }),
  );
  // An error kind of pass-core's `PassError` in front of its text goes, whatever the text is.
  assert.equal(friendlyError("crypto failure: this passkey is damaged and can't be used"), "This passkey is damaged and can't be used");
  assert.equal(friendlyError("network error: the server is busy. Try again in a few minutes"), "The server is busy. Try again in a few minutes.");
});

test("technical text never reaches the screen", () => {
  for (const raw of [
    new TypeError("Cannot read properties of undefined (reading 'id')"),
    new ReferenceError("foo is not defined"),
    "invalid args `email` for command `google_sign_in`: command google_sign_in missing required key email",
    "command google_drive_vaults not found",
    "Access is denied. (os error 5)",
    "WebAuthNPluginAddAuthenticator: The parameter is incorrect. (0x80070057)",
    "called `Option::unwrap()` on a `None` value",
    "serde_json::Error: expected value at line 1 column 1",
    "failed to deserialize: std::io::Error",
    undefined,
    null,
    {},
    "",
  ]) {
    assert.equal(friendlyError(raw), GENERIC, String(raw && raw.message ? raw.message : raw));
  }
});

test("asMessage: one sentence loses its full stop, two keep theirs", () => {
  assert.equal(asMessage("Wrong master password."), "Wrong master password");
  assert.equal(asMessage("Wrong master password"), "Wrong master password");
  assert.equal(asMessage("The server is busy. Try again."), "The server is busy. Try again.");
  assert.equal(asMessage("Passyble 0.2.0 can't open pass.example.com."), "Passyble 0.2.0 can't open pass.example.com");
  assert.equal(asMessage("マスターパスワードが違います。"), "マスターパスワードが違います");
  assert.equal(asMessage("サーバーが混み合っています。もう一度お試しください。"), "サーバーが混み合っています。もう一度お試しください。");
  assert.equal(asMessage("पासवर्ड गलत है।"), "पासवर्ड गलत है");
  assert.equal(asMessage(null), "");
});

test("a message about a server starts with its host as it is", () => {
  assert.equal(friendlyError(t("errors.server_problem_host", { host: "nas.home" })), t("errors.server_problem_host", { host: "nas.home" }));
  assert.equal(friendlyError("the server is busy"), "The server is busy");
});

test("two sentences inside another message end with a stop, in its script", () => {
  assert.equal(asMessage("Couldn't sync Home: This PC is offline. Connect to the internet"), "Couldn't sync Home: This PC is offline. Connect to the internet.");
  assert.equal(asMessage("サーバーが混み合っています。もう一度お試しください"), "サーバーが混み合っています。もう一度お試しください。");
  assert.equal(asMessage("Saved to “Home”. Open “Home.”"), "Saved to “Home”. Open “Home.”");
});

test("withoutStop: an error that goes inside another message", () => {
  assert.equal(withoutStop("The server is busy. Try again."), "The server is busy. Try again");
  assert.equal(withoutStop("Waiting..."), "Waiting...");
  assert.equal(withoutStop(undefined), "");
});
