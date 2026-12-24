// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// The help and a few messages name buttons and settings: the words must be the ones on the screen, in every language.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const LANGS = ["en", "de", "es", "fr", "hi", "id", "ja", "ko", "zh-CN"];
const texts = Object.fromEntries(LANGS.map((lang) => [lang, JSON.parse(read(`../i18n/${lang}.json`))]));
const views = readdirSync(new URL("../views/", import.meta.url)).filter((f) => f.endsWith(".js") && f !== "help.js");
const screens = [...views.map((f) => read(`../views/${f}`)), read("../totp.js"), read("../main.js")].join("\n");

test("every label the help names is on a screen of the app", () => {
  const named = [...read("../views/help.js").matchAll(/\bt\("([^"]+)"/g)].map((m) => m[1]).filter((k) => !k.startsWith("help."));
  assert.ok(named.length > 20);
  for (const key of new Set(named)) assert.ok(screens.includes(`"${key}"`), `${key} is only in the help`);
});

test("what the help sends people to on the welcome screen is behind Open a vault", () => {
  const onboarding = read("../views/onboarding.js");
  const start = onboarding.indexOf("  openChoices() {");
  const choices = onboarding.slice(start, onboarding.indexOf("\n  }\n", start));
  assert.match(onboarding, /t\("onboarding\.tile_open"\), t\("onboarding\.tile_open_text"\), \(\) => this\.openChoices\(\)/);
  const named = [...read("../views/help.js").matchAll(/toOpen\(t\("([^"]+)"\)\)/g)].map((m) => m[1]);
  assert.deepEqual(named, ["vaults.sign_in_server", "onboarding.google_restore", "onboarding.open_file", "onboarding.more_options"]);
  for (const key of [...named, "onboarding.webdav"]) assert.ok(choices.includes(`t("${key}")`), key);
});

test("messages that name a button use its words", () => {
  const quoted = [
    ["errors.file_exists", "onboarding.open_file"],
    ["errors.too_late_undo_vault", "vault.add_vault"],
    ["settings.keep_list_info", "tray.lock_completely"],
    ["prompt.cli_note", "prompt.cli_allow_until_lock"],
    ["help.checklist_info", "help.show_again"],
    ["help.import_2", "import.title"],
  ];
  for (const lang of LANGS) {
    for (const [text, label] of quoted) assert.ok(texts[lang][text].includes(texts[lang][label]), `${lang} ${text}: ${texts[lang][label]}`);
  }
});

test("no reset email: the same way out for every address, whatever the server answered", () => {
  const signin = read("../views/signin.js");
  assert.match(signin, /text: t\("signin\.check_email_hint"\)/);
  assert.match(texts.en["signin.check_email_hint"], /spam folder\. The server may not be able to send email: ask your Passyble Server admin to reset your password\.$/);
  for (const lang of LANGS) {
    assert.ok(!texts[lang]["signin.check_email_hint"].includes("{"), lang);
    if (lang !== "en") assert.notEqual(texts[lang]["signin.check_email_hint"], texts.en["signin.check_email_hint"], lang);
  }
});
