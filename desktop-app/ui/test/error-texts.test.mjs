// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// The rules of Features/design-review/ERRORS.md that a machine can check, for the desktop's texts, the Linux and macOS
// wording and pass-core's texts: no developer words, no numbers of a protocol, no scolding, not too long, and a typo's
// hint that fits the device.
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

const dir = (path) => fileURLToPath(new URL(path, import.meta.url));
const DESKTOP = dir("../i18n/");
const CORE = dir("../../../core/locales/");
const OVERLAYS = [dir("../../../../Linux/i18n/"), dir("../../../../macOS/i18n/")].filter((d) => existsSync(d));
const load = (path) => JSON.parse(readFileSync(path, "utf8"));
const languages = (d) => readdirSync(d).filter((f) => f.endsWith(".json"));
const forms = (catalog) => Object.entries(catalog).flatMap(([key, v]) => (key === "_meta" ? [] : (typeof v === "string" ? [v] : Object.values(v)).map((text) => [key, text])));

/** Keys that say why something didn't happen. */
const isError = (key) => /^errors\./.test(key)
  || /(^|[._])(error|failed|wrong|invalid|missing|mismatch|cant|cannot|expired|gone|refused|unreadable|unavailable|unsupported|damaged)(_|\.|$)/.test(key)
  || /^(warnings|account_keys\.(wrong|bad|changed_meanwhile|request|try|not_|no_|approval_mismatch))/.test(key)
  || /^support\.err_/.test(key);
// Everything pass-core says except names and labels.
const isCoreText = (key) => !/^(action|kind|import\.(field|title|format|encrypted_kind)|merge|policy\.strength)[._]/.test(key);
/** Not messages: labels of the activity log, where "Failed sign-in" is what happened. */
const LABELS = /^security\./;

const BANNED = [
  /\binvalid\b/i, /\bfail(ed|ure)?\b/i, /\bparameters?\b/i, /\bauthentication\b/i, /\bunexpected\b/i, /\bnull\b/i, /\bundefined\b/i,
  /\boops\b/i, /\bplease\b/i, /\bsorry\b/i, /something went wrong/i, /\billegal\b/i, /\byou must\b/i, /\bHRESULT\b/, /\b0x[0-9a-f]+/i,
  /\b(HTTP|status|error)( code)? \d/i, /\b(40[0-9]|41[0-9]|42[0-9]|50[0-4])\b(?! (lines|characters))/,
];
/** A stop that shouts, in any script. ("Yahoo!" and the like aren't in these texts.) */
const SHOUT = /[!\u00a1\uff01]/;

/** Warnings that keep their full meaning (section 2, "Security stays sharp"), and what must be said about lost access. */
const MAY_BE_LONG = new Set([
  "errors.certificate_changed", "errors.certificate_changed_short", "emergency.kem_downgrade",
  "teams.notice_key_failed", "teams.notice_key_failed_unnamed",
]);
const MAX = 200;
/** The other languages say the same in more letters. */
const MAX_OTHER = 300;

const sentences = (text) => text.replace(/\{[^}]*\}/g, "x").replace(/\.(json|csv|kdbx)\b/gi, "").split(/[.?!\u3002\u0964\uff1f](?=\s|$|[\u3040-\u9fff\u201d])/).filter((s) => s.trim()).length;

function check(catalog, name, wanted, english) {
  const problems = [];
  for (const [key, text] of forms(catalog)) {
    if (!wanted(key) || LABELS.test(key)) continue;
    const at = `${name} ${key}: ${JSON.stringify(text)}`;
    if (SHOUT.test(text)) problems.push(`shouts: ${at}`);
    if (/\b(HTTP|HRESULT|0x[0-9a-f]+)\b(?!:\/\/)/i.test(text.replace(/https?:\/\//g, ""))) problems.push(`technical: ${at}`);
    if (english) {
      for (const word of BANNED) if (word.test(text)) problems.push(`${word}: ${at}`);
      if (!MAY_BE_LONG.has(key) && text.length > MAX) problems.push(`${text.length} characters: ${at}`);
      if (!MAY_BE_LONG.has(key) && sentences(text) > 4) problems.push(`${sentences(text)} sentences: ${at}`);
    } else if (!MAY_BE_LONG.has(key) && text.length > MAX_OTHER) problems.push(`${text.length} characters: ${at}`);
  }
  return problems;
}

test("the desktop's errors follow the rules, in every language", () => {
  const problems = languages(DESKTOP).flatMap((f) => check(load(DESKTOP + f), f, isError, f === "en.json"));
  assert.deepEqual(problems, []);
});

test("the Linux and macOS wording of errors follows the rules", () => {
  const problems = OVERLAYS.flatMap((d) => languages(d).flatMap((f) => check(load(d + f), d + f, isError, f === "en.json")));
  assert.deepEqual(problems, []);
});

test("pass-core's texts follow the rules, in every language", () => {
  const problems = languages(CORE).flatMap((f) => check(load(CORE + f), `core/${f}`, isCoreText, f === "en.json"));
  assert.deepEqual(problems, []);
});

test("Caps Lock only where a computer is meant and a password was typed", () => {
  // pass-core also speaks on phones, where there is no such key.
  const CAPS = /caps ?lock|feststelltaste|bloqueo de may\u00fasculas|verr\. maj|\u5927\u5199\u9501\u5b9a/i;
  for (const f of languages(CORE)) for (const [key, text] of forms(load(CORE + f))) assert.doesNotMatch(text, CAPS, `core/${f} ${key}`);
  for (const f of languages(DESKTOP)) {
    for (const [key, text] of forms(load(DESKTOP + f))) {
      if (CAPS.test(text)) assert.match(key, /password|wrong_sign_in|caps_lock/, `${f} ${key}`);
    }
  }
});

test("the texts of Linux and macOS never speak of a PC", () => {
  for (const d of OVERLAYS) {
    const en = load(`${d}en.json`);
    for (const key of Object.keys(load(`${DESKTOP}en.json`)).filter((k) => /^errors\.(cant_reach|offline|update_unreachable)/.test(k))) {
      assert.ok(en[key], `${d}: ${key}`);
      for (const f of languages(d)) assert.doesNotMatch(String(load(d + f)[key]), /\bPC\b/, `${d}${f} ${key}`);
    }
  }
});

test("each side says whose it is", () => {
  const en = load(`${DESKTOP}en.json`);
  for (const key of ["our_service_problem", "teams_unexpected_answer", "google_api_disabled", "google_client_rejected", "update_no_info", "cant_reach_ours", "update_unreachable"]) {
    assert.match(en[`errors.${key}`], /\bour side\b/, key);
  }
  for (const key of ["server_problem_host", "server_busy_host", "server_refused_host", "server_answer_host", "webdav_refused", "cant_reach_host"]) assert.match(en[`errors.${key}`], /\{host\}/, key);
  assert.match(en["errors.generic"], /not something you did/);
  // A wrong sign-in never says which part was wrong.
  assert.match(en["errors.wrong_sign_in"], /username, email or password/);
  assert.match(en["account_keys.wrong_password"], /password or Secret Key/);
});
