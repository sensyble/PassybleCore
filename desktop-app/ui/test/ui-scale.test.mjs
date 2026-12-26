// Keeps the windows on one scale (styles.css `:root`) and one set of words. A new text size, corner,
// line weight, colour or banned word fails here; a real exception goes on the list with its reason.
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";

const ui = new URL("../", import.meta.url);
const read = (path) => readFileSync(new URL(path, ui), "utf8").replace(/\r\n/g, "\n");
const SHEETS = ["styles.css", "views/editor.css"];

/** Every declaration as `{ file, selector, prop, value }`, comments left out; at-rules only wrap. */
function declarations(file) {
  const css = read(file).replace(/\/\*[\s\S]*?\*\//g, "");
  const out = [];
  for (const [, selector, body] of css.matchAll(/([^{};]+)\{([^{}]*)\}/g)) {
    // Data URLs hold ";" and ":" of their own.
    for (const part of body.replace(/url\("[^"]*"\)/g, "url()").split(";")) {
      const at = part.indexOf(":");
      if (at > 0) out.push({ file, selector: selector.trim().replace(/\s+/g, " "), prop: part.slice(0, at).trim(), value: part.slice(at + 1).trim() });
    }
  }
  return out;
}

const all = SHEETS.flatMap(declarations);
const where = (d) => `${d.file}: ${d.selector} { ${d.prop}: ${d.value} }`;
const isToken = (d) => d.prop.startsWith("--");
const refused = (list) => assert.deepEqual(list.map(where), []);

test("the sheets are read", () => {
  assert.ok(all.length > 2000, `${all.length} declarations`);
});

test("text sizes come from the --fs tokens", () => {
  const SIZE_OK = [
    [/\.wordmark$/, "the logo is drawn text"],
    [/^\.tb-glyph$/, "the Windows caption glyphs have the system's own size"],
  ];
  refused(all.filter((d) => /^font(-size)?$/.test(d.prop) && /\d(px|rem|em|pt)\b/.test(d.value) && !SIZE_OK.some(([re]) => re.test(d.selector))));
});

test("corners come from the --r tokens", () => {
  // 0 (joined edges) and 50% (round) aren't on the scale but aren't sizes either.
  refused(all.filter((d) => /^border(-\w+)*-radius$/.test(d.prop) && !d.value.split(/\s+/).every((v) => /^(0|50%|inherit|var\(--r-[a-z]+\))$/.test(v))));
});

test("weights are 400, 500, 600 or 700, lines 1.75, 2 or 2.5", () => {
  refused(all.filter((d) => d.prop === "font-weight" && d.selector !== "@font-face" && !/^(400|500|600|700|inherit)$/.test(d.value)));
  refused(all.filter((d) => d.prop === "stroke-width" && !/^(1\.75|2|2\.5)$/.test(d.value)));
});

test("colours are named once, in the tokens", () => {
  const COLOUR_OK = [
    [/qr|site-icon|print-sheet/, "a QR code, a site's own icon and paper are black on white in both themes"],
    [/^\.tb-btn\.tb-close:/, "the red of the Windows close button"],
  ];
  refused(all.filter((d) => !isToken(d) && d.prop !== "box-shadow" && /#[0-9a-f]{3,8}\b|\b(rgb|hsl)a?\(/i.test(d.value) && !COLOUR_OK.some(([re]) => re.test(d.selector))));
});

test("the brand blue is the top bar's New button, nothing else", () => {
  // The owner's exception (2026-11-26, UI-RULES.md): the one blue in the app.
  const NEW_BUTTON = /^\.titlebar \.btn\.new-item\b/;
  const uses = all.filter((d) => !isToken(d) && /var\(--brand\b/.test(d.value));
  assert.ok(uses.length > 0, "the New button is blue");
  refused(uses.filter((d) => !d.selector.split(",").every((one) => NEW_BUTTON.test(one.trim()))));
  refused(all.filter((d) => isToken(d) && !d.prop.startsWith("--brand") && /var\(--brand\b|#2563eb|#1d4ed8|#1e40af/i.test(d.value)));
  for (const dir of ["", "views/"]) {
    for (const file of readdirSync(new URL(dir || "./", ui)).filter((f) => /\.(js|html)$/.test(f))) {
      assert.doesNotMatch(read(dir + file), /--brand\b|#2563eb|#1d4ed8|#1e40af/i, dir + file);
    }
  }
});

test("every token in use is defined", () => {
  const defined = new Set(all.filter(isToken).map((d) => d.prop));
  // Set from JavaScript.
  const missing = new Set();
  for (const d of all) for (const [, name, fallback] of d.value.matchAll(/var\((--[\w-]+)(\s*,)?/g)) if (!defined.has(name) && !fallback) missing.add(name);
  assert.deepEqual([...missing], []);
});

// ---- words

const languages = readdirSync(new URL("i18n/", ui)).filter((f) => f.endsWith(".json"));
function texts(file) {
  const out = [];
  for (const [key, value] of Object.entries(JSON.parse(read(`i18n/${file}`)))) {
    if (key === "_meta") continue;
    for (const text of typeof value === "string" ? [value] : Object.values(value)) if (typeof text === "string") out.push([key, text]);
  }
  return out;
}
const native = /^(menu|tray)\./; // The system's own menus keep the system's style.

test("English uses one word for one thing", () => {
  const BANNED = [
    [/e-mail/i, "email"],
    [/\bretry\b/i, "Try again"],
    [/one-time code|two-factor code|two-factor authentication/i, "2FA code, two-factor sign-in"],
    [/\buser name/i, "username"],
    [/ to Trash\b/, "trash, small in a sentence"],
    [/Developer Mode|Quick Access/, "Developer mode, Quick access"],
    [/organis|recognis|licence\b/i, "American spelling"],
    [/\bplease\b|\bsorry\b/i, "plain words"],
    [/!/, "no exclamation marks"],
    [/Settings, [A-Z]/, "Settings → Vaults"],
    [/admin(-assisted)? recovery/i, "account recovery"],
  ];
  const found = texts("en.json").filter(([key]) => !native.test(key)).flatMap(([key, text]) => BANNED.filter(([re]) => re.test(text)).map(([, use]) => `${key}: ${text} (${use})`));
  assert.deepEqual(found, []);
});

test("a translation keeps to one word for one thing", () => {
  // The word that lost, and the one every text uses.
  const SPLIT = {
    "de.json": [[/Zwei-Faktor-Authentifizierung/, "Zwei-Faktor-Anmeldung"], [/Admin-Hilfe/, "Kontowiederherstellung"]],
    "es.json": [[/autenticación en dos pasos/, "inicio de sesión en dos pasos"], [/recuperación asistida/i, "recuperación de cuenta"]],
    "fr.json": [[/deux facteurs/, "validation en deux étapes"], [/récupération assistée/i, "récupération du compte"]],
    "hi.json": [[/प्रमाणीकरण|यूज़रनेम|यूज़र नाम/, "दो-चरणीय साइन इन, उपयोगकर्ता नाम"], [/एडमिन की मदद से रिकवरी|एडमिन रिकवरी(?! मंज़ूर)/, "खाता रिकवरी"]],
    "id.json": [[/\bpasskey/i, "kunci sandi"], [/pemulihan (dengan bantuan )?admin/i, "pemulihan akun"]],
    "ja.json": [[/安全なメモ|項目/, "セキュアノート, アイテム"], [/管理者による復旧/, "アカウント復旧"]],
    "ko.json": [[/관리자 (지원 )?복구/, "계정 복구"]],
    "zh-CN.json": [[/保管库|保险库|恢复代码/, "密码库, 恢复码"], [/管理员(协助)?恢复/, "账户恢复"]],
  };
  for (const [file, words] of Object.entries(SPLIT)) {
    const found = texts(file).filter(([key]) => !native.test(key)).flatMap(([key, text]) => words.filter(([re]) => re.test(text)).map(([, use]) => `${key}: ${text} (${use})`));
    assert.deepEqual(found, [], file);
  }
});

test("removing a vault here and deleting it everywhere aren't mixed up", () => {
  // The two texts had changed places in every translation. The long one tells of the undo.
  for (const file of languages) {
    const all = Object.fromEntries(texts(file));
    assert.ok(all["settings.remove_here_info"].length > 2 * all["settings.delete_account_value"].length, file);
  }
});

test("three dots only while something runs, one character", () => {
  const RUNNING = /working|waiting|creating|testing|loading|checking|connecting|unlocking|looking|syncing|installing|downloading|backing_up|scanning|confirm_hello|recording|updating|request_/;
  const INSIDE = {
    "trust.compare": "stands for the rest of a fingerprint",
    "extsetup.ff_load_text": "Firefox's own button",
  };
  for (const file of languages) {
    const found = texts(file).filter(([key, text]) => /\.\.\.|…/.test(text) && !native.test(key) && !INSIDE[key] && (/\.\.\./.test(text) || !RUNNING.test(key)));
    assert.deepEqual(found, [], file);
  }
});

test("quotes are the language's own", () => {
  // The characters Windows refuses in a file name.
  const found = languages.flatMap((file) => texts(file).filter(([key, text]) => text.includes('"') && key !== "attachments.name_invalid").map(([key]) => `${file} ${key}`));
  assert.deepEqual(found, []);
});

test("an error of one sentence has no full stop, of two has both", () => {
  const multi = (s) => /[.?!]["”)]?\s+\S/.test(s.replace(/\.$/, ""));
  const found = texts("en.json").filter(([key, text]) => key.startsWith("errors.") && !/\}$/.test(text) && (multi(text) ? !/[.?!]$/.test(text) : /[^.]\.$/.test(text)));
  assert.deepEqual(found, []);
});
