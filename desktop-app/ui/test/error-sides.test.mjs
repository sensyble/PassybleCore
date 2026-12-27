// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// Whose side an error is on (error-sides.js), in any language and inside other messages, and what follows from it: the
// colour, "Report this problem", what a report may quote, and silence after a cancel.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";

import { isCancelText, isRed, offlineWords, reportable, SIDES, sideOf } from "../error-sides.js";
import { asMessage, friendlyError, isCancelled, says, withoutStop } from "../errors.js";
import { setCatalog, t, tn } from "../i18n.js";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const catalogs = new Map(readdirSync(new URL("../i18n/", import.meta.url)).filter((f) => f.endsWith(".json")).map((f) => [f.slice(0, -5), JSON.parse(read(`../i18n/${f}`))]));
const core = (lang) => JSON.parse(read(`../../../core/locales/${lang}.json`));
const en = catalogs.get("en");
const inEach = (f) => {
  for (const [lang, catalog] of catalogs) {
    setCatalog(lang, catalog, en, core(lang));
    f(lang);
  }
  setCatalog("en", en, en, core("en"));
};
inEach(() => {});
console.warn = () => {};

test("every listed text exists, on one side only, and Rust sends the core's", () => {
  const keys = Object.values(SIDES).flat();
  assert.equal(new Set(keys).size, keys.length, "a text is on one side");
  const texts = core("en");
  for (const key of keys) assert.ok(key.startsWith("core:") ? key.slice(5) in texts : key in en, key);
  const sent = /const CORE_SHOWN: &\[&str\] = &\[\n([^\]]*)\];/.exec(read("../../src-tauri/src/i18n.rs"))[1];
  assert.deepEqual([...sent.matchAll(/"([^"]+)"/g)].map((m) => m[1]).sort(), keys.filter((k) => k.startsWith("core:")).map((k) => k.slice(5)).sort());
});

test("a message is recognised in every language, filled in and inside another one", () => {
  inEach((lang) => {
    assert.equal(sideOf(t("errors.generic")), "us", lang);
    assert.equal(sideOf(t("sync.failed_one", { vault: "Home", reason: withoutStop(t("errors.our_service_problem")) })), "us", lang);
    assert.equal(sideOf(t("errors.server_problem_host", { host: "nas.home" })), "other", lang);
    assert.equal(sideOf(t("errors.name_busy", { name: "Google" })), "other", lang);
    assert.equal(sideOf(t("errors.cant_reach_host", { host: "nas.home:8443" })), "nobody", lang);
    assert.equal(sideOf(t("quickaccess.no_password")), "quiet", lang);
    for (const mine of ["errors.wrong_master_password", "errors.wrong_sign_in", "errors.google_storage_full", "errors.teams_bad_email", "errors.certificate_changed", "errors.certificate_untrusted", "errors.update_signature", "errors.teams_fingerprint_mismatch"]) {
      assert.equal(sideOf(t(mine)), null, `${lang} ${mine}`);
    }
    assert.equal(sideOf(tn("errors.too_many_attempts_minutes", 5)), null, lang);
    // pass-core's text as errors.rs hands it on: no action label, a capital, a stop.
    const lost = core(lang)["net.connection_lost"].replace("{action}: ", "");
    assert.equal(sideOf(`${lost[0].toUpperCase()}${lost.slice(1)}.`), "nobody", lang);
  });
});

test("no listed text looks like another side's, in any language", () => {
  inEach((lang) => {
    const own = core(lang);
    for (const [side, keys] of Object.entries(SIDES)) {
      for (const key of keys) {
        const text = key.startsWith("core:") ? own[key.slice(5)].replace("{action}: ", "") : t(key);
        assert.equal(sideOf(text.replace(/\{\w+\}/g, "Example")), side, `${lang} ${key}`);
      }
    }
  });
});

test("only a fault of ours can be reported, and only its fixed text", () => {
  inEach((lang) => {
    assert.equal(reportable(t("errors.generic")), t("errors.generic"), lang);
    const about = `Bank of Alex, C:\\Users\\alex\\Bank.vault, alex@example.com: ${t("errors.our_service_problem")}`;
    assert.equal(reportable(about), t("errors.our_service_problem"), lang);
    for (const key of ["errors.wrong_master_password", "errors.offline", "errors.google_busy", "errors.nothing_to_copy", "errors.vault_locked"]) assert.equal(reportable(t(key)), null, `${lang} ${key}`);
    assert.equal(reportable(t("errors.server_problem_host", { host: "nas.home" })), null, lang);
  });
  assert.equal(reportable("Something nobody listed"), null);
  // What is filled into a fault of ours never reaches the report.
  for (const key of SIDES.us) assert.doesNotMatch(reportable(t(key)) || "", /\{/, key);
});

test("red is for mistakes, warnings and faults of ours", () => {
  assert.ok(isRed(t("errors.generic")) && isRed(t("errors.wrong_master_password")) && isRed(t("errors.certificate_changed")));
  assert.ok(!isRed(t("errors.offline")) && !isRed(t("errors.hello_failed")) && !isRed(t("errors.nothing_to_copy")));
});

test("a cancel is never told back, another failure is", () => {
  inEach((lang) => {
    for (const e of ["cancelled", new Error("cancelled"), t("errors.hello_cancelled"), t("errors.hello_verification_cancelled"), t("errors.google_cancelled")]) {
      assert.equal(friendlyError(e), "", lang);
      assert.ok(isCancelled(e), lang);
    }
    for (const key of ["errors.hello_failed", "errors.hello_invalidated", "errors.google_failed"]) assert.ok(friendlyError(t(key)), `${lang} ${key}`);
    // Half done: the vault opened, but Windows Hello isn't set up. That they must know.
    assert.ok(!isCancelText(t("warnings.hello_set_up_again", { error: t("errors.hello_cancelled") })), lang);
  });
  for (const e of ["", null, undefined, "wrong master password"]) assert.equal(isCancelled(e), false, String(e));
});

test("offline is nobody's when the system says so", () => {
  inEach((lang) => {
    const offline = withoutStop(t("errors.offline"));
    assert.ok(offlineWords(t("errors.cant_reach_ours"), true).startsWith(offline), lang);
    const wrapped = t("sync.failed_one", { vault: "Home", reason: withoutStop(t("errors.cant_reach_host", { host: "nas.home" })) });
    assert.equal(offlineWords(wrapped, true), t("sync.failed_one", { vault: "Home", reason: offline }), lang);
    assert.equal(offlineWords(wrapped, false), wrapped, lang);
    // A server on this PC needs no network, and other errors stay.
    const here = t("errors.cant_reach_host", { host: "localhost:8443" });
    assert.equal(offlineWords(here, true), here, lang);
    assert.equal(offlineWords(t("errors.our_service_problem"), true), t("errors.our_service_problem"), lang);
  });
});

test("says: the same text whatever its final stop, in any language", () => {
  inEach((lang) => {
    assert.ok(says(friendlyError(t("errors.wrong_master_password")), "errors.wrong_master_password"), lang);
    assert.ok(says(new Error(`${withoutStop(t("errors.enter_master_password"))}.`), "errors.enter_master_password"), lang);
    assert.ok(!says(t("errors.wrong_sign_in"), "errors.wrong_master_password"), lang);
  });
});

// lib.js needs a page: its functions run here with just enough of one.
const lib = read("../lib.js");
const fn = (name) => lib.slice(lib.search(new RegExp(`^(export )?function ${name}\\(`, "m"))).split("\n}\n")[0].replace(/^export /, "") + "\n}\n";
function page(reporter) {
  const h = (tag, props = {}, ...kids) => ({ tag, cls: props.class || "", text: props.text || "", click: props.on && props.on.click, kids: kids.flat(Infinity).filter(Boolean), append(...more) { this.kids.push(...more.flat(Infinity).filter(Boolean)); }, remove() {} });
  const mount = (el, ...kids) => { el.kids = kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false && k !== ""); };
  const shown = [];
  const host = { append: (el) => shown.push(el) };
  const src = `let toastHost = host; const grouped = new Map(); const problemReporter = reporter;
${lib.match(/^export const errorText = .*$/m)[0].replace("export ", "")}
${["toast", "errorParts", "showError", "errorNote", "errorBanner"].map(fn).join("\n")}
return { toast, showError, errorNote, errorBanner };`;
  const api = new Function("host", "reporter", "h", "mount", "t", "icon", "asMessage", "friendlyError", "isCancelText", "isRed", "reportable", "sideOf", "setTimeout", "clearTimeout", src)(
    host, reporter, h, mount, t, () => null, asMessage, friendlyError, isCancelText, isRed, reportable, sideOf, () => 0, () => {});
  return { ...api, h, shown };
}
const buttons = (el) => [el, ...el.kids.flatMap((k) => (k && k.kids ? buttons(k) : []))].filter((k) => k.tag === "button" && k.text === t("support.report") || (k.kids || []).includes(t("support.report")));

test("toasts: ours offers the report, the rest doesn't, neutral isn't red, a cancel isn't there", () => {
  const reported = [];
  const p = page((m) => reported.push(m));
  p.toast(t("errors.generic"), "error");
  p.toast(t("errors.wrong_master_password"), "error");
  p.toast(t("errors.google_busy"), "error");
  p.toast(t("errors.nothing_to_copy"), "error");
  p.toast(t("errors.hello_cancelled"), "error");
  p.toast(friendlyError("cancelled"), "error");
  assert.deepEqual(p.shown.map((el) => [/\berror\b/.test(el.cls), buttons(el).length]), [[true, 1], [true, 0], [false, 0], [false, 0]]);
  buttons(p.shown[0])[0].click();
  assert.deepEqual(reported, [t("errors.generic")]);
});

test("lines, notes and banners follow the side too", () => {
  const p = page(() => {});
  const line = p.h("div");
  p.showError(line, t("errors.wrong_master_password"));
  assert.deepEqual(line.kids, [t("errors.wrong_master_password")]);
  p.showError(line, t("errors.server_problem_host", { host: "nas.home" }));
  assert.deepEqual([line.kids.length, line.kids[0].cls], [1, "error-text calm"]);
  p.showError(line, t("errors.generic"));
  assert.equal(buttons(line).length, 1);
  p.showError(line, "cancelled");
  assert.deepEqual(line.kids, []);
  assert.equal(p.errorBanner(t("errors.generic")).cls, "banner error");
  assert.equal(p.errorBanner(t("errors.offline")).cls, "banner warn");
  assert.equal(p.errorBanner(t("errors.sync_not_set_up")).cls, "banner");
  assert.equal(p.errorBanner("cancelled"), null);
  // A small window has no support form: the text alone.
  assert.equal(buttons(page(null).errorBanner(t("errors.generic"))).length, 0);
});

test("the report never quotes the message itself", () => {
  const support = read("../views/support.js");
  assert.match(support, /problemMessage\(reportable\(message\) \|\| t\("errors\.generic"\)\)/);
  assert.match(read("../views/settings.js"), /problem = reportable\(status\.last_error\)/);
});

test("the views show errors through the functions that know the sides", () => {
  for (const file of readdirSync(new URL("../views/", import.meta.url)).filter((f) => f.endsWith(".js"))) {
    const src = read(`../views/${file}`);
    assert.doesNotMatch(src, /class: "(banner error|error-text)", text: errorText\(/, file);
    assert.doesNotMatch(src, /\berror\.textContent = errorText\(/, file);
  }
});
