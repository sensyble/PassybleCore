// System notifications (notify.rs) and the dot on Password health.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { breachWatch, healthButtonLabel } from "../views/health-model.js";

const read = (name) => readFileSync(new URL(name, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const LANGS = readdirSync(new URL("../i18n/", import.meta.url)).filter((f) => f.endsWith(".json"));

test("the dot counts what nobody has looked at, and the button says so", () => {
  assert.equal(breachWatch(null).unread, 0);
  assert.equal(breachWatch({ enabled: true, unread: 2, found: [] }).unread, 2);
  assert.equal(breachWatch({ enabled: true, unread: "x" }).unread, 0);
  assert.equal(healthButtonLabel(0), "Password health");
  assert.equal(healthButtonLabel(1), "Password health, 1 new find");
  assert.equal(healthButtonLabel(3), "Password health, 3 new finds");
});

test("a notification's text takes no name, title, vault or website", () => {
  for (const file of LANGS) {
    const texts = JSON.parse(read(`../i18n/${file}`));
    for (const [key, value] of Object.entries(texts).filter(([k]) => k.startsWith("notify."))) {
      const all = typeof value === "string" ? [value] : Object.values(value);
      const places = new Set(all.flatMap((s) => s.match(/\{\w+\}/g) || []));
      places.delete("{count}");
      // What auto-type did: one of the four fixed texts.
      if (key === "notify.generated_saved") places.delete("{what}");
      assert.deepEqual([...places], [], `${file} ${key}`);
    }
  }
});

test("Password health counts as read only while somebody is in front of it", () => {
  const health = read("../views/health.js");
  const mark = health.slice(health.indexOf("async markRead()"), health.indexOf("breachedItems()"));
  assert.match(mark, /!document\.hasFocus\(\)\) return;[\s\S]*invoke\("breach_watch_read"\)/);
  assert.match(health, /addEventListener\("focus", this\.onFocus\)/);
  assert.match(health, /removeEventListener\("focus", this\.onFocus\)/);
});

test("notifications have a switch, saved with the other settings", () => {
  const settings = read("../views/settings.js");
  assert.match(settings, /SAVED_FIELDS = \[[^\]]*"notifications"/);
  assert.match(settings, /notifications: this\.notifications\.checked/);
  assert.match(settings, /control: this\.notifications/);
});
