// What a search without matches says about vaults that aren't open, and a failed sync about its reason.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { closedVaults } from "../views/vault-where-model.js";

const read = (name) => readFileSync(new URL(name, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const part = (code, from, to) => code.slice(code.indexOf(from), code.indexOf(to, code.indexOf(from)));

test("the vaults a search leaves out: neither the active one nor one open beside it", () => {
  const vaults = [{ id: "a", vault_id: "v0", active: true }, { id: "b", vault_id: "v1" }, { id: "c", vault_id: "v2" }, { id: "d", vault_id: null }];
  assert.deepEqual(closedVaults(vaults, [{ id: "v0" }, { id: "v1" }]).map((v) => v.id), ["c", "d"]);
  assert.deepEqual(closedVaults(vaults.slice(0, 1), [{ id: "v0" }]), []);
  assert.deepEqual(closedVaults(null, null), []);
});

test("no matches: the main window and Quick access name the vaults left out", () => {
  const none = part(read("../views/vault.js"), "  noMatches() {", "\n  }\n");
  assert.match(none, /closedVaults\(this\.status && this\.status\.vaults, this\.openVaults\)/);
  assert.match(none, /tn\("vault\.not_searched", closed\.length\)/);
  assert.match(none, /openVaultMenu\(action\)/);
  assert.match(read("../quickaccess.js"), /tn\("vault\.not_searched", closedVaults\)/);
});

test("a sync the user asked for says why it failed, with the way to its settings", () => {
  const vault = read("../views/vault.js");
  for (const name of ["  async syncAll() {", "  async syncNow() {"]) {
    assert.match(part(vault, name, "\n  }\n"), /catch \(e\) \{[\s\S]*this\.syncFailed\(text\);/, name);
  }
  assert.match(part(vault, "  syncFailed(text) {", "\n  }\n"), /showSettings\(\{ section: "sync" \}\)[\s\S]*toast\(text, "error"/);
});

test("one note above the list at a time, a Team's rule first", () => {
  const css = read("../styles.css");
  assert.match(css, /\.side-note:not\(\[hidden\]\) ~ \.side-note \{ display: none; \}/);
  const vault = read("../views/vault.js");
  const order = ["this.ruleCard,", "this.linkOffer,", "this.offer,", "this.localReminder.el,", "this.mergeHint,", "this.selectBar,"].map((s) => vault.indexOf(`          ${s}`));
  assert.ok(order.every((at, i) => at > 0 && (i === 0 || at > order[i - 1])), String(order));
  assert.equal((vault.match(/class: "side-note"/g) || []).length, 4);
});
