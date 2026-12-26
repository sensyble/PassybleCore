// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// A login that was just added is in the list, a search says what the filter keeps out, and "Save in" is in sight.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const source = read("../views/vault.js");
const method = (name) => {
  const start = source.indexOf(`\n  ${name}(`) + 1;
  assert.ok(start > 0, name);
  return source.slice(start, source.indexOf("\n  }\n", start) + 4);
};
const make = new Function(`return { get query() { return this.search.value; }, set query(text) { this.search.value = text; }, ${method("async revealAdded")}, ${method("outsideFilter")} };`);

function view({ all, search = "", filter = null }) {
  const v = Object.assign(make(), {
    search: { value: search },
    itemsQuery: search,
    filter,
    reloads: 0,
    find() { this.items = all.filter((i) => i.title.includes(this.search.value)); this.itemsQuery = this.search.value; },
    visibleItems() { return this.items.filter((i) => !this.filter || i.kind === this.filter); },
    filterParts() { return this.filter ? [this.filter] : []; },
    clearFilters() { this.filter = null; },
    async reload() { this.reloads += 1; this.find(); },
  });
  v.find();
  return v;
}
const all = [{ id: "a", title: "Acme", kind: "login" }, { id: "b", title: "Acme card", kind: "card" }, { id: "n", title: "Bank", kind: "login" }];

test("an added login that the filter or the search hides gets into the list", async () => {
  const filtered = view({ all, filter: "card" });
  await filtered.revealAdded("n");
  assert.equal(filtered.filter, null);
  assert.equal(filtered.reloads, 0);
  const searched = view({ all, search: "Acme", filter: "card" });
  await searched.revealAdded("n");
  assert.equal(searched.search.value, "");
  assert.ok(searched.visibleItems().some((i) => i.id === "n"));
  const seen = view({ all, search: "Acme", filter: "card" });
  await seen.revealAdded("b");
  assert.deepEqual([seen.search.value, seen.filter, seen.reloads], ["Acme", "card", 0], "in sight already: nothing changes");
});

test("only an added item clears them: an edited one may leave its filter", () => {
  assert.match(source, /const added = !\(item && item\.id\);\n\s+this\.reload\(\)\.then\(\(\) => \{\n\s+(\/\/[^\n]*\n\s+)?if \(added && this\.selectedId === saved\.id\) this\.revealAdded\(saved\.id\);/);
});

test("a search counts what the filter hides", () => {
  assert.equal(view({ all, search: "Acme", filter: "card" }).outsideFilter(), 1);
  assert.equal(view({ all, search: "Acme" }).outsideFilter(), 0);
  assert.equal(view({ all, filter: "card" }).outsideFilter(), 0, "without a search the filter's own name says it");
  assert.match(method("renderList"), /this\.outsideRow\(\)/);
});

test("the vault a new item goes to is in the first card, not under More details", () => {
  const editor = read("../views/editor.js");
  const field = editor.indexOf('{ for: "e-vault"');
  assert.ok(field > editor.indexOf('{ for: "e-title"'));
  assert.ok(field < editor.indexOf("this.details = h("));
});
