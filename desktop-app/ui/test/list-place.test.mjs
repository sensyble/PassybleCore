// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// The item list stays where the user scrolled it: a sync, the browser extension or a Ctrl+click draws it again, and
// it used to jump back to the open item each time. vault.js needs a window, so its functions run on a small list.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const source = readFileSync(new URL("../views/vault.js", import.meta.url), "utf8").replace(/\r\n/g, "\n");
const ROW = 50;

function functionOf(name) {
  const start = source.indexOf(`export function ${name}(`);
  assert.ok(start >= 0, name);
  return source.slice(start, source.indexOf("\n}\n", start) + 2).replace("export ", "");
}

function methodOf(name) {
  const start = source.indexOf(`\n  ${name}(`) + 1;
  assert.ok(start > 0, name);
  return source.slice(start, source.indexOf("\n  }\n", start) + 4);
}

const { listPlace, view: makeView } = new Function(`${functionOf("listPlace")}\n${functionOf("restorePlace")}\nreturn { listPlace, view: () => ({ ${methodOf("keepPlace")} }) };`)();

/** A list 200 high with 50 high rows, as the browser scrolls it. */
function listOf(ids, height = 200) {
  const list = {
    top: 0,
    get scrollTop() { return this.top; },
    set scrollTop(v) { this.top = Math.max(0, Math.min(v, this.children.length * ROW - height)); },
    getBoundingClientRect: () => ({ top: 100, bottom: 100 + height }),
    querySelector() { return this.children.find((li) => li.dataset.id === this.selected) || null; },
    draw(next, selected = this.selected) {
      this.selected = selected;
      this.children = next.map((id, i) => ({
        dataset: { id },
        getBoundingClientRect: () => ({ top: 100 + i * ROW - this.top, bottom: 100 + (i + 1) * ROW - this.top }),
        scrollIntoView: () => {
          if (i * ROW < this.top) this.scrollTop = i * ROW;
          else if ((i + 1) * ROW > this.top + height) this.scrollTop = (i + 1) * ROW - height;
        },
      }));
    },
  };
  list.draw(ids);
  return list;
}

const ids = Array.from({ length: 100 }, (_, i) => `n${i}`);

function opened(selectedId) {
  const list = listOf(ids);
  const view = Object.assign(makeView(), { list, itemsQuery: "", filter: "all", vaultFilter: null, tagFilter: null, selectedId });
  view.redraw = (next = ids) => {
    const place = listPlace(list);
    list.draw(next, view.selectedId);
    view.keepPlace(place);
  };
  view.redraw();
  return view;
}

test("a sync or a Ctrl+click leaves the list where it was scrolled to", () => {
  const view = opened("n2");
  view.list.scrollTop = 3010;
  view.redraw();
  assert.equal(view.list.scrollTop, 3010);
});

test("items a sync added above don't move the rows in sight", () => {
  const view = opened("n2");
  view.list.scrollTop = 3010;
  view.redraw(["new1", "new2", ...ids]);
  assert.equal(view.list.scrollTop, 3110, "the same row at the same height");
  view.redraw(ids.filter((id) => id !== "n58"));
  assert.ok(Math.abs(view.list.scrollTop - 3010) <= 2 * ROW, "the row at the top is gone: about the same place");
});

test("another item, a search or a filter shows the open item", () => {
  const view = opened("n2");
  view.list.scrollTop = 3010;
  view.selectedId = "n90";
  view.redraw();
  assert.equal(view.list.scrollTop, 91 * ROW - 200);
  view.list.scrollTop = 0;
  view.filter = "logins";
  view.redraw();
  assert.equal(view.list.scrollTop, 91 * ROW - 200);
  view.list.scrollTop = 0;
  view.redraw();
  assert.equal(view.list.scrollTop, 0, "and only once");
});

test("the list is drawn through it", () => {
  const draw = methodOf("renderList");
  assert.match(draw, /const place = listPlace\(this\.list\);\n {4}mount\(/);
  assert.match(draw, /this\.keepPlace\(place\);/);
  assert.doesNotMatch(draw, /scrollIntoView/);
});
