// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// The keyboard stays where the user is: the list keeps the focus when its rows are made anew, and Esc goes back from a
// page that was opened with the mouse.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const source = read("../views/vault.js");
const method = (name) => {
  const start = source.search(new RegExp(`^  ${name}\\(`, "m"));
  assert.ok(start >= 0, name);
  return source.slice(start, source.indexOf("\n  }\n", start) + 4);
};

function escaper({ mode = "health", layer = false, body = true } = {}) {
  const doc = { body: {}, querySelector: () => (layer ? {} : null) };
  doc.activeElement = body ? doc.body : {};
  const v = new Function("document", `return { ${method("pageEscape")} };`)(doc);
  return Object.assign(v, { mode, back: 0, listed: 0, goBack() { this.back += 1; this.mode = "empty"; }, focusList() { this.listed += 1; } });
}
const esc = (props = {}) => ({ key: "Escape", defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, ...props });

test("Esc goes back from a page wherever the focus is, then the list has it", () => {
  for (const mode of ["health", "trash", "generator", "settings", "import", "teams"]) {
    const v = escaper({ mode });
    const e = esc();
    v.pageEscape(e);
    assert.deepEqual([v.back, v.listed, e.defaultPrevented], [1, 1, true], mode);
  }
});

test("a dialog, a menu, a field or a form that takes Esc itself comes first", () => {
  const run = (v, e) => { v.pageEscape(e); return v.back; };
  assert.equal(run(escaper({ layer: true }), esc()), 0);
  assert.equal(run(escaper(), esc({ defaultPrevented: true })), 0);
  assert.equal(run(escaper(), esc({ isComposing: true })), 0, "Esc that ends an IME's composition");
  assert.equal(run(escaper(), esc({ shiftKey: true })), 0);
  for (const mode of ["edit", "detail", "empty"]) assert.equal(run(escaper({ mode }), esc()), 0, mode);
});

test("the listener goes with the view", () => {
  assert.match(source, /document\.addEventListener\("keydown", this\.onEscape\)/);
  assert.match(source, /document\.removeEventListener\("keydown", this\.onEscape\)/);
});

test("the focus goes to an item's row, or to the list", () => {
  const focused = [];
  const el = (id) => ({ dataset: { id }, focus: (options) => focused.push([id, options.preventScroll]) });
  const list = { ...el("list"), children: [el("a"), el("b")] };
  const v = Object.assign(new Function(`return { ${method("focusList")} };`)(), { list, selectedId: "b" });
  v.focusList();
  v.focusList("a");
  v.focusList("gone");
  assert.deepEqual(focused, [["b", true], ["a", true], ["list", true]]);
  assert.match(method("renderList"), /if \(refocus\) this\.focusList\(/);
});

test("Tab doesn't stop at every star: the item's menu has it for the keyboard", () => {
  assert.match(source.slice(source.indexOf("rowStar(")), /^[\s\S]{0,700}tabindex: "-1"/);
  // The menu that Shift+F10 and the menu key open.
  assert.match(source, /actions\.push\(\[item\.favorite[^\n]*t\("favorites\.add"\), \(\) => this\.toggleFavorite\(item\.id\)\]\);/);
  assert.match(source, /e\.key === "ContextMenu" \|\| \(e\.key === "F10" && e\.shiftKey\)/);
});

test("a list that didn't load offers Try again and says nothing about an empty vault", () => {
  const state = (has, loaded, shown = 1) => Object.assign(new Function(`return { ${method("emptyState")} };`)(), { hasItems: () => has, loaded, visibleItems: () => Array(shown) }).emptyState();
  assert.equal(state(true, "yes"), "items");
  assert.equal(state(true, "yes", 0), "none", "a search or filter without matches: nothing to choose from");
  assert.equal(state(false, "yes"), "empty");
  assert.equal(state(false, "failed"), "unknown");
  assert.equal(state(false, undefined), "unknown");
  assert.match(source, /class: "empty", role: "alert" \}, emptyNote\("alert", errorText\(e\), null, retry\)/);
  assert.match(method("showEmpty"), /this\.newItem\("login"\)[\s\S]*this\.showImport\(\)/);
});

test("the tags are closed in a short window until the user says otherwise", () => {
  const start = source.indexOf("function tagsOpen()");
  const body = source.slice(start, source.indexOf("\n}\n", start) + 2);
  const run = (stored, short) => new Function("localStorage", "window", "TAGS_OPEN_KEY", `${body}\nreturn tagsOpen();`)(
    { getItem: () => stored }, { matchMedia: () => ({ matches: short }) }, "k");
  assert.deepEqual([run(null, false), run(null, true), run("1", true), run("0", false)], [true, false, true, false]);
});

test("the account under the list opens Settings at Account", () => {
  assert.match(source, /account-who[^\n]*showSettings\(\{ section: "account" \}\)/);
});

test("after a deletion the arrows go on from where the item was", () => {
  const press = (key, { selectedId = null, goneAt = null } = {}) => {
    const v = new Function(`return { ${method("listKeys")} };`)();
    const picked = [];
    Object.assign(v, { selectedId, goneAt, multi: new Set(), visibleItems: () => ["a", "b", "c"].map((id) => ({ id })), select: (id) => picked.push(id) });
    v.listKeys({ key, preventDefault() {} });
    return picked[0];
  };
  assert.equal(press("ArrowDown", { goneAt: 1 }), "b", "the one that took its place");
  assert.equal(press("ArrowUp", { goneAt: 1 }), "a");
  assert.equal(press("ArrowDown", { goneAt: 3 }), "c", "the last one was deleted");
  assert.equal(press("ArrowUp", { goneAt: 0 }), "a");
  assert.equal(press("ArrowDown"), "a", "nothing deleted: from the top");
  assert.equal(press("ArrowDown", { selectedId: "a", goneAt: 2 }), "b", "a selected item counts first");
});

test("Back from a page opened in Settings returns to its row there, with Settings around it meanwhile", () => {
  const view = (props) => Object.assign(new Function(`return { ${method("viaSettings")}, ${method("closePage")} };`)(), {
    mode: "settings", settingsView: { sectionKey: "vaults" }, navSections: { sections: ["all"], current: "vaults" }, searchesSettings: true, search: { value: "chrome" },
    fromSettings: null, painted: 0, nav: null, opened: [], left: 0,
    leave(go) { go(); }, settingsEntries() {}, paintChrome() { this.painted += 1; }, renderSettingsNav(...a) { this.nav = a; }, openSettings(o) { this.opened.push(o); }, showEmpty() { this.left += 1; },
  }, props);
  const v = view();
  v.viaSettings(() => { v.mode = "import"; v.search.value = ""; }, "import");
  assert.deepEqual([v.fromSettings.section, v.fromSettings.back, v.painted], ["vaults", "import", 1]);
  assert.deepEqual([v.nav, v.search.value], [[["all"], "vaults"], "chrome"], "the sections and the search stay");
  v.closePage();
  assert.deepEqual([v.opened, v.left], [[{ section: "vaults", back: "import" }], 0]);
  // Teams and Family is a section itself: the one before it comes back.
  const teams = view();
  teams.viaSettings(() => { teams.mode = "teams"; }, "teams");
  assert.equal(teams.nav[1], "teams");
  teams.closePage();
  assert.deepEqual(teams.opened, [{ section: "vaults", back: "teams" }]);
  // Opened from the rail: back to the vault.
  const rail = view({ mode: "trash" });
  rail.closePage();
  assert.deepEqual([rail.opened, rail.left], [[], 1]);
  // Any other page forgets it, and every page goes back this way.
  assert.match(source, /set mode\(mode\) \{\n\s+this\.currentMode = mode;\n\s+this\.fromSettings = null;/);
  assert.equal([...source.matchAll(/this\.closePage\(\)/g)].length, 4);
  assert.match(read("../views/settings.js"), /\}\), "import"\)/);
  assert.match(source, /this\.showImport\(\), "import"\)/);
});

test("Settings that don't load keep their title and Back, and Try again comes first", () => {
  const settings = read("../views/settings.js");
  const start = settings.indexOf("\n  renderFailed(text) {");
  const failed = settings.slice(start, settings.indexOf("\n  }\n", start));
  assert.match(failed, /class: "btn primary"[^\n]*this\.load\(\)[^\n]*t\("common\.try_again"\)/);
  assert.match(failed, /iconButton\("back"/);
  assert.match(failed, /class: "btn", type: "button", text: t\("support\.report"\)/);
});

test("a Team page opens at its top with the focus on its title", () => {
  const teams = read("../views/teams.js");
  const part = (name) => { const at = teams.search(new RegExp(`^  ${name}\\(`, "m")); return teams.slice(at, teams.indexOf("\n  }\n", at) + 4); };
  const v = Object.assign(new Function("t", "withShortcut", `return { ${part("turn")}, ${part("showTitle")} };`)((k) => k, (k) => k), {
    page: "main", pane: { scrollTop: 195 }, title: {}, back: { setAttribute() {} }, refreshBtn: {}, pageSeq: 0, focused: 0, focus() { this.focused += 1; },
  });
  v.turn("emergency");
  v.showTitle("Emergency access");
  assert.deepEqual([v.pane.scrollTop, v.focused], [0, 1]);
  v.pane.scrollTop = 80;
  v.turn("emergency");
  v.showTitle("Emergency access");
  assert.deepEqual([v.pane.scrollTop, v.focused], [80, 1], "the same page drawn again stays");
});
