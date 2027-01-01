// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// The list and the page beside it: the star keeps its place, several selected items have a page about all of them, what
// deletes stands apart, and a list or a file that isn't there says what to do.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const vault = read("../views/vault.js");
const css = read("../styles.css");
const method = (name, source = vault) => {
  const start = source.search(new RegExp(`^  (async )?${name}\\(`, "m"));
  assert.ok(start >= 0, name);
  return source.slice(start, source.indexOf("\n  }\n", start) + 4);
};
const catalogs = readdirSync(new URL("../i18n/", import.meta.url)).filter((f) => f.endsWith(".json"));

test("a favourite's star stays where it is under the pointer: the options button comes in beside it", () => {
  assert.doesNotMatch(css, /\.has-star[^{]*\{[^}]*padding-right/);
  assert.match(css, /\.list-item\.has-star > \.more \{ right: 38px; \}/);
  assert.match(css, /\.has-star:is\(:hover, \.ctx\) > \.grow \{ margin-right/);
});

function view(props) {
  const v = new Function(`return { ${method("paintSeveral")} };`)();
  const did = [];
  return Object.assign(v, { did, items: [{ id: "a" }, { id: "b" }], selectedId: "a", showSeveral: () => did.push("several"), showEmpty: () => did.push("empty"), openItem: (id) => did.push(`open ${id}`) }, props);
}

test("two or more selected: the page is about all of them, and one item's again after that", () => {
  const after = (props) => { const v = view(props); v.paintSeveral(); return v.did; };
  const two = new Set(["a", "b"]);
  for (const mode of ["empty", "detail", "several"]) assert.deepEqual(after({ mode, multi: two }), ["several"], mode);
  for (const mode of ["edit", "settings", "trash"]) assert.deepEqual(after({ mode, multi: two }), [], `${mode} stays`);
  assert.deepEqual(after({ mode: "detail", multi: new Set(["a"]) }), []);
  assert.deepEqual(after({ mode: "several", multi: new Set() }), ["open a"]);
  assert.deepEqual(after({ mode: "several", multi: new Set(["b"]), selectedId: null }), ["empty"]);
  assert.deepEqual(after({ mode: "several", multi: new Set(), selectedId: "gone" }), ["empty"]);
  // The same actions as the selection's menu, and nothing for one item only.
  assert.match(method("showSeveral"), /this\.selectionMenuActions\(\)/);
  assert.doesNotMatch(method("showSeveral"), /deleteItem\(|this\.edit\(/);
  assert.match(method("deleteSelected"), /this\.mode === "several" \|\|/);
  assert.match(method("goBack"), /this\.mode === "several"\) this\.clearSelection\(\)/);
});

test("moving to the trash has one name and stands apart from Add file", () => {
  assert.doesNotMatch(vault, /t\("vault\.delete"\)/);
  assert.equal([...vault.matchAll(/t\("vault\.move_to_trash"\)/g)].length, 3, "the menu, the page and the unverified copy");
  assert.match(vault, /class: "row item-end" \}/);
  assert.match(css, /\.item-end \{[^}]*border-top/);
  assert.match(read("../views/attachments.js"), /const head = bare \? null :/, "no empty Files heading");
});

test("an item's title keeps a readable width at every window size, not only in narrow windows", () => {
  const wide = css.replace(/@media[^{]*\{(?:[^{}]*\{[^{}]*\})*[^{}]*\}/g, "");
  assert.match(wide, /\.pane-header:has\(> \.avatar\) \{ flex-wrap: wrap;/);
  const basis = (rule) => Number(new RegExp(`${rule} \\{ flex[^}]*min\\((\\d+)px`).exec(wide)?.[1]);
  assert.ok(basis("\\.pane-header:has\\(> \\.avatar\\) > \\.grow") >= 200);
  assert.ok(basis("\\.pane-header:has\\(> \\.avatar\\) > \\.grow:has\\(> \\.long\\)") >= 300);
});

test("the line under an item's name is one line: the day, with the time in its tooltip", () => {
  assert.match(vault, /title: updatedAt, text: \[kindText/);
  assert.doesNotMatch(vault, /const updated = [^\n]*timeStyle/);
  assert.match(css, /\.pane-header \.faint\.ellipsis \{ white-space: nowrap; \}/);
});

test("no favourites and an empty search say so, with what to do", () => {
  const none = (props) => {
    const note = new Function("closedVaults", "emptyNote", "h", "icon", "t", "tn", `return { ${method("noMatches")} };`)(
      () => [], (iconName, title, text, action) => ({ iconName, title, text, action }), (tag, p, ...kids) => kids.at(-1), () => null, (k, p) => (p ? `${k} ${p.query}` : k), (k, n) => `${k} ${n}`);
    return Object.assign(note, { outsideFilter: () => 0, filterParts: () => (props.filter === "all" ? [] : ["x"]), filter: "all", itemsQuery: "" }, props).noMatches();
  };
  assert.deepEqual(none({ filter: "favorites" }), { iconName: "star", title: "favorites.empty_title", text: "favorites.empty_text", action: undefined });
  assert.deepEqual(none({ filter: "all", itemsQuery: "zzz" }), { iconName: "search", title: "vault.nothing_found zzz", text: "vault.nothing_found_text", action: "vault.add_login" });
  assert.equal(none({ filter: "favorites", itemsQuery: "zzz", outsideFilter: () => 2 }).text, "vault.filter_outside 2", "the filter hides matches: that comes first");
  assert.equal(none({ filter: "cards" }).title, "quickpick.no_matches");
  for (const file of catalogs) assert.ok(JSON.parse(read(`../i18n/${file}`))["vault.nothing_found"].includes("{query}"), file);
});

test("the list's focus ring is on a row, not around the list", () => {
  assert.match(css, /\.list:has\(> \.list-item\):focus-visible \{ outline: none; \}/);
  assert.match(css, /\.list:focus-visible > \.list-item\.selected,\n:root:not\(\.mouse\) \.list:focus-visible > \.list-item\.from \{ outline: 2px solid var\(--focus\); outline-offset: -2px; \}/);
  assert.match(method("renderList"), /Math\.min\(this\.goneAt \?\? 0, items\.length - 1\)/);
});

test("a passkey is with the other ways to sign in, under a picture of its own", () => {
  const detail = method("showDetail");
  assert.ok(detail.indexOf('t("merge.passkey")') > detail.indexOf('t("field.totp")') && detail.indexOf('t("merge.passkey")') < detail.indexOf("this.customFields(item)"));
  assert.match(method("showDetail"), /passkey-value" \}, icon\("passkey"\)/);
  assert.match(vault, /badge-key"[^\n]*icon\("passkey"\)/);
  assert.match(read("../views/editor.js"), /icon\("passkey"\)/);
  const icons = read("../icons.js");
  assert.match(icons, /\n  passkey: \[/);
});

test("a vault whose file is missing shows where it looked, and can be pointed to the file", () => {
  const unlock = read("../views/unlock.js");
  assert.match(unlock, /this\.missingPath\.textContent = vault\.exists \? "" : vault\.path \|\| "";/);
  assert.match(unlock, /missing-path mono selectable/);
  assert.match(method("findFile", unlock), /invoke\("pick_vault_file"\)[\s\S]*invoke\("set_settings", \{ update: \{ vault_path: path \} \}\)/);
  assert.match(unlock, /this\.findBtn\.hidden = !vault\.active;/, "set_settings moves the active vault only");
});

const el = (tag) => ({ tag, attrs: {}, kids: [], setAttribute(k, v) { this.attrs[k] = v; }, append(...k) { this.kids.push(...k); } });
function qrView(props = {}) {
  const did = [];
  const env = {
    document: { createElementNS: (_, tag) => el(tag) },
    invoke: async (command, args) => { did.push([command, args]); return { size: 2, rows: ["10", "01"] }; },
    modal: ({ label, onClose }) => {
      const dialog = { label, box: { querySelector: () => ({ focus() {} }) }, open: true, close() { if (!this.open) return; this.open = false; onClose(); } };
      did.push(dialog);
      return dialog;
    },
    mount: (box, content) => { box.content = content; },
    h: (tag, p, ...kids) => ({ tag, ...p, kids }),
    t: (key, p) => (p ? `${key} ${p.network}` : key),
    qrPath: (rows) => rows.join("/"),
  };
  const methods = ["showQr", "showWifiQr", "showTotpQr", "closeQr"].map((name) => method(name)).join(",\n");
  const v = new Function(...Object.keys(env), `return { ${methods} };`)(...Object.values(env));
  return Object.assign(v, { did, failed(e) { throw e; }, withUnlock(run) { did.push("unlock"); this.locked = false; return run(); } }, props);
}

test("Show QR code: one dialog for Wi-Fi and 2FA, each with its own command and words", async () => {
  const v = qrView();
  await v.showTotpQr({ id: "i1" });
  await v.showWifiQr({ id: "i2", title: "Home", wifi: { ssid: "DemoNet" } });
  const [asked, totp, askedWifi, wifi] = v.did;
  assert.deepEqual(asked, ["totp_qr", { id: "i1" }]);
  assert.deepEqual(askedWifi, ["wifi_qr", { id: "i2" }]);
  assert.equal(totp.label, "typed.totp_qr_title");
  assert.equal(wifi.label, "typed.qr_title DemoNet");
  const [title, svg, hint] = totp.box.content.kids;
  assert.equal(title.text, "typed.totp_qr_title");
  assert.equal(svg.attrs["aria-label"], "typed.totp_qr_title");
  assert.equal(svg.kids[0].attrs.d, "10/01");
  assert.equal(hint.text, "typed.totp_qr_hint");
  assert.deepEqual([totp.open, wifi.open], [false, true], "one at a time");
});

test("a QR code asks to unlock first, and a lock takes it away", async () => {
  const v = qrView({ locked: true });
  await v.showTotpQr({ id: "i1" });
  assert.equal(v.did[0], "unlock");
  const dialog = v.did.at(-1);
  assert.equal(dialog.open, true);
  v.closeQr();
  assert.equal(dialog.open, false);
  assert.equal(v.qrDialog, null);
  for (const name of ["onSoftLock", "destroy"]) assert.match(method(name), /this\.closeQr\(\);/, name);
  // Locked while the code was on its way: nothing opens.
  for (const gone of ["locked", "destroyed"]) {
    const late = qrView();
    const asked = late.showTotpQr({ id: "i1" });
    late[gone] = true;
    await asked;
    assert.equal(late.did.length, 1, gone);
  }
});

test("the 2FA row and the list's menu offer the QR code only to who may see the secret", () => {
  const detail = method("showDetail");
  assert.match(detail, /const showQr = caps\.reveal \? iconButton\("qr", t\("typed\.show_qr"\)/);
  assert.match(detail, /code\.eye, showQr, copyCode\)/);
  assert.match(css, /\.value\.totp:has\(> \.btn:not\(\[hidden\]\)\) \{ flex-wrap: wrap; \}/, "a paused code keeps its dots in a narrow window");
  const menu = (item) => {
    const v = new Function("itemCaps", "t", "isTypedKind", "identityName", "keyLabel", "commandKeys", "isMac", `return { ${method("itemMenuActions")} };`)(
      (i) => ({ reveal: i.reveal, edit: false }), (key) => key, () => false, () => "", () => "", () => "", () => false);
    return Object.assign(v, { multi: new Set(), shareActions: () => [] }).itemMenuActions({ id: "i1", kind: "login", ...item }).map((a) => a[1]);
  };
  assert.deepEqual(menu({ has_totp: true, reveal: true }).slice(0, 2), ["vault.copy_totp", "typed.show_qr"]);
  assert.deepEqual(menu({ has_totp: true, reveal: false }), ["vault.copy_totp"]);
  assert.ok(!menu({ has_totp: false, reveal: true }).includes("typed.show_qr"));
});
