// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// The map of Settings (settings-map.js): no row of before got lost, every row is drawn once and in its section, every
// link into Settings lands on a row that exists, and the search knows everyday words in every language.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";
import { plain, ROWS, searchSettings, sectionOfRow, SECTIONS } from "../views/settings-map.js";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const LANGS = ["en", "de", "es", "fr", "hi", "id", "ja", "ko", "zh-CN"];
const texts = Object.fromEntries(LANGS.map((lang) => [lang, JSON.parse(read(`../i18n/${lang}.json`))]));
const views = Object.fromEntries(readdirSync(new URL("../views/", import.meta.url)).filter((f) => f.endsWith(".js")).map((f) => [f, read(`../views/${f}`)]));
const settings = views["settings.js"];
const vault = views["vault.js"];
const ids = ROWS.map(([id]) => id);

// Every row Settings had before the map (2026-12-27), by its section then: where it is now. A name with ":" is a
// tool that left Settings for the rail (health, trash) or its "..." menu (duplicates).
const BEFORE = {
  Account: {
    "Passyble account": "account", "Password reset waiting": "reset", "Your account key changed": "key_changed", "Locked key sets": "locked_keys",
    "Passyble password": "passyble_password", "Emergency Kit": "kit", "Recovery code": "recovery_code", "Unlock on this PC": "device_key",
    "Account key fingerprint": "key_fingerprint", "Add a device": "devices", "This vault": "vault_password",
  },
  "This vault": {
    Name: "vault_name", File: "vault_file", "Change password": "vault_password", "Recovery code": "vault_recovery", "Signed-in devices": "server_devices",
    "Email addresses and aliases": "aliases", "Password health": "rail:health", Trash: "rail:trash", "Switch vault": "switch_vault",
    "Show in folder": "vault_file", "Remove from the list": "remove_here", "Delete from your account": "delete_vault",
  },
  "Passyble Server": { "Two-factor sign-in": "server_two_factor", "Recovery codes": "server_recovery_codes", "Recent security activity": "server_activity" },
  Unlock: {
    "Windows Hello": "hello", "Ask for master password": "ask_master", "Auto-lock": "auto_lock", "Keep list visible when locked": "keep_list",
    // Its page is gone: what it held is on the section itself.
    "More security options": "confirm_each_fill",
    "Confirm each fill": "confirm_each_fill", "After confirming": "after_confirming", "Check saved passwords for breaches automatically": "breach_watch",
  },
  Autofill: {
    "Browser extension": "extension", "Windows passkeys": "windows_passkeys", "Switch Passyble on in Windows": "passkeys_next",
    "AI tools": "ai", Developer: "ssh", "Developer options": "extension_ids",
  },
  "Keyboard shortcuts": {
    "Quick access": "quick_access", "Scan QR code on screen": "scan_qr", "Auto-type": "auto_type", "Show Passyble": "show_app", "Lock now": "lock",
    "Sync now": "sync_now", "Generate password and copy": "generate_password", "New secure note": "new_note",
  },
  Sync: {
    "Google Drive": "sync_status", "Synced 5 min ago": "sync_status", "Files waiting": "files_waiting", "Backup on Google Drive": "sync_status",
    "Turn off backup": "stop_backup", "Delete old versions from Google Drive": "drive_old_versions", "Delete the copy on Google Drive": "drive_remove",
    "Back up to Google Drive": "drive_backup", "Passyble Server": "server_sync", WebDAV: "webdav", "Sync (not in this version)": "sync_missing",
  },
  "Import and export": { "Import from another app": "import", "Find duplicates": "more:duplicates", Export: "export" },
  Display: { Language: "language", "Show website icons": "site_icons", "Show notifications": "notifications" },
  Startup: { "Start with Windows": "start_with_windows", "Start in the tray": "start_in_tray", "Open otpauth links with Passyble": "otpauth" },
  "Help and about": {
    // The page behind it is the section now.
    "Help and tutorials": "guide_fill", "Help and support": "support", Version: "version", "Check for updates automatically": "auto_update",
    "Log file": "log_file", "Device ID": "device_id",
  },
  Help: {
    "Set up Passyble": "setup", "Get started checklist": "checklist", "Set up the browser extension": "extension",
    "Fill passwords in your browser": "guide_fill", "Auto-type into Windows apps": "guide_autotype", "2FA codes": "guide_totp", Passkeys: "guide_passkeys",
    "Sync with your phone and other PCs": "guide_sync", "Import from another password manager": "guide_import",
    "Recovery code and a forgotten master password": "guide_recovery", "Keyboard shortcuts": "guide_keys", "Contact support": "support", Downloads: "downloads",
  },
};
/** Rows there weren't before. The command-line tool shared a row with the SSH agent. */
const NEW = ["cli", "teams"];

test("every row of before has one home now, and nothing new came in unseen", () => {
  const was = Object.values(BEFORE).flatMap((rows) => Object.values(rows));
  assert.equal(was.length, 87);
  const tools = was.filter((x) => x.includes(":"));
  assert.deepEqual(tools, ["rail:health", "rail:trash", "more:duplicates"]);
  for (const id of was.filter((x) => !x.includes(":"))) assert.ok(ids.includes(id), id);
  assert.equal(new Set(ids).size, ids.length, "one home each");
  assert.deepEqual(ids.filter((id) => !was.includes(id)).sort(), NEW);
  // Every section is on the map, and holds something.
  const sections = SECTIONS.map(([key]) => key);
  for (const [id, section] of ROWS) assert.ok(sections.includes(section), id);
  for (const key of sections) assert.ok(ROWS.some((r) => r[1] === key), key);
  assert.equal(sections[0], "account");
});

test("every row on the map is drawn, once, under its title", () => {
  const sources = Object.values(views).join("\n");
  // Drawn from a list: the shortcuts and the tutorials carry their own id.
  const listed = { shortcut: /named\(a\.id, this\.shortcutRow\(a\)\)/, guide: /named\(`guide_\$\{id\}`/ };
  for (const [id, , title] of ROWS) {
    if (id === "teams") continue; // A page of its own (teams.js).
    if (id.startsWith("guide_")) {
      assert.match(settings, listed.guide);
      assert.ok(views["help.js"].includes(`["${id.slice(6)}", `) && views["help.js"].includes(`t("${title}")`), id);
      continue;
    }
    if (title.startsWith("shortcuts.")) {
      assert.match(settings, listed.shortcut);
      assert.ok(views["shortcuts-model.js"].includes(id), id);
      continue;
    }
    const at = [...sources.matchAll(new RegExp(`named\\("${id}", |\\.dataset\\.row = "${id}"`, "g"))];
    // Drawn for two states: a build without sync, and the Passyble password set or not.
    const states = { sync_missing: 2, passyble_password: 3 };
    assert.equal(at.length, states[id] || 1, id);
    const name = title.includes(".") || title === "WebDAV" || title === "Passyble Server" ? title : null;
    assert.ok(!name || sources.includes(`"${name}"`), `${id}: ${title}`);
  }
  // And nothing is drawn that the map doesn't know.
  for (const [, id] of sources.matchAll(/(?:named\(|\.dataset\.row = )"([a-z_]+)"/g)) assert.ok(ids.includes(id), id);
});

test("each section draws its own rows", () => {
  const part = (name) => {
    const start = settings.search(new RegExp(`^  ${name}\\(`, "m"));
    assert.ok(start > 0, name);
    return settings.slice(start, settings.indexOf("\n  }\n", start));
  };
  const drawn = {
    vaults: ["vaultSection", "drawVaultPassword", "syncSection", "importSection", "vaultListSection"],
    security: ["unlockSection", "lockingSection", "beforeFillingSection", "breachWatchGroup"],
    filling: ["fillingSection"],
    app: ["appSection", "shortcutsSection"],
    developers: ["developersSection"],
    help: ["startSection", "guidesSection", "supportSection", "aboutSection"],
  };
  for (const [section, methods] of Object.entries(drawn)) {
    for (const name of methods) for (const [, id] of part(name).matchAll(/named\("([a-z_]+)"/g)) assert.equal(sectionOfRow(id), section, `${id} in ${name}`);
    const line = settings.split("\n").find((l) => l.includes(`this.sectionOf("${section}"`));
    for (const name of methods.filter((m) => m !== "drawVaultPassword")) assert.ok(line.includes(`this.${name}(`), `${section}: ${name}`);
  }
});

test("every link into Settings names a section, and a row in it, that exist", () => {
  const sections = SECTIONS.map(([key]) => key);
  const sources = { ...views, "main.js": read("../main.js"), "tray.rs": read("../../src-tauri/src/tray.rs") };
  let links = 0;
  const check = (file, section, row) => {
    links += 1;
    assert.ok(sections.includes(section), `${file}: ${section}`);
    if (row) assert.equal(sectionOfRow(row), section, `${file}: ${row}`);
  };
  for (const [file, src] of Object.entries(sources)) {
    if (file === "teams.js" || file === "teams-admin.js") continue; // Sections of a Team's page.
    for (const [, section, , row] of src.matchAll(/(?:showSettings\(|settings: |const SYNC = |options = )\{ section: "([a-z]+)"(, row: "([a-z_]+)")? \}/g)) check(file, section, row);
    for (const [, section, , row] of src.matchAll(/openSettings\("([a-z]+)"(, "([a-z_]+)")?\)/g)) check(file, section, row);
    for (const [, section, , row] of src.matchAll(/json!\(\{ "section": "([a-z]+)"(, "row": "([a-z_]+)")? \}\)/g)) check(file, section, row);
  }
  assert.ok(links >= 9, `${links} links`);
  assert.match(settings, /setItem\(REOPEN_SETTINGS, "app"\)/);
  assert.match(read("../main.js"), /pendingSettings = \{ section: "account"/);
  // A page asked for by name is one of Settings' own.
  for (const [, page] of vault.matchAll(/showSettings\(\{ page: "([a-z-]+)" \}\)/g)) assert.match(settings, new RegExp(`^      "?${page}"?: h\\(`, "m"));
});

test("a link to a sync that isn't set up leads to what sets it up", () => {
  const start = settings.indexOf("\n  pointOut(");
  const body = settings.slice(start, settings.indexOf("\n  }\n", start) + 4);
  const stand = settings.match(/const STAND_INS = (\{[\s\S]*?\n\});/)[1];
  const rows = {};
  const row = (id, hidden) => { rows[id] = { id, tagName: "DIV", hidden, tabIndex: 0, classList: { add: (c) => { rows[id].marked = c; }, remove() {} }, hasAttribute: () => false, scrollIntoView() { rows[id].seen = true; }, focus() { rows[id].focused = true; }, closest: () => (hidden ? {} : null) }; };
  row("sync_status", true);
  row("drive_backup", false);
  const waits = [];
  const v = new Function("setTimeout", "clearTimeout", `const STAND_INS = ${stand}; return {${body}};`)((f, ms) => waits.push(ms), () => {});
  Object.assign(v, { pages: { main: { querySelector: (q) => rows[q.match(/"(.+)"/)[1]] || null } }, pane: { querySelectorAll: () => [] } });
  v.pointOut("sync_status");
  assert.ok(rows.drive_backup.seen && rows.drive_backup.focused);
  assert.equal(rows.drive_backup.tabIndex, -1, "the row has the focus, not its button");
  assert.equal(rows.drive_backup.marked, "pointed-out");
  // A row that isn't there yet is waited for, not forever.
  waits.length = 0;
  v.pointOut("devices", 1);
  v.pointOut("devices", 0);
  assert.deepEqual(waits, [100]);
});

test("tools are in the rail or its menu, not in Settings", () => {
  for (const [key, open] of [["generator", "showGenerator"], ["health", "showHealth"], ["trash", "showTrash"]]) {
    assert.match(vault, new RegExp(`\\["${key}", `), key);
    assert.match(vault, new RegExp(`=> this\\.${open}\\(\\), "nav-`), key);
  }
  assert.match(vault, /\["merge", t\("import\.find_duplicates"\), \(\) => this\.showImport\(\{ duplicates: true \}\)\]/);
  assert.doesNotMatch(settings, /health\.title|trash\.title|find_duplicates|onHealth|onTrash/);
});

/** What the search reads off the page, here from the texts themselves. */
const entries = (lang) => ROWS.map(([id, section, title, words]) => ({
  id, section, title: texts[lang][title] || title, words: words ? texts[lang][words] : "", value: "", help: "",
}));
const find = (lang, query) => searchSettings(entries(lang), query).map((e) => e.id);

test("the search knows everyday words, in every language", () => {
  const asked = {
    hello: ["fingerprint", "Fingerabdruck", "huella", "empreinte", "फ़िंगरप्रिंट", "sidik jari", "指紋", "지문", "指纹"],
    devices: ["lost phone", "Handy verloren", "móvil perdido", "téléphone perdu", "फ़ोन खो गया", "ponsel hilang", "スマホをなくした", "휴대폰 분실", "手机丢了"],
    account: ["sign out", "abmelden", "cerrar sesión", "se déconnecter", "साइन आउट", "keluar", "サインアウト", "로그아웃", "退出登录"],
    auto_lock: ["lock", "sperren", "bloquear", "verrouiller", "लॉक", "kunci", "ロック", "잠금", "锁定"],
  };
  for (const [id, words] of Object.entries(asked)) LANGS.forEach((lang, i) => assert.equal(find(lang, words[i])[0], id, `${lang}: ${words[i]}`));
  const backup = ["backup", "Backup", "copia de seguridad", "sauvegarde", "बैकअप", "cadangan", "バックアップ", "백업", "备份"];
  LANGS.forEach((lang, i) => {
    const hits = find(lang, backup[i]);
    for (const id of ["drive_backup", "sync_status", "stop_backup", "export"]) assert.ok(hits.includes(id), `${lang}: ${id}`);
    assert.equal(sectionOfRow(hits[0]), "vaults", lang);
  });
  // Every row with everyday words has them in every language.
  for (const [id, , , words] of ROWS) if (words) for (const lang of LANGS) assert.ok(texts[lang][words], `${lang}: ${id}`);
});

test("the search forgives capitals and accents, needs every word, and doesn't find parts of long words", () => {
  assert.equal(plain("  Déverrouillage  Straße "), "deverrouillage strasse");
  assert.equal(find("fr", "deverrouiller sans")[0], "hello");
  assert.equal(find("de", "sperre")[0], "auto_lock", "Autosperre");
  assert.deepEqual(find("en", "nothing like this"), []);
  assert.deepEqual(find("en", "   "), []);
  const list = [
    { id: "a", title: "One", words: "", value: "", help: "Stop typing here" },
    { id: "b", title: "Two", words: "code, PIN", value: "", help: "" },
    { id: "c", title: "Three", words: "", value: "Pin it", help: "" },
  ];
  assert.deepEqual(searchSettings(list, "pin").map((e) => e.id), ["b", "c"], "a word before a caption, and not in \"typing\"");
  assert.deepEqual(searchSettings(list, "two code").map((e) => e.id), ["b"]);
});

test("in Settings the box searches Settings; what was typed for the items comes back with them", () => {
  const part = (name) => {
    const start = vault.search(new RegExp(`^  ${name.replace(/[ ()]/g, "\\$&")}`, "m"));
    assert.ok(start > 0, name);
    return vault.slice(start, vault.indexOf("\n  }\n", start) + 4);
  };
  const v = new Function("withShortcut", "t", "h", "mount", "searchSettings", `return {${["paintSearch(", "get query()", "set query(", "settingsSearchKeys("].map(part).join(",\n")}};`)((x) => x, (k) => k);
  v.search = { value: "github", setAttribute(k, x) { this[k] = x; } };
  v.paintSearch(true);
  assert.deepEqual([v.search.value, v.query, v.search.placeholder], ["", "github", "settings.search"]);
  v.search.value = "lock";
  v.paintSearch(true);
  assert.equal(v.search.value, "lock", "another section: the search stays");
  v.query = "bank";
  assert.equal(v.search.value, "lock", "the items' own search doesn't touch the box now");
  // Enter opens the best hit, Esc clears before it goes back.
  const opened = [];
  let painted = 0;
  Object.assign(v, { settingsHits: [{ id: "auto_lock" }], openHit: (x) => opened.push(x.id), paintSettingsNav: () => { painted += 1; } });
  const key = (name) => { const e = { key: name, prevented: false, preventDefault() { this.prevented = true; } }; v.settingsSearchKeys(e); return e.prevented; };
  assert.ok(key("Enter"));
  assert.deepEqual(opened, ["auto_lock"]);
  assert.ok(key("Escape"));
  assert.deepEqual([v.search.value, painted], ["", 1]);
  assert.ok(!key("Escape"), "empty: Esc is Back");
  v.paintSearch(false);
  assert.deepEqual([v.search.value, v.query, v.search.placeholder], ["bank", "bank", "common.search"]);
});

test("the help mark is always there, and never in the way of a row that opens a page", () => {
  const css = read("../styles.css").replace(/\/\*[\s\S]*?\*\//g, "");
  for (const [, selector, body] of css.matchAll(/([^{};]+)\{([^{}]*)\}/g)) {
    if (/(^|[\s,>])\.tip\b/.test(selector)) assert.doesNotMatch(body, /opacity|display:\s*none|visibility/, selector.trim());
  }
  assert.match(css, /\.tip \{[^}]*color: var\(--text-3\)/);
  const lib = read("../lib.js");
  assert.match(lib, /info && !onClick \? infoTip\(info, title\) : null/);
});

test("the gear opens the settings where they were, Account at first, never Help", () => {
  const start = settings.indexOf("\n  showSection(");
  const body = settings.slice(start, settings.indexOf("\n  }\n", start) + 4);
  const make = new Function(`let lastSection = null; return { view: {${body}}, last: () => lastSection };`);
  const { view, last } = make();
  const children = ["account", "vaults", "security", "help"].map((section) => ({ dataset: { section }, hidden: false }));
  let teams = 0;
  Object.assign(view, { sections: ["account", "vaults", "security", "teams", "help"].map((key) => ({ key })), pages: { main: { children } }, page: "main", pane: {}, hooks: { onTeams: () => { teams += 1; } }, drawTitle() {} });
  view.showSection(null, { quiet: true });
  assert.equal(view.sectionKey, "account");
  view.showSection("security");
  assert.deepEqual([view.sectionKey, last(), children.filter((c) => !c.hidden).length], ["security", "security", 1]);
  view.showSection("help");
  assert.deepEqual([view.sectionKey, last()], ["help", "security"]);
  // Teams and Family is a page of its own: the section on show stays for the way back.
  view.showSection("teams");
  assert.deepEqual([teams, view.sectionKey], [1, "help"]);
  view.showSection("gone");
  assert.equal(view.sectionKey, "account", "a section this vault doesn't have");
});
