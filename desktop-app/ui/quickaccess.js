// Quick access: opened by a global shortcut, searches every vault, also while Passyble is locked (the kept
// list, without secrets): only using an item then asks to unlock. Enter copies the
// password, Ctrl+C the username, Ctrl+Shift+C the one-time code (`copy_field`: the value never
// passes through this window), Ctrl+O opens the item in the main window (Cmd on a Mac). Other kinds
// open in the main window on Enter. Closes when it loses focus, like a launcher.

import { emptyNote, errorText, escapeHides, h, icon, invoke, isLockedError, isRed, keyLabel, listen, mount, t, tn, tx } from "./lib.js";
import { isMac } from "./platform.js";
import { itemAvatar, watchIcons } from "./siteicons.js";
import { quickAccessKey, quickAccessRows } from "./views/quickaccess-model.js";

const root = document.getElementById("root");
let items = [];
let selected = 0;
let searchSeq = 0;
// The search on its way (null when the list matches what is typed).
let searching = null;
let closing = null;
// How many of this PC's vaults aren't open: no search looks into them.
let closedVaults = 0;
const COPIED = { password: "quickaccess.copied_password", username: "quickaccess.copied_username", totp: "quickaccess.copied_code" };

const input = h("input", {
  class: "input",
  type: "search",
  placeholder: t("quickaccess.search"),
  "aria-label": t("quickaccess.search"),
  autocomplete: "off",
  spellcheck: "false",
});
const list = h("ul", { class: "list", role: "listbox", "aria-label": t("quickaccess.results") });
const status = h("div", { class: "qa-status", role: "status", "aria-live": "polite" });
const hint = (key, text) => h("span", {}, tx(text, { key: h("kbd", { text: keyLabel(key) }) }));
const foot = h("div", { class: "foot" });
const lockedPill = h("span", { class: "pill locked", hidden: true, text: t("vault.locked") });

/** The keys that do something for the selected item: Enter copies a login's password and opens anything else. */
function renderFoot() {
  const item = items[selected];
  const login = !!item && item.kind === "login";
  mount(foot,
    item ? hint("Enter", login ? "quickaccess.key_password" : "quickaccess.key_open") : null,
    item && item.username ? hint("Mod+C", "quickaccess.key_username") : null,
    item && item.has_totp ? hint("Mod+Shift+C", "quickaccess.key_code") : null,
    login ? hint("Mod+O", "quickaccess.key_open") : null,
    hint("Esc", "quickpick.key_close"));
}

mount(
  root,
  h(
    "div",
    { class: "drag", "data-tauri-drag-region": true },
    icon("search"),
    h("span", { class: "ellipsis grow small muted", "data-tauri-drag-region": true, text: t("shortcuts.quick_access") }),
    lockedPill,
    h("button", { class: "btn icon ghost", type: "button", title: t("common.close"), "aria-label": t("common.close"), on: { click: () => close() } }, icon("close")),
  ),
  h("div", { class: "search" }, input),
  list,
  status,
  foot,
);

function close() {
  clearTimeout(closing);
  closing = null;
  invoke("hide_window");
}

/** An error that is nobody's fault, or only says that there is nothing to copy, isn't red. */
function say(text, kind = "") {
  if (kind === "error" && !isRed(text)) kind = "";
  status.className = `qa-status ${kind}`.trim();
  status.textContent = text || "";
}

function renderList() {
  selected = Math.max(0, Math.min(items.length - 1, selected));
  renderFoot();
  if (!items.length) {
    const typed = !!input.value.trim();
    mount(list, h("li", { class: "empty", role: "presentation" },
      emptyNote("search", typed ? t("quickpick.no_matches") : t("quickaccess.empty"), typed && closedVaults ? tn("vault.not_searched", closedVaults) : null)));
    return;
  }
  mount(
    list,
    items.map((item, i) =>
      h(
        "li",
        {
          class: `list-item${i === selected ? " selected" : ""}`,
          role: "option",
          "aria-selected": String(i === selected),
          on: { click: () => { selected = i; renderList(); input.focus(); }, dblclick: () => act(i, "enter") },
        },
        itemAvatar(item),
        h(
          "div",
          { class: "grow" },
          h("div", { class: "title ellipsis", text: item.title || t("common.untitled") }),
          h("div", { class: "sub ellipsis", text: item.username || item.url || "" }),
        ),
        item.vault && !item.vault.home ? h("span", { class: "pill faint", text: item.vault.name }) : null,
        item.has_totp ? h("span", { class: "qa-badge", title: t("quickaccess.has_code"), "aria-label": t("quickaccess.has_code") }, icon("clock")) : null,
      ),
    ),
  );
  watchIcons(list);
  const el = list.querySelectorAll(".list-item")[selected];
  if (el) el.scrollIntoView({ block: "nearest" });
}

function runSearch(options) {
  const run = search(options).finally(() => { if (searching === run) searching = null; });
  searching = run;
  return run;
}

/** `again`: the vault changed under the open list; the selected item stays selected and what it says stays. */
async function search({ again = false } = {}) {
  const seq = ++searchSeq;
  const query = input.value.trim();
  let result;
  try {
    // Reading it again by itself is no activity: it doesn't hold back the automatic lock.
    const quiet = again;
    result = query ? await invoke("search", { query, quiet }) : await invoke("list_items", { quiet });
  } catch (e) {
    if (again) return;
    result = [];
    say(errorText(e), "error");
  }
  if (seq !== searchSeq) return;
  const at = again && items[selected] ? items[selected].id : null;
  items = quickAccessRows(result, query);
  if (result.length) lockedPill.hidden = !result.some((i) => i.locked);
  selected = at ? Math.max(0, items.findIndex((i) => i.id === at)) : 0;
  renderList();
}

/** Locked: Rust hides this window, asks to unlock and then does it; `load` hears how a copy went. */
function unlockFor(item, what) {
  return invoke("quick_access_unlock", { id: item.id, what }).catch((e) => say(errorText(e), "error"));
}

async function copy(item, field) {
  // A username is on the screen anyway: the kept list has it, as in the main window.
  if (item.locked && field !== "username") return unlockFor(item, field);
  try {
    await invoke("copy_field", { id: item.id, field });
  } catch (e) {
    // Locked since the list was read.
    if (isLockedError(e)) return unlockFor(item, field);
    say(errorText(e), "error");
    return;
  }
  copied(field);
}

function copied(field) {
  say(t(COPIED[field]), "ok");
  // Long enough to read, short enough not to be in the way.
  clearTimeout(closing);
  closing = setTimeout(close, 700);
}

function open(item) {
  if (item.locked) return unlockFor(item, "open");
  invoke("quick_access_open", { id: item.id }).catch((e) => say(errorText(e), "error"));
}

function act(i, what) {
  const item = items[i];
  if (!item) return;
  if (what === "open") return open(item);
  if (what === "username") {
    if (!item.username) return say(t("quickaccess.no_username"), "error");
    return copy(item, "username");
  }
  if (what === "code") {
    if (!item.has_totp) return say(t("quickaccess.no_code"), "error");
    return copy(item, "totp");
  }
  // Enter: a login's password; anything else opens.
  if (item.kind !== "login") return open(item);
  if (!item.has_password) return say(t("quickaccess.no_password"), "error");
  return copy(item, "password");
}

async function load(p) {
  // Back after the unlock a locked item asked for: the list and the search stay as they were.
  if (p && (p.copied || p.error)) {
    runSearch({ again: true });
    if (p.copied) copied(p.copied);
    else say(errorText(p.error), "error");
    return;
  }
  closedVaults = (p && p.closed_vaults) || 0;
  clearTimeout(closing);
  closing = null;
  input.value = "";
  say("");
  items = [];
  renderList();
  input.focus();
  await runSearch();
  input.focus();
}

// A login saved or deleted anywhere while this is open. In the background it is hidden and searches when it opens.
function vaultChanged() {
  if (document.hasFocus() && !searching) runSearch({ again: true });
}

input.addEventListener("input", () => { say(""); runSearch(); });
input.addEventListener("keydown", (e) => {
  const what = quickAccessKey(e, isMac());
  if (!what) return;
  e.preventDefault();
  if (what === "down") { selected += 1; renderList(); }
  else if (what === "up") { selected -= 1; renderList(); }
  // Not a row from before the last letters typed: that would copy another item's password.
  else if (searching) searching.then(() => { if (!searching) act(selected, what); });
  else act(selected, what);
});
window.addEventListener("blur", () => {
  setTimeout(() => { if (!document.hasFocus()) close(); }, 150);
});

escapeHides();
listen("quickaccess", load);
listen("lists-changed", vaultChanged).catch(() => {});
load();
