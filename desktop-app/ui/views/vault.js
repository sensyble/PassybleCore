// Unlocked vault: the rail at the window's left edge, the searchable list beside it, item detail,
// editor or settings on the right. On a Mac every Ctrl shortcut is Cmd.
//
// Soft lock ("Keep list visible when locked"): the view keeps the list from the agent (titles,
// usernames, websites, icons; no secrets) and shows secrets as dots. Anything needing a secret or
// changing the vault opens the unlock dialog first, then finishes the action. Locking drops every
// secret from the window (revealed values, the editor and an unsaved edit). Only "Lock completely"
// (Ctrl+Shift+L) drops the list too.
//
// Secrets (card number, codes, hidden fields, 2FA codes) show as dots; Show fetches one from Rust
// (`item_secret`) and Copy copies it in Rust (`copy_field`), so the value never needs to pass through
// the page. What is revealed resets when another item is opened.

import { agoText, askSave, avatar, cardExpired, cardLabel, confirmDiscard, copyToast, emptyNote, errorText, expiryText, formatDate, formatDateTime, formatNumber, h, hasTag, icon, iconButton, identityName, inSentence, invoke, isLockedError, keyLabel, liveTotp, LOCKED_ERROR, maskedCode, modal, modKey, mount, pressEscape, ring, showError, t, tn, toast, tx, withoutStop, withShortcut } from "../lib.js";
import { itemAvatar, watchIcons } from "../siteicons.js";
import { autoStartFailed, forgetFailedStart, listMayAskHello } from "./unlock-model.js";
import { Editor, IDENTITY_GROUPS, itemRuleBadge, KINDS, newerRows, openChangedDialog, theirKeys } from "./editor.js";
import { draftOf, FLUSH_LIMIT_MS, layDraft, newDrafts } from "./drafts-model.js";
import { mergeEdit, takeTheirs } from "./editor-model.js";
import { generatorPanel } from "./generator.js";
import { recentlyGenerated } from "./generated.js";
import { openExportDialog } from "./export.js";
import { HealthView } from "./health.js";
import { copyFieldFor, matchesFilter, rowSubtitle, tagTree, unverifiedCopy } from "./items-model.js";
import { dateExpired, detailRows, isTypedKind, kindLabel, qrPath, typeFilterLabel, typeFilters } from "./item-types-model.js";
import { TrashView } from "./trash.js";
import { AttachmentsSection, setFilesWaiting } from "./attachments.js";
import { ImportView } from "./import.js";
import { MergeSheet, openMergePicker } from "./merge.js";
import {
  APP_PIN,
  deletedText,
  favoriteLabel,
  favoritesText,
  favoriteTarget,
  hintText,
  pairKey,
  pendingSuggestions,
  pruneSelected,
  restoredText,
  selectRange,
  toggleSelected,
} from "./merge-model.js";
import { GetStarted } from "./getstarted.js";
import { openTutorial } from "./help.js";
import { Rail, railButton } from "./rail.js";
import { setTitlebarTools } from "../titlebar.js";
import { hidden as hiddenHere, isMac } from "../platform.js";
import { commandKeys } from "./app-keys.js";
import { acceptClick, filesWaiting, sharedSync, syncButton, syncToast, waitingCount } from "./sync-model.js";
import { LocalReminder } from "./local-reminder.js";
import { googleSignIn } from "./google.js";
import { SettingsView } from "./settings.js";
import { searchSettings } from "./settings-map.js";
import { openSignInAgainDialog } from "./signin.js";
import { UnlockPanel } from "./unlock.js";
import { openLinkDialog, openUnlinkDialog } from "./account-keys.js";
import { closedVaults, whereText } from "./vault-where-model.js";
import { vaultMenuActions } from "./vault-actions.js";
import { breachWatch, healthButtonLabel } from "./health-model.js";
import { escapeCloses, pressCloses } from "./menu-layers-model.js";
import { MAX_PINS, pinnedFirst, rememberPins, togglePin } from "./pins-model.js";
import { teamsButtonLabel, TeamsView } from "./teams.js";
import { openDirectShareDialog, openItemShareDialog, openItemsShareDialog } from "./teams-dialogs.js";
import { sayOnlyManager } from "./teams-handover.js";
import {
  attentionCount,
  defaultSaveVault,
  directShareAllowed,
  filterByVault,
  itemCaps,
  itemRoleNote,
  vaultRoleNote,
  itemVaultId,
  linkedErrorText,
  passwordNotices,
  saveVaultChoices,
  shareTargets,
  shareTargetsOfAll,
  showVaultNames,
  validVaultFilter,
} from "./teams-model.js";

const FILTERS = [
  ["all", t("vault.filter_all")],
  ["favorites", t("vault.filter_favorites")],
  ["used", t("vault.filter_used")],
  ["logins", t("quickpick.logins")],
  ["totp", t("vault.filter_totp")],
  ["passkeys", t("field.passkeys")],
  ["cards", t("vault.filter_cards")],
  ["notes", t("field.notes")],
  ["identities", t("vault.filter_identities")],
];

const TAGS_OPEN_KEY = "passyble.tags.open";

/** What the user chose with the Tags row; before that open, but closed in a window so short that few items would be left. */
function tagsOpen() {
  let chosen = null;
  try {
    chosen = localStorage.getItem(TAGS_OPEN_KEY);
  } catch {
  }
  return chosen === null ? !window.matchMedia("(max-height: 640px)").matches : chosen !== "0";
}

function setTagsOpen(open) {
  try {
    localStorage.setItem(TAGS_OPEN_KEY, open ? "1" : "0");
  } catch {
  }
}

const PUBLIC_FIELDS = new Set(["username", "card_holder", "card_expiry", "identity.full_name", "identity.email", "identity.company"]);

const groupDigits = (text) => (/^[\d ]+$/.test(text) ? text.replace(/\s+/g, "").replace(/(.{4})(?=.)/g, "$1 ") : text);

// Codes refresh only while the window is in use, so an open detail view never blocks auto-lock.
const IDLE_MS = 2 * 60 * 1000;
let lastInput = Date.now();
for (const ev of ["keydown", "mousedown", "mousemove", "wheel"]) {
  window.addEventListener(ev, () => { lastInput = Date.now(); }, { passive: true });
}
const userActive = () => !document.hidden && Date.now() - lastInput < IDLE_MS;

const softLocked = (status) => !!(status && status.locked && status.soft_locked);

const PASSWORD_MASK = "••••••••••••";

/** The first row in sight and how far it is scrolled; null for a list without rows. */
export function listPlace(list) {
  const edge = list.getBoundingClientRect().top;
  const row = [...list.children].find((li) => li.dataset && li.dataset.id && li.getBoundingClientRect().bottom > edge);
  return row ? { id: row.dataset.id, by: edge - row.getBoundingClientRect().top, top: list.scrollTop } : null;
}

/** Puts that row back where it was; a row that is gone leaves the list at the same height. */
export function restorePlace(list, place) {
  if (!place) return;
  list.scrollTop = place.top;
  const row = place.top > 0 ? [...list.children].find((li) => li.dataset && li.dataset.id === place.id) : null;
  if (row) list.scrollTop += row.getBoundingClientRect().top - list.getBoundingClientRect().top + place.by;
}

/** Nothing revealed. `values`: secrets fetched for Show, by field name. */
const hidden = (id = null) => ({ id, password: false, totp: false, values: {} });

// "Not now" on the authenticator-codes hint: the shown pairs (item ids) stay quiet on this computer.
const HINT_KEY = "passyble.mergeHint.dismissed";

function hintDismissed() {
  try {
    const list = JSON.parse(localStorage.getItem(HINT_KEY) || "[]");
    return Array.isArray(list) ? list : [];
  } catch {
    return [];
  }
}

function dismissHint(pairs) {
  try {
    const keys = new Set([...hintDismissed(), ...pairs.map(pairKey)]);
    localStorage.setItem(HINT_KEY, JSON.stringify([...keys].slice(-500)));
  } catch {
  }
}

let dropAsked = null;
/** Dropped files with an item open: "attach", "import", or null, also when newer files are dropped meanwhile. */
function askDropped(files, title) {
  if (dropAsked) dropAsked.close();
  return new Promise((resolve) => {
    let answer = null;
    const label = tn("main.drop_ask", files.length);
    const m = dropAsked = modal({ label, cls: "narrow", onClose: () => { dropAsked = null; resolve(answer); } });
    const pick = (value) => () => { answer = value; m.close(); };
    const attach = h("button", { class: "btn primary", type: "button", text: t("main.drop_attach"), on: { click: pick("attach") } });
    mount(m.box,
      h("div", { class: "row" }, h("span", { class: "modal-icon" }, icon("fileText")), h("h2", { class: "grow", text: label })),
      h("p", { text: t("main.drop_into", { title }) }),
      h("p", { class: "muted drop-names", text: files.join(", ") }),
      h("div", { class: "row modal-actions" }, h("span", { class: "spacer" }),
        h("button", { class: "btn", type: "button", text: t("common.cancel"), on: { click: () => m.close() } }),
        h("button", { class: "btn", type: "button", text: t("import.import"), on: { click: pick("import") } }),
        attach));
    attach.focus();
  });
}

function rowBadges(item, vaultName = null) {
  const caps = itemCaps(item);
  return h(
    "span",
    { class: "badges" },
    item.quarantined ? h("span", { class: "badge-unverified", role: "img", title: t("vault.unverified_copy"), "aria-label": t("vault.unverified_copy") }, icon("alert")) : null,
    item.has_totp ? h("span", { class: "badge-2fa", title: t("vault.has_totp"), text: t("import.has_totp") }) : null,
    item.has_passkey ? h("span", { class: "badge-key", role: "img", title: t("vault.has_passkey"), "aria-label": t("vault.has_passkey") }, icon("passkey")) : null,
    vaultName
      ? h("span", { class: "badge-vault", title: t("teams.in_vault", { vault: vaultName }) }, caps.readOnly ? icon("lock") : null, h("span", { class: "ellipsis", text: vaultName }))
      : null,
  );
}

/** Soft lock: a "Locked" caption in place of a secret's show button; it still reveals after an unlock (`onClick`). */
function lockedCap(label, onClick) {
  return h("button", { class: "locked-cap", type: "button", title: label, "aria-label": `${t("vault.locked")}. ${label}`, on: { click: onClick } }, icon("lock"), t("vault.locked"));
}

const TAGS_SHOWN = 3;
/** The draft of the editor a lock closed. Kept over a full lock, which builds this view anew; only its id. */
let setAside = null;

/** Where a sync is set up and says how it went (settings-map.js). */
const SYNC = { section: "vaults", row: "sync_status" };

/** Text is selected on the page or in a field: Ctrl+C is about that. */
function textSelected() {
  const field = document.activeElement;
  if (field && typeof field.selectionStart === "number" && field.selectionStart !== field.selectionEnd) return true;
  return !!String(window.getSelection() || "");
}

export class VaultView {
  constructor(root, status, onLockChange) {
    this.root = root;
    this.status = status;
    this.onLockChange = onLockChange;
    this.items = [];
    this.known = new Map();
    this.filter = "all";
    this.tagFilter = null;
    this.allItems = [];
    /** Edits that were never saved (`drafts_list`). */
    this.drafts = [];
    // Items whose star is being changed.
    this.starring = new Set();
    this.selectedId = null;
    this.mode = "empty"; // empty | detail | several | edit | settings | import | trash | health | teams | generator
    this.editor = null;
    this.live = null;
    this.searchSeq = 0;
    this.reveal = hidden();
    this.locked = undefined;
    this.unlockDialog = null;

    this.search = h("input", {
      class: "input",
      type: "search",
      placeholder: withShortcut(t("common.search"), "Mod+F"),
      "aria-label": t("quickpick.search"),
      spellcheck: "false",
      autocomplete: "off",
    });
    this.searchBox = h("div", { class: "tb-search", role: "search" }, icon("search"), this.search);
    this.newBtn = h("button", {
      class: "btn primary new-item",
      type: "button",
      title: t("vault.new_title", { shortcut: keyLabel("Mod+N") }),
      "aria-label": t("vault.new"),
      "aria-haspopup": "menu",
      on: { click: () => this.openNewMenu() },
    }, icon("plus"), h("span", { class: "new-label", text: t("vault.new") }), icon("chevronDown", "btn-caret"));
    this.filterName = h("span", { class: "ellipsis" });
    this.filterBtn = h("button", {
      class: "btn ghost small filter-btn",
      type: "button",
      "aria-haspopup": "menu",
      "aria-expanded": "false",
      on: { click: () => this.openFilterMenu() },
    }, this.filterName, icon("chevronDown", "btn-caret"));
    this.filterClear = iconButton("close", t("vault.filter_clear"), () => { this.clearFilters(); this.filterBtn.focus(); }, "ghost small filter-clear");
    this.filters = h("div", { class: "filter-bar" }, this.filterBtn, this.filterClear);
    this.tagPanel = h("div", { class: "tag-panel", hidden: true });
    this.list = h("ul", { class: "list", role: "listbox", "aria-label": t("merge.items"), tabindex: "0" });
    this.listHead = h("div", { class: "list-head", "aria-hidden": "true" });
    this.tagsAll = false;
    this.pane = h("main", { class: "pane" });
    this.settingsNav = h("nav", { class: "settings-nav", "aria-label": t("settings.sections"), hidden: true });
    this.settingsNav.addEventListener("keydown", (e) => this.settingsNavKeys(e));
    this.syncBtn = railButton("sync", t("settings.sync_now"), () => this.syncClicked(), "sync-btn nav-sync");
    this.syncPill = h("button", { class: "pill", type: "button", hidden: true, on: { click: () => this.pillClicked() } });
    this.lockPill = h(
      "button",
      {
        class: "pill locked",
        type: "button",
        hidden: true,
        title: t("vault.locked_title"),
        on: { click: () => this.unlock({ hello: true }) },
      },
      icon("lock"),
      t("vault.locked"),
    );
    this.lockBtn = railButton("lock", withShortcut(t("tray.lock"), "Mod+L"), () => this.lockClicked(), "nav-lock");
    this.lockBtn.addEventListener("contextmenu", (e) => {
      e.preventDefault();
      this.openLockMenu();
    });
    this.signInNeeded = false;
    this.signedOut = false;
    // Notes above the list: styles.css shows the first of them only, so the list stays in sight.
    this.offer = h("div", { class: "side-note", hidden: true });
    this.linkOffer = h("div", { class: "side-note", hidden: true });
    this.ruleCard = h("div", { class: "side-note", hidden: true });
    this.localReminder = new LocalReminder({ onSetUp: (vault) => this.setUpSync(vault) });
    this.multi = new Set();
    this.selectBar = h("div", { class: "select-bar", role: "toolbar", "aria-label": t("vault.selected_items"), hidden: true });
    this.localReminder.el.classList.add("side-note");
    this.mergeHint = h("div", { class: "side-note", hidden: true });
    this.suggestions = [];
    this.gearBtn = railButton("gear", withShortcut(t("rail.settings"), "Mod+,"), () => this.showSettings(), "nav-settings");
    this.gearBtn.classList.add("has-badge");
    this.gearBadge = h("span", { class: "badge-dot", hidden: true, "aria-hidden": "true" });
    this.gearBtn.append(this.gearBadge);
    // The list's foot: the open vault (opens the vault menu) and, while signed in, the Passyble account.
    this.vaultName = h("span", { class: "grow ellipsis" });
    this.switchBtn = h(
      "button",
      { class: "btn ghost vault-switch", type: "button", title: t("vault.switch_title"), "aria-haspopup": "menu", on: { click: () => this.openVaultMenu() } },
      icon("key"),
      this.vaultName,
      icon("chevronUp"),
    );
    this.accountBtn = h("button", { class: "btn ghost account-who", type: "button", on: { click: () => this.showSettings({ section: "account" }) } });
    this.accountRow = h("div", { class: "sidebar-account", hidden: true },
      this.accountBtn,
      iconButton("gear", withShortcut(t("rail.settings"), "Mod+,"), () => this.showSettings(), "ghost small account-gear"));
    this.switchDialog = null;
    this.teams = null;
    this.openVaults = [];
    this.vaultFilter = null;
    // Pinned vault ids in pin order (some may name vaults this PC doesn't list).
    this.pins = [];
    this.teamsBtn = railButton("users", t("teams.title"), () => this.showTeams(), "nav-teams");
    this.teamsBtn.classList.add("has-badge");
    this.teamsBadge = h("span", { class: "badge-dot", hidden: true, "aria-hidden": "true" });
    this.teamsBtn.append(this.teamsBadge);
    this.teamsBtn.hidden = true;
    this.healthBtn = railButton("health", t("health.title"), () => this.showHealth(), "nav-health");
    this.healthBtn.classList.add("has-badge");
    this.healthBadge = h("span", { class: "badge-dot", hidden: true, "aria-hidden": "true" });
    this.healthBtn.append(this.healthBadge);

    this.rail = new Rail([
      [
        ["home", railButton("home", t("rail.home"), () => this.goHome(), "nav-home")],
        ["favorites", railButton("star", t("vault.filter_favorites"), () => this.goHome("favorites"), "nav-favorites")],
      ],
      [
        ["generator", railButton("dice", t("rail.generator"), () => this.showGenerator(), "nav-generator")],
        ["health", this.healthBtn],
        ["trash", railButton("trash", t("trash.title"), () => this.showTrash(), "nav-trash")],
        ["teams", this.teamsBtn],
      ],
      null,
      [
        ["more", this.moreBtn = railButton("more", t("vault.more_title"), () => this.openMoreMenu(), "nav-more")],
        ["help", railButton("help", t("help.title"), () => this.showSettings({ section: "help" }), "nav-help")],
        ["settings", this.gearBtn],
      ],
      [
        ["sync", this.syncBtn],
        ["lock", this.lockBtn],
      ],
    ]);

    mount(
      root,
      h(
        "div",
        { class: "app has-rail" },
        this.rail.el,
        h(
          "aside",
          { class: "sidebar" },
          h("div", { class: "sidebar-top" }, this.filters, this.tagPanel),
          this.settingsNav,
          this.ruleCard,
          this.linkOffer,
          this.offer,
          this.localReminder.el,
          this.mergeHint,
          this.selectBar,
          this.listHead,
          this.list,
          h("div", { class: "sidebar-foot" }, h("div", { class: "vault-head" }, this.switchBtn, this.lockPill, this.syncPill), this.accountRow),
        ),
        this.pane,
      ),
    );
    this.app = root.querySelector(".app");
    setTitlebarTools(this.searchBox, this.newBtn);

    this.search.addEventListener("input", () => (this.searchesSettings ? this.paintSettingsNav() : this.searchItems()));
    this.search.addEventListener("keydown", (e) => this.listKeys(e));
    this.list.addEventListener("keydown", (e) => this.listKeys(e));
    this.list.addEventListener("keydown", (e) => this.listMenuKey(e));

    this.onEscape = (e) => this.pageEscape(e);
    document.addEventListener("keydown", this.onEscape);

    this.renderFilters();
    this.syncStatus(status.sync || {});
    invoke("update_status").then((u) => this.updateState(u)).catch(() => {});
    this.update(status);
    this.showEmpty();
    this.reload();
    this.loadTeams();
    this.loadFinds();
    this.loadAccount();
    this.search.focus();
    if (!this.locked) this.bringEditBack();
  }

  async loadAccount() {
    if (this.destroyed) return;
    const seq = (this.accountSeq = (this.accountSeq || 0) + 1);
    const status = await invoke("account_status").catch(() => null);
    if (seq !== this.accountSeq || this.destroyed) return;
    const email = (status && status.signed_in && status.account && status.account.email) || "";
    this.accountRow.hidden = !email;
    if (!email) return;
    const label = t("account.signed_in", { email });
    this.accountBtn.title = label;
    this.accountBtn.setAttribute("aria-label", label);
    mount(this.accountBtn, avatar(email), h("span", { class: "grow ellipsis", text: email }));
  }

  /** The dot on Password health: finds of the automatic checks nobody has looked at. Locked, it stays as it was. */
  async loadFinds() {
    if (this.destroyed || this.locked) return;
    const seq = (this.findsSeq = (this.findsSeq || 0) + 1);
    const watch = await invoke("breach_watch_status").then(breachWatch, () => null);
    if (!watch || this.destroyed || seq !== this.findsSeq) return;
    this.healthBadge.hidden = !watch.unread;
    const label = healthButtonLabel(watch.unread);
    this.healthBtn.title = label;
    this.healthBtn.setAttribute("aria-label", label);
  }

  /** The Teams and Family overview and open vaults, reloaded after an unlock and on `teams-changed`. */
  async loadTeams() {
    if (this.destroyed) return;
    const seq = (this.teamsSeq = (this.teamsSeq || 0) + 1);
    let overview = null;
    let vaults = [];
    let pins = null;
    if (!this.locked) {
      [overview, vaults, pins] = await Promise.all([
        invoke("teams_overview").catch(() => null),
        invoke("vault_items_vaults").catch(() => []),
        invoke("vault_pins").catch(() => null),
      ]);
    }
    if (seq !== this.teamsSeq || this.destroyed) return;
    // Soft-locked: keep what was known (the list keeps its vault names).
    if (this.locked && this.teams) return;
    this.teams = overview;
    const wereOpen = this.openVaults.length;
    this.openVaults = Array.isArray(vaults) ? vaults : [];
    // A shared vault's drafts are listed while it is open.
    if (this.openVaults.length !== wereOpen) this.loadDrafts();
    if (pins) this.setPins(pins.pins);
    const filter = validVaultFilter(this.vaultFilter, this.openVaults);
    const filterChanged = filter !== this.vaultFilter;
    this.vaultFilter = filter;
    const visible = !!(overview && overview.visible);
    this.teamsBtn.hidden = !visible;
    this.rail.refresh();
    const count = attentionCount(overview);
    this.teamsBadge.hidden = !count;
    const label = teamsButtonLabel(count);
    this.teamsBtn.title = label;
    this.teamsBtn.setAttribute("aria-label", label);
    this.renderFilters();
    this.renderRuleCard();
    this.paintSync();
    if (filterChanged || showVaultNames(this.openVaults)) this.renderList();
    this.paintPageActions();
  }

  async loadPins() {
    if (this.destroyed || this.locked) return;
    const pins = await invoke("vault_pins").catch(() => null);
    if (!pins || this.destroyed) return;
    this.setPins(pins.pins);
    this.renderFilters();
    if (this.teamsView) this.teamsView.pinsChanged();
  }

  setPins(pins) {
    this.pins = pins || [];
    if (this.status && this.status.active_vault) rememberPins(this.status.active_vault, this.pins);
  }

  pinnableIds() {
    const local = ((this.status && this.status.vaults) || []).map((v) => v.vault_id).filter(Boolean);
    return [...new Set([...this.openVaults.map((v) => v.id), ...local])];
  }

  isPinned(id) {
    return !!id && this.pins.includes(id);
  }

  async setPinned(id, pin) {
    if (this.locked) return this.withUnlock(() => this.setPinned(id, pin));
    const next = togglePin(this.pins, id, pin, this.pinnableIds());
    if (next.full) {
      toast(t("vault.pins_full", { max: MAX_PINS }));
      return;
    }
    try {
      const saved = await invoke("set_vault_pins", { ids: next.pins });
      this.setPins(saved.pins);
    } catch (e) {
      toast(errorText(e), "error");
      return;
    }
    this.renderFilters();
    if (this.teamsView) this.teamsView.pinsChanged();
  }

  pinAction(id) {
    return id ? { pinned: this.isPinned(id), onToggle: () => this.setPinned(id, !this.isPinned(id)) } : null;
  }

  renderRuleCard() {
    const policy = this.teams && this.teams.password_policy;
    const notice = passwordNotices(policy).find((n) => n.kind === "second");
    if (!notice) {
      this.ruleCard.hidden = true;
      mount(this.ruleCard);
      return;
    }
    const name = (notice.vault && notice.vault.name) || "";
    const set = h("button", { class: "btn primary small", type: "button", text: t("password_mode.set_second"), on: { click: () => openUnlinkDialog({
      vaultName: name,
      second: true,
      onDone: () => this.loadTeams(),
    }) } });
    mount(this.ruleCard,
      h("div", { class: "offer", role: "region", "aria-label": notice.title },
        icon("shieldAlert"),
        h("div", { class: "grow" },
          h("div", { class: "t", text: notice.title }),
          h("div", { class: "hint", text: notice.text }),
          h("div", { class: "row" }, set))));
    this.ruleCard.hidden = false;
  }

  teamsChanged() {
    this.loadTeams();
    this.loadAccount();
    if (this.teamsView) this.teamsView.changed();
  }

  showTeams(section = null) {
    if (this.locked) {
      this.withUnlock(() => this.showTeams(section));
      return;
    }
    this.leave(() => this.openTeams(section));
  }

  openTeams(section) {
    this.leavePane();
    this.mode = "teams";
    this.teamsView = new TeamsView(this.pane, {
      onClose: () => this.leave(() => { this.teamsView = null; this.closePage(); }),
      onChanged: () => { this.reload(); this.loadTeams(); },
      onSections: (sections, current, name) => this.teamSections(sections, current, name),
      onOpenItem: (id) => this.showItem(id),
      pins: () => this.pins,
      onPin: (id, pin) => this.setPinned(id, pin),
      onVaultSettings: (id) => {
        const vault = ((this.status && this.status.vaults) || []).find((v) => v.id === id);
        if (vault) this.setUpSync(vault);
      },
      onError: (e, retry) => this.failed(e, retry),
    }, { section });
    // Out of the search box: what is typed next belongs to this page.
    this.teamsView.focus();
  }

  vaultNameOf(item) {
    if (!showVaultNames(this.openVaults)) return null;
    const id = itemVaultId(item);
    const v = this.openVaults.find((x) => x.id === id) || (item && item.vault);
    return v ? v.name : null;
  }

  async shareItem(item, mode) {
    if (this.locked) return this.withUnlock(() => this.shareItem(item, mode));
    const r = await openItemShareDialog(item, this.openVaults, mode, this.teams && this.teams.password_policy);
    if (!r) return undefined;
    await this.reload();
    this.loadTeams();
    const id = r.item_id || item.id;
    if (this.items.some((i) => i.id === id)) this.select(id);
    return r;
  }

  /** The selected items, and where `mode` can put at least one of them. */
  selectedTargets(mode) {
    const items = [...this.multi].map((id) => this.known.get(id)).filter(Boolean);
    const policy = this.teams && this.teams.password_policy;
    return { items, targets: shareTargetsOfAll(items, this.openVaults, mode, policy && policy.blocked_vaults) };
  }

  async shareSelected(mode) {
    if (this.locked) return this.withUnlock(() => this.shareSelected(mode));
    const { items } = this.selectedTargets(mode);
    if (!items.length) return undefined;
    const open = mode === "move" && (this.mode === "detail" || this.mode === "edit") && items.some((i) => i.id === this.selectedId);
    const go = async () => {
      const r = await openItemsShareDialog(items, this.openVaults, mode, this.teams && this.teams.password_policy);
      if (!r) return;
      this.multi = new Set();
      await this.reload();
      this.loadTeams();
      // The open item went to another vault, where it has a new id.
      if (this.selectedId && this.mode === "detail" && !this.known.has(this.selectedId)) {
        this.selectedId = null;
        this.showEmpty();
      }
    };
    return open ? this.leave(go) : go();
  }

  async shareWithPerson(item) {
    if (this.locked) return this.withUnlock(() => this.shareWithPerson(item));
    const policy = this.teams && this.teams.policy ? this.teams.policy.effective : null;
    const r = await openDirectShareDialog({ items: [item.id], itemTitle: item.title, policy });
    if (r) {
      this.reload();
      this.loadTeams();
      if (r.vault && r.org) sayOnlyManager(r.org, r.vault.id, r.vault.name, () => this.showTeams(`choice:${r.org.id}`));
    }
    return r;
  }

  update(status) {
    const was = this.locked;
    const locked = softLocked(status);
    this.status = status;
    this.locked = locked;
    // Open: a vault whose start by itself failed may try again after the next lock.
    if (!status.locked) for (const v of status.vaults || []) if (v.active) forgetFailedStart(v.id);
    this.lockPill.hidden = !locked;
    this.app.classList.toggle("soft-locked", locked);
    this.lockBtn.title = locked ? t("vault.lock_completely_ellipsis") : withShortcut(t("tray.lock"), "Mod+L");
    this.lockBtn.setAttribute("aria-label", locked ? t("vault.lock_completely_ellipsis") : t("tray.lock"));
    if (locked) this.lockBtn.setAttribute("aria-haspopup", "menu");
    else this.lockBtn.removeAttribute("aria-haspopup");
    if (was !== undefined && was !== locked) {
      if (locked) this.onSoftLock();
      else this.onUnlocked();
    }
    if (locked && this.unlockDialog && this.unlockDialog.panel) {
      const vault = (status.vaults || []).find((v) => v.active);
      if (vault) this.unlockDialog.panel.update(status, vault);
    }
    // The browser or auto-type is waiting for an unlock: the master password, over the list.
    if (locked && status.unlock_requested && !this.unlockDialog) this.unlock();
    this.syncAvailable = !!(status.sync_configured ?? status.webdav_configured) || !!status.shared_sync;
    this.setWaiting(status.files_waiting);
    this.renderVaultTitle(status);
    this.switchBtn.title = (status.vaults || []).length > 1
      ? t("vault.switch_named", { vault: status.active_vault_name || t("onboarding.vault") })
      : t("vault.switch_or_add");
    this.renderOffer(status);
    this.renderLinkOffer(status, locked);
    this.localReminder.update(status);
  }

  /** Offers to link the open personal vault to the signed-in account's password; "Not now" is kept (`vault_link_decline`). */
  renderLinkOffer(status, locked) {
    const active = (status.vaults || []).find((v) => v.active);
    if (locked || !active || active.linked_account) {
      this.linkOffer.hidden = true;
      return;
    }
    if (this.linkChecked === active.id) return;
    this.linkChecked = active.id;
    invoke("account_keys_status").then((s) => {
      const v = s && s.active_vault;
      if (!v || !v.offer_link || v.id !== active.id) return;
      const later = h("button", { class: "btn ghost small", type: "button", text: t("common.not_now"), on: { click: () => {
        this.linkOffer.hidden = true;
        invoke("vault_link_decline").catch(() => {});
      } } });
      const go = h("button", { class: "btn primary small", type: "button", text: t("account_keys.link_short"), on: { click: () => openLinkDialog({
        vaultName: v.name || "",
        onDone: () => {
          this.linkOffer.hidden = true;
          invoke("status").then((st) => this.update && this.update(st)).catch(() => {});
        },
      }) } });
      mount(this.linkOffer,
        h("div", { class: "offer", role: "region", "aria-label": t("account_keys.title") },
          icon("link"),
          h("div", { class: "grow" },
            h("div", { class: "t", text: t("account_keys.link_title") }),
            h("div", { class: "hint", text: t("account_keys.link_offer_text") }),
            h("div", { class: "row" }, go, later))));
      this.linkOffer.hidden = false;
    }).catch(() => {});
  }

  setUpSync(vault) {
    if (vault.active) this.showSettings(SYNC);
    else this.switchTo(vault, { settings: SYNC });
  }

  renderOffer(status) {
    if (!status.offer_hello || this.offerDone) {
      this.offer.hidden = true;
      mount(this.offer);
      return;
    }
    if (!this.offer.hidden) return;
    const msg = h("div", { class: "hint", role: "status" });
    const on = h("button", { class: "btn primary small", type: "button" }, t("common.turn_on"));
    on.addEventListener("click", async () => {
      on.disabled = true;
      msg.textContent = t("vault.confirm_hello");
      try {
        const r = await invoke("enable_hello");
        this.offerDone = true;
        this.renderOffer(status);
        toast(r && r.warning ? r.warning : t("vault.hello_on"), "", r && r.warning ? 9000 : 0);
      } catch (e) {
        showError(msg, e);
        on.disabled = false;
      }
    });
    const later = h("button", {
      class: "btn ghost small",
      type: "button",
      text: t("common.not_now"),
      on: {
        click: () => {
          this.offerDone = true;
          this.renderOffer(status);
          invoke("dismiss_hello_offer").catch(() => {});
        },
      },
    });
    mount(
      this.offer,
      h("div", { class: "offer", role: "region", "aria-label": t("settings.windows_hello") },
        icon("hello"),
        h("div", { class: "grow" },
          h("div", { class: "t", text: t("vault.hello_offer") }),
          h("div", { class: "hint", text: t("vault.hello_offer_text") }),
          h("div", { class: "row" }, on, later),
          msg)),
    );
    this.offer.hidden = false;
  }

  /** The "Switch vault" menu. Picking another vault asks for its unlock over this one, which stays open until then. */
  openVaultMenu(anchor = this.switchBtn) {
    if (this.skipAnchorClick === anchor && Date.now() - this.skipAnchorAt < 1000) {
      // This click only closed the menu (its mousedown did).
      this.skipAnchorClick = null;
      return;
    }
    const vaults = pinnedFirst((this.status && this.status.vaults) || [], this.pins, (v) => v.vault_id, (v) => v.active);
    const where = (v) => (v.google_email ? "cloud" : v.webdav_host ? "server" : "monitor");
    const pin = (v) => (this.locked ? null : this.pinAction(v.vault_id));
    const own = (v) => vaultMenuActions(v, { locked: this.locked, onChanged: () => this.onLockChange() });
    const actions = vaults.map((v) => v.active
      ? [where(v), v.name, () => {}, "current", whereText(v, t), pin(v), null, own(v)]
      : [where(v), v.name, () => this.switchTo(v), "", whereText(v, t), pin(v), null, own(v)]);
    if (actions.length) actions.push("sep");
    actions.push(["plus", t("vault.add_vault"), () => this.addVault()]);
    const r = anchor.getBoundingClientRect();
    this.openMenu(actions, r.left, r.bottom + 4, t("vault.switch_title"), { anchor });
    if (this.itemMenu) {
      this.itemMenu.classList.add("vault-menu");
      this.itemMenu.style.minWidth = `${Math.round(Math.max(r.width, 240))}px`;
      const m = this.itemMenu.getBoundingClientRect();
      this.itemMenu.style.left = `${Math.max(8, Math.min(r.left, window.innerWidth - m.width - 8))}px`;
      // No room under the button (the list's foot): the menu opens upward, clear of it.
      if (r.bottom + 4 + m.height > window.innerHeight - 8) this.itemMenu.style.top = `${Math.max(8, r.top - 4 - m.height)}px`;
      const current = this.itemMenu.querySelector(".menu-item.current");
      if (current) {
        current.setAttribute("aria-current", "true");
        current.append(icon("check", "menu-check"));
      }
    }
  }

  switchToId(id) {
    const vault = ((this.status && this.status.vaults) || []).find((v) => v.id === id);
    if (vault && !vault.active) this.switchTo(vault);
  }

  /** Another vault from the menu: its unlock form over this vault. Cancel, Esc or a wrong master password keeps this vault open. */
  switchTo(vault, options = {}) {
    if (this.unlockDialog || this.switchDialog) return;
    this.leave(() => this.openSwitchDialog(vault, options));
  }

  openSwitchDialog(vault, options) {
    if (this.unlockDialog || this.switchDialog) return;
    const box = h("div", { class: "modal narrow unlock-modal", role: "dialog", "aria-modal": "true", "aria-label": t("prompt.unlock_title", { vault: vault.name }) });
    const backdrop = h("div", { class: "modal-backdrop" }, box);
    let panel = null;
    const dialog = {};
    const keys = (e) => {
      if (e.key !== "Escape" || (panel && panel.busy)) return;
      e.preventDefault();
      e.stopPropagation();
      dialog.close();
    };
    dialog.close = () => {
      if (this.switchDialog !== dialog) return;
      this.switchDialog = null;
      document.removeEventListener("keydown", keys, true);
      if (panel) panel.destroy();
      backdrop.remove();
      if (!this.destroyed) this.switchBtn.focus({ preventScroll: true });
    };
    this.switchDialog = dialog;
    document.body.append(backdrop);
    document.addEventListener("keydown", keys, true);
    const status = { ...this.status, unlock_requested: false };
    panel = new UnlockPanel(box, vault, status, () => {
      dialog.close();
      window.dispatchEvent(new CustomEvent("pass-vault-switched", { detail: options.settings || null }));
    }, {
      onCancel: () => dialog.close(),
      autoHello: false,
      reason: t("vault.switch_reason", { vault: this.status.active_vault_name || t("onboarding.vault") }),
      // While it unlocks, the vault being left locks first (main.js keeps this view meanwhile).
      onBusy: (busy) => {
        window.dispatchEvent(new CustomEvent("pass-vault-switching", { detail: busy }));
      },
    });
    panel.focus();
  }

  addVault() {
    this.leave(() => window.dispatchEvent(new CustomEvent("pass-add-vault")));
  }

  activeVault() {
    return ((this.status && this.status.vaults) || []).find((v) => v.active) || null;
  }

  lockClicked() {
    if (this.skipAnchorClick === this.lockBtn && Date.now() - this.skipAnchorAt < 1000) {
      // This click only closed the lock menu (its mousedown did).
      this.skipAnchorClick = null;
      return;
    }
    if (this.locked) this.openLockMenu();
    else this.lockNow();
  }

  openLockMenu() {
    const actions = [];
    if (!this.locked) {
      const keeps = !(this.status && this.status.keep_list === false);
      actions.push(["lock", t("tray.lock"), () => this.lockNow(), "", keeps ? t("vault.lock_keeps_list") : ""]);
    }
    actions.push(["lock", t("tray.lock_completely"), () => this.lockCompletely(), "", t("vault.lock_completely_hint")]);
    const r = this.lockBtn.getBoundingClientRect();
    this.openMenu(actions, r.left, r.top - 4, t("tray.lock"), { anchor: this.lockBtn });
  }

  /** "Lock completely" (Ctrl+Shift+L): also forgets the copy kept for the next start; no Windows Hello right away (the user locked on purpose). */
  async lockCompletely() {
    // A lock never waits for an answer: an edit comes back after the unlock, what no draft keeps goes, and the toast says which.
    await this.keepEdit();
    if (this.unsaved()) toast(t(this.editKept() ? "vault.edit_kept" : "vault.edit_discarded"), "", 6000);
    Promise.resolve(invoke("lock", { full: true, forget: true })).catch(() => {});
  }

  async lockNow() {
    await this.keepEdit();
    Promise.resolve(invoke("lock")).catch(() => {});
  }

  /** Writes the open edit's draft before the window locks; a slow drive never holds the lock up. */
  async keepEdit() {
    const keeper = this.mode === "edit" && this.editor && this.editor.keeper;
    if (keeper) await Promise.race([keeper.flush(), new Promise((r) => { setTimeout(r, FLUSH_LIMIT_MS); })]);
  }

  /** Whether the open edit is kept as a draft: a lock or Quit doesn't lose it. */
  editKept() {
    return this.mode === "edit" && !!this.editor && !!this.editor.keeper && this.editor.keeper.kept;
  }

  /** The open edit goes with the lock: its draft comes back after the unlock (`bringEditBack`). */
  setEditAside() {
    const { editor } = this;
    if (this.mode !== "edit" || !editor || !editor.keeper) return;
    editor.keeper.stop();
    if (editor.dirty && editor.keeper.id) setAside = editor.keeper.id;
  }

  /** The drafts, for the pages that offer them. */
  async loadDrafts() {
    const seq = (this.draftSeq = (this.draftSeq || 0) + 1);
    const drafts = this.locked ? [] : await invoke("drafts_list").catch(() => []);
    if (seq !== this.draftSeq || this.destroyed) return;
    this.drafts = Array.isArray(drafts) ? drafts : [];
    this.paintDrafts();
  }

  /** After an unlock: the editor that was open before the lock opens again, unless the user is on to something else. */
  async bringEditBack() {
    const id = setAside;
    setAside = null;
    const asked = this.unlockingFor;
    await this.loadDrafts();
    const find = () => id && this.drafts.find((d) => d.id === id);
    // One of a shared vault is listed once that vault is open.
    if (id && !find()) {
      await this.loadTeams();
      await this.loadDrafts();
    }
    const draft = find();
    if (!draft || asked || this.destroyed || this.locked) return;
    if ((this.mode !== "empty" && this.mode !== "detail") || document.querySelector(".modal-backdrop, .menu")) return;
    this.openDraft(draft);
  }

  /** What the page on show offers: the item's own unsaved changes, or on the start page the new items nobody saved. */
  paintDrafts() {
    const slot = this.draftSlot;
    if (!slot || !slot.isConnected) return;
    const list = this.locked ? [] : this.mode === "detail" ? [draftOf(this.drafts, this.current && this.current.id)].filter(Boolean)
      : this.mode === "empty" ? newDrafts(this.drafts) : [];
    const all = list.length < 2 ? null
      : h("div", { class: "row draft-all" },
        h("span", { class: "faint grow", text: t("draft.kept") }),
        h("button", { class: "btn small ghost", type: "button", text: t("draft.discard_all"), on: { click: () => this.discardDraft(...list) } }));
    mount(slot, all, list.map((d) => h("div", { class: "locked-note draft-note", role: "note" },
      icon("history"),
      h("div", { class: "grow" },
        d.item_id ? null : h("div", { class: "ellipsis", text: d.title || (KINDS.find(([k]) => k === d.kind) || KINDS[0])[1] }),
        h("div", { class: d.item_id ? "" : "faint", text: `${t(d.item_id ? "draft.unsaved" : "draft.new_unsaved")} · ${agoText(d.changed_at)}` }),
        all ? null : h("div", { class: "faint", text: t("draft.kept") })),
      h("div", { class: "actions" },
        h("button", { class: "btn small ghost", type: "button", text: t("editor.discard_confirm"), on: { click: () => this.discardDraft(d) } }),
        h("button", { class: "btn small", type: "button", text: t("editor.keep_editing"), on: { click: () => this.openDraft(d) } })))));
  }

  async discardDraft(...drafts) {
    if (!(await confirmDiscard())) return;
    for (const { id } of drafts) await invoke("draft_discard", { id }).catch((e) => toast(errorText(e), "error"));
    this.loadDrafts();
  }

  /** Goes on with a draft: in the item's editor, or in a new item's. */
  openDraft(draft) {
    if (this.locked) return this.withUnlock(() => this.openDraft(draft));
    return this.leave(() => (draft.item_id ? this.edit({ id: draft.item_id }) : this.edit(null, draft.kind, { draft })));
  }

  /**
   * The form with draft `d` in it, for an editor that opened on the item as it is now. What changed on both sides is the
   * user's choice; null: they left the draft for later, or dropped it.
   */
  async draftForm(d, editor) {
    const { base, mine, summary } = d;
    const form = editor.collect({ peek: true });
    const edited = layDraft(form, mine, base);
    if (!summary.base_changed || !summary.item_id) return edited;
    const before = layDraft(form, base, mine);
    const merged = mergeEdit({ loaded: before, fresh: form, base: before, mine: edited });
    const rows = newerRows(merged.theirs, form, merged.item);
    if (!rows.length) return merged.item;
    const choice = await openChangedDialog(rows, { draft: true });
    if (choice === "newer") invoke("draft_discard", { id: summary.id }).catch(() => {});
    return choice === "save" ? takeTheirs(merged.item, form, theirKeys(rows)) : null;
  }

  destroy() {
    this.setEditAside();
    this.destroyed = true;
    document.removeEventListener("keydown", this.onEscape);
    this.rail.destroy();
    setTitlebarTools();
    if (this.unlockDialog) this.unlockDialog.done(false);
    if (this.switchDialog) this.switchDialog.close();
    this.closeItemMenu(false);
    this.closeMergeUi();
    this.closeQr();
    this.stopLive();
    this.current = null;
    mount(this.root);
  }

  /** Locked with the list kept: every secret leaves the window; the list, search and selection stay. An unsaved edit is lost. */
  onSoftLock() {
    this.closeItemMenu(false);
    this.closeMergeUi();
    this.closeQr();
    this.suggestions = [];
    this.renderMergeHint();
    this.stopLive();
    this.reveal = hidden();
    const lostEdit = !!this.unsaved();
    const kept = this.editKept();
    this.setEditAside();
    this.drafts = [];
    const id = (this.mode === "detail" || this.mode === "edit") && this.selectedId ? this.selectedId : null;
    if (this.importView && this.mode === "import") this.importView.destroy();
    this.editor = null;
    this.settingsView = null;
    this.importView = null;
    this.current = null;
    mount(this.pane);
    if (id) {
      this.mode = "detail";
      this.select(id);
    } else {
      this.showEmpty();
    }
    if (lostEdit) toast(t(kept ? "vault.edit_kept" : "vault.edit_discarded"), "", 6000);
    this.reload();
  }

  onUnlocked() {
    this.bringEditBack();
    if (this.unlockDialog) this.unlockDialog.done(true);
    this.reload();
    this.loadTeams();
    this.loadFinds();
    if (this.mode === "empty" && !this.getStarted && this.status.get_started) this.showEmpty();
    if (this.mode === "detail" && this.current) {
      const id = this.current.id;
      invoke("get_item", { id })
        .then((fresh) => {
          if (!this.locked && this.mode === "detail" && this.current && this.current.id === id) this.showDetail(fresh);
        })
        .catch(() => {});
    }
  }

  /**
   * The user opened the window, or brought it to the front, over the locked list: Windows Hello starts, or a
   * vault remembered on this PC opens, by itself if the app grants it (`take_auto_hello`, once per opening; never for a lock, a resume or a sign-in).
   * Calling it off closes the dialog again and leaves the list as it was.
   */
  async windowOpened() {
    if (!this.locked || this.askingHello) return;
    this.askingHello = true;
    const covered = () => !!(this.unlockDialog || this.switchDialog || document.querySelector(".modal-backdrop, .menu"));
    try {
      const status = await invoke("status");
      const vault = (status.vaults || []).find((v) => v.active);
      if (!vault) return;
      const access = await invoke("vault_access", { vaultId: vault.id }).catch(() => null);
      const linked = access && access.kind === "account" ? access : null;
      if (this.destroyed || !this.locked || !listMayAskHello({ status, linked, covered: covered() })) return;
      if (autoStartFailed(vault.id)) return;
      const granted = await invoke("take_auto_hello");
      if (granted && !this.destroyed && this.locked && !covered()) this.unlock({ hello: true, opened: true });
    } catch {
      // Nothing starts by itself; any item still asks to unlock.
    } finally {
      this.askingHello = false;
    }
  }

  /** Runs `action` with the vault unlocked, after the unlock dialog if needed; cancelled means nothing happens. */
  async withUnlock(action) {
    if (this.locked) {
      // The unlock is for `action`: an edit set aside is offered, not opened over it.
      this.unlockingFor = true;
      const open = await this.unlock({ hello: true });
      this.unlockingFor = false;
      if (!open) return undefined;
    }
    if (this.destroyed) return undefined;
    return action();
  }

  /** A failed action. If the vault locked meanwhile: unlock and `retry` (rate limited so it can't loop); else a toast. */
  failed(e, retry) {
    const now = Date.now();
    if (isLockedError(e) && retry && !this.destroyed && now - (this.lastRetry || 0) > 2000) {
      this.lastRetry = now;
      this.unlock({ hello: true }).then((ok) => { if (ok && !this.destroyed) retry(); });
      return;
    }
    toast(errorText(e), "error");
  }

  /** The unlock dialog over the list. Resolves `true` once unlocked (here or elsewhere), `false` if cancelled or locked completely. `hello`: start Windows Hello at once (not for unlocks the browser or auto-type asked for). `opened`: Hello started by itself (`windowOpened`), so calling it off closes the dialog. */
  unlock({ hello = false, opened = false } = {}) {
    if (this.unlockDialog) return this.unlockDialog.promise;
    let resolve;
    const dialog = { promise: new Promise((r) => { resolve = r; }), panel: null, backdrop: null, keys: null };
    dialog.done = (ok) => {
      if (this.unlockDialog !== dialog) return;
      this.unlockDialog = null;
      if (dialog.keys) document.removeEventListener("keydown", dialog.keys, true);
      if (dialog.panel) dialog.panel.destroy();
      if (dialog.backdrop) dialog.backdrop.remove();
      resolve(!!ok);
    };
    this.unlockDialog = dialog;
    this.openUnlockDialog(dialog, hello, opened);
    return dialog.promise;
  }

  async openUnlockDialog(dialog, hello, opened) {
    const status = await invoke("status").catch(() => null);
    if (this.unlockDialog !== dialog) return;
    if (status && !status.locked) {
      this.update(status);
      dialog.done(true);
      return;
    }
    const vault = status && (status.vaults || []).find((v) => v.active);
    if (!softLocked(status) || !vault || this.destroyed) {
      dialog.done(false);
      return;
    }
    const cancel = () => {
      if ((this.status && this.status.unlock_requested) || status.unlock_requested) invoke("cancel_unlock").catch(() => {});
      dialog.done(false);
    };
    dialog.keys = (e) => {
      if (e.key !== "Escape") return;
      e.preventDefault();
      e.stopPropagation();
      cancel();
    };
    const box = h("div", { class: "modal narrow unlock-modal", role: "dialog", "aria-modal": "true", "aria-label": t("prompt.unlock_title", { vault: vault.name }) });
    dialog.backdrop = h("div", { class: "modal-backdrop" }, box);
    document.body.append(dialog.backdrop);
    document.addEventListener("keydown", dialog.keys, true);
    dialog.panel = new UnlockPanel(box, vault, status, async () => {
      const now = await invoke("status").catch(() => null);
      if (now) this.update(now);
      dialog.done(!!now && !now.locked);
    }, {
      onCancel: cancel,
      autoHello: hello && !status.unlock_requested,
      reason: opened ? null : t("vault.unlock_reason"),
      onHelloCancelled: opened ? cancel : null,
      onRemoved: cancel,
    });
    dialog.panel.focus();
  }

  updateState(u) {
    if (this.settingsView) this.settingsView.updateState(u);
    // Managed (MSI) installs are updated by the administrator: no "ready to install" dot.
    const ready = !!(u && u.available && !u.managed);
    this.gearBadge.hidden = !ready;
    const label = !ready ? t("rail.settings")
      : u.way === "download" ? t("vault.update_available", { version: u.available.version })
      : t("vault.update_ready", { version: u.available.version });
    this.gearBtn.title = withShortcut(label, "Mod+,");
    this.gearBtn.setAttribute("aria-label", label);
  }

  /** Attached files that couldn't go up (`status.files_waiting`), where the sync state shows and at the files. */
  setWaiting(list) {
    this.keepWaiting(list);
    this.paintSync();
  }

  keepWaiting(list) {
    const was = JSON.stringify(this.waitingList || []);
    this.waitingList = list || [];
    if (JSON.stringify(this.waitingList) !== was) this.refreshWaitingMarks();
  }

  /** The open item's files, on its page or in the editor: which ones wait changed, though the item itself didn't. */
  async refreshWaitingMarks() {
    const section = this.mode === "edit" ? this.editor && this.editor.files : this.mode === "detail" ? this.files : null;
    if (!section || !section.el || !section.saved || !section.list.length || this.locked) return;
    const seq = this.marksSeq = (this.marksSeq || 0) + 1;
    const fresh = await invoke("get_item", { id: section.item.id, quiet: true }).catch(() => null);
    if (fresh && !fresh.locked && seq === this.marksSeq && section.el.isConnected) section.markWaiting(fresh.attachments);
  }

  renderSyncBtn() {
    const b = syncButton(this.syncAvailable, this.syncState || {}, agoText, this.waiting);
    this.syncBtn.title = b.title;
    this.syncBtn.setAttribute("aria-label", b.title);
    this.syncBtn.classList.toggle("busy", b.busy);
    this.syncBtn.classList.toggle("warn", b.warn);
  }

  syncClicked() {
    if (!acceptClick(this.lastSyncClick, this.syncRunning)) return;
    this.lastSyncClick = Date.now();
    if (!this.syncAvailable) this.setUpSync({ active: true });
    else this.syncAll();
  }

  async syncAll() {
    if (this.locked) return this.withUnlock(() => this.syncAll());
    this.syncRunning = true;
    this.syncStatus({ ...(this.syncState || {}), running: true });
    try {
      const r = await invoke("sync_all");
      if (r.no_sync) {
        this.syncAvailable = false;
        this.syncStatus({});
        this.setUpSync({ active: true });
        return;
      }
      const shown = syncToast(r);
      const failed = (r.failed || [])[0];
      this.syncStatus(failed ? { last_error: shown.text } : { last_sync_ms: Date.now() });
      toast(shown.text, shown.kind);
      this.reload();
    } catch (e) {
      const text = errorText(e);
      this.syncStatus({ last_error: text });
      this.syncFailed(text);
    } finally {
      this.syncRunning = false;
      this.renderSyncBtn();
    }
  }

  /** Why a sync the user asked for failed, where they look; Settings, Vaults has what helps. */
  syncFailed(text) {
    const open = { label: t("settings.title"), icon: "gear", onClick: () => this.showSettings(SYNC) };
    toast(text, "error", 0, this.mode === "settings" ? {} : { action: open });
  }

  syncStatus(status) {
    if (this.settingsView) this.settingsView.syncStatus(status);
    this.syncState = status;
    // The app's own events (`sync-status`, also after a quiet sync) carry the list, empty when nothing waits.
    if (Array.isArray(status.files_waiting)) this.keepWaiting(status.files_waiting);
    this.signInNeeded = !!status.sign_in_needed;
    this.signedOut = !!status.signed_out;
    this.paintSync();
  }

  /** The shared vaults that don't sync (sync-model.js). */
  sharedSync() {
    return sharedSync(this.teams, linkedErrorText);
  }

  /** The Sync button, the pill in the sidebar and the notes about waiting files, from what is known now. */
  paintSync() {
    const status = this.syncState || {};
    this.waiting = filesWaiting(this.waitingList, !!status.last_sync_ms && !status.last_error);
    setFilesWaiting(this.waiting);
    if (this.settingsView) this.settingsView.filesWaiting(this.waiting);
    if (this.syncBtn) this.renderSyncBtn();
    const pill = this.syncPill;
    const shared = this.sharedSync();
    if (status.signed_out && !status.running) {
      pill.hidden = false;
      pill.className = "pill warn";
      const active = this.activeVault();
      pill.title = t(active && active.account_vault ? "vault.pill_account_out_title" : "vault.pill_signed_out_title");
      mount(pill, icon("cloudOff"), t("vault.pill_signed_out"));
    } else if (status.sign_in_needed && !status.running) {
      pill.hidden = false;
      pill.className = "pill warn";
      pill.title = t("vault.pill_google_title");
      mount(pill, icon("cloudOff"), t("vault.pill_google"));
    } else if (status.running) {
      pill.hidden = false;
      pill.className = "pill busy";
      pill.title = t("vault.pill_syncing_title");
      mount(pill, icon("sync"), t("settings.syncing"));
    } else if (status.last_error) {
      pill.hidden = false;
      pill.className = "pill warn";
      pill.title = t("vault.pill_error_title", { error: withoutStop(status.last_error) });
      mount(pill, icon("cloud"), t("vault.pill_error"));
    } else if (shared.failed.length) {
      pill.hidden = false;
      pill.className = "pill warn";
      pill.title = shared.failed.map((v) => v.text).join("\n");
      mount(pill, icon("cloudOff"), tn("sync.shared_failed_short", shared.failed.length));
    } else if (shared.waiting.length) {
      pill.hidden = false;
      pill.className = "pill";
      pill.title = shared.waiting.map((v) => v.text).join("\n");
      mount(pill, icon("clock"), t("sync.shared_waiting_short"));
    } else if (waitingCount(this.waiting)) {
      const count = waitingCount(this.waiting);
      pill.hidden = false;
      pill.className = "pill";
      pill.title = [tn("sync.files_waiting", count), ...new Set(this.waiting.map((w) => w.text))].join("\n");
      mount(pill, icon("clock"), tn("sync.files_waiting_short", count));
    } else {
      pill.hidden = true;
    }
  }

  filterParts() {
    const vault = showVaultNames(this.openVaults) ? this.openVaults.find((v) => v.id === this.vaultFilter) : null;
    const kind = this.filter !== "all" ? FILTERS.find(([key]) => key === this.filter) : null;
    const typed = typeFilterLabel(this.filter);
    return [vault && vault.name, (kind && kind[1]) || typed, this.tagFilter && `#${this.tagFilter}`].filter(Boolean);
  }

  renderFilters() {
    const parts = this.filterParts();
    const text = parts.join(" · ");
    const label = parts.length ? t("vault.filter_showing", { filter: text }) : t("vault.filter");
    this.filterName.textContent = text || t("vault.filter");
    this.filterBtn.classList.toggle("active", parts.length > 0);
    this.filterBtn.title = label;
    this.filterBtn.setAttribute("aria-label", label);
    this.filterClear.hidden = !parts.length;
    this.paintRail();
  }

  clearFilters() {
    this.filter = "all";
    this.vaultFilter = null;
    this.tagFilter = null;
    this.renderFilters();
    this.renderTags();
    this.renderList();
  }

  openFilterMenu() {
    const anchor = this.filterBtn;
    if (this.skipAnchorClick === anchor && Date.now() - this.skipAnchorAt < 1000) {
      // This click only closed the menu (its mousedown did).
      this.skipAnchorClick = null;
      return;
    }
    const pickVault = (id) => () => { this.vaultFilter = id; this.renderFilters(); this.renderList(); };
    const pickKind = (key) => () => { this.filter = key; this.renderFilters(); this.renderList(); };
    const mark = (on) => (on ? "check" : null);
    const vaults = showVaultNames(this.openVaults)
      ? [
          { heading: t("teams.filter_vaults") },
          [mark(!this.vaultFilter), t("teams.all_vaults"), pickVault(null), "", "", null, !this.vaultFilter],
          ...pinnedFirst(this.openVaults, this.pins, undefined, (v) => v.home).map((v) =>
            [mark(v.id === this.vaultFilter), v.name, pickVault(v.id), "", v.home ? "" : vaultRoleNote(v), this.pinAction(v.id), v.id === this.vaultFilter]),
        ]
      : [];
    const actions = [
      ...vaults,
      { heading: t("vault.filter_show") },
      ...FILTERS.map(([key, label]) => [mark(this.filter === key), label, pickKind(key), "", "", null, this.filter === key]),
      // The typed kinds the vault has (SSH keys, Wi-Fi networks...), each a filter of its own.
      ...typeFilters(this.allItems.length ? this.allItems : this.items, this.filter).map(([key, label]) => [mark(this.filter === key), label, pickKind(key), "", "", null, this.filter === key]),
      ...(this.filterParts().length ? ["sep", ["close", t("vault.filter_clear"), () => this.clearFilters()]] : []),
    ];
    const r = anchor.getBoundingClientRect();
    this.openMenu(actions, r.left, r.bottom + 4, t("vault.filter"), { anchor });
    if (!this.itemMenu) return;
    this.itemMenu.classList.add("filter-menu");
    anchor.setAttribute("aria-expanded", "true");
  }

  setTagFilter(tag) {
    this.tagFilter = tag && this.tagFilter !== tag ? tag : null;
    this.renderFilters();
    this.renderTags();
    this.renderList();
  }

  renderTags() {
    const tree = tagTree(this.allItems);
    // A filter on a tag that is gone (renamed, last item deleted) is dropped.
    if (this.tagFilter && !tree.some((n) => n.tag.toLowerCase() === this.tagFilter.toLowerCase())) {
      this.tagFilter = null;
      this.renderFilters();
    }
    this.tagPanel.hidden = !tree.length;
    this.listHead.hidden = !!tree.length;
    if (!tree.length) {
      mount(this.tagPanel);
      return;
    }
    const open = tagsOpen();
    const head = h("button", {
      class: "tag-head",
      type: "button",
      "aria-expanded": String(open),
      on: { click: () => { setTagsOpen(!tagsOpen()); this.renderTags(); } },
    }, icon("tag"), h("span", { class: "grow" }, t("vault.tags_count", { count: formatNumber(tree.length) }),
      this.tagCount = h("span", { class: "tag-head-count", text: this.countText || "" })), icon(open ? "chevronUp" : "chevronDown"));
    const activeAt = this.tagFilter ? tree.findIndex((n) => n.tag.toLowerCase() === this.tagFilter.toLowerCase()) : -1;
    const shown = this.tagsAll || tree.length <= TAGS_SHOWN + 1 ? tree : tree.filter((n, i) => i < TAGS_SHOWN || i === activeAt);
    const more = open && shown.length < tree.length || this.tagsAll && tree.length > TAGS_SHOWN + 1
      ? h("button", {
          class: "tag-more",
          type: "button",
          text: this.tagsAll ? t("vault.tags_show_fewer") : t("vault.tags_show_all"),
          on: { click: () => { this.tagsAll = !this.tagsAll; this.renderTags(); } },
        })
      : null;
    const rows = open
      ? h("div", { class: "tag-list", role: "list" }, shown.map((n) => {
          const active = this.tagFilter && this.tagFilter.toLowerCase() === n.tag.toLowerCase();
          const row = h("button", {
            class: `tag-row${active ? " active" : ""}`,
            type: "button",
            role: "listitem",
            title: active ? t("vault.tag_active_title", { tag: n.tag }) : t("vault.tag_show", { tag: n.tag }),
            "aria-pressed": String(!!active),
            on: { click: () => this.setTagFilter(n.tag) },
          }, h("span", { class: "grow ellipsis", text: n.name }), h("span", { class: "tag-count", text: formatNumber(n.count) }));
          row.style.paddingLeft = `${8 + n.depth * 14}px`;
          return row;
        }), more)
      : null;
    mount(this.tagPanel, head, rows);
  }

  /** `quiet`: a reload the window does on its own (sync, browser extension); it doesn't count as use for auto-lock. */
  async reload({ quiet = false } = {}) {
    const seq = ++this.searchSeq;
    const query = this.query.trim();
    let items;
    try {
      items = query ? await invoke("search", { query, quiet }) : await invoke("list_items", { quiet });
    } catch (e) {
      if (seq !== this.searchSeq) return;
      this.loaded = "failed";
      const refocus = this.list.contains(document.activeElement);
      const retry = h("button", { class: "btn small", type: "button", on: { click: () => this.reload() } }, icon("sync"), t("settings.retry"));
      mount(this.list, h("li", { class: "empty", role: "alert" }, emptyNote("alert", errorText(e), null, retry)));
      if (refocus) retry.focus();
      if (this.mode === "empty" && this.emptyFor !== this.emptyState()) this.showEmpty();
      return;
    }
    if (seq !== this.searchSeq) return;
    this.loaded = "yes";
    this.items = items;
    for (const i of items) this.known.set(i.id, i);
    this.itemsQuery = query;
    if (!query) {
      this.allItems = items;
      this.renderTags();
    }
    // A search keeps the selection (pick one item, search for the other, Ctrl+click it).
    if (!query) this.multi = pruneSelected(this.multi, items.map((i) => i.id));
    this.renderList();
    if (!query) this.refreshMergeHint();
    if (this.mode === "detail" && this.selectedId && !items.some((i) => i.id === this.selectedId) && !query) {
      this.showEmpty();
    } else if (this.mode === "detail" && this.current && this.current.id === this.selectedId) {
      // A sync or the browser extension may have changed the item on show: never keep showing
      // (and toggling or editing) an old copy.
      const id = this.current.id;
      const fresh = await invoke("get_item", { id, quiet }).catch(() => null);
      if (fresh && this.mode === "detail" && this.current && this.current.id === id && fresh.updated_at !== this.current.updated_at) {
        this.showDetail(fresh);
      }
    }
  }

  renderVaultTitle(status = this.status) {
    const several = showVaultNames(this.openVaults);
    const filtered = several ? this.openVaults.find((v) => v.id === this.vaultFilter) : null;
    const name = filtered ? filtered.name : several ? t("teams.all_vaults") : status && status.active_vault_name;
    this.vaultName.textContent = name || t("onboarding.vault");
  }

  visibleItems() {
    const f = this.filter;
    const tag = this.tagFilter;
    const items = filterByVault(this.items, this.vaultFilter).filter((i) => matchesFilter(i, f) && (!tag || hasTag(i.tags, tag)));
    // "Most used": the items used on any device, most used (and most recently) first, then by
    // title. `rank` stays put over time, so the order only changes with a new use.
    if (f === "used") return [...items].sort((a, b) => b.rank - a.rank);
    if (this.itemsQuery) return items;
    return [...items.filter((i) => i.favorite), ...items.filter((i) => !i.favorite)];
  }

  /** How many matches of the search the filter keeps out of the list. */
  outsideFilter() {
    return this.itemsQuery && this.filterParts().length ? this.items.length - this.visibleItems().length : 0;
  }

  /** Under a search's matches: those the filter hides, one click away. */
  outsideRow() {
    const n = this.outsideFilter();
    if (!n) return null;
    return h("li", { class: "list-more", role: "presentation" },
      h("button", { class: "btn small ghost", type: "button", title: t("vault.filter_clear"), on: { click: () => { this.clearFilters(); this.search.focus(); } } },
        tn("vault.filter_outside", n)));
  }

  /** What an empty list says while the vault has items: the filter that hides matches, or the vaults a search leaves out. */
  noMatches() {
    if (!this.itemsQuery && this.filter === "favorites" && !this.tagFilter && !this.vaultFilter) return emptyNote("star", t("favorites.empty_title"), t("favorites.empty_text"));
    const outside = this.outsideFilter();
    const closed = this.itemsQuery && !this.locked ? closedVaults(this.status && this.status.vaults, this.openVaults) : [];
    let action = null;
    if (this.filterParts().length) {
      action = h("button", { class: "btn small", type: "button", on: { click: () => this.clearFilters() } }, t("vault.filter_clear"));
    } else if (closed.length) {
      action = h("button", { class: "btn small", type: "button", "aria-haspopup": "menu", on: { click: () => this.openVaultMenu(action) } }, t("vault.switch_title"));
    }
    const text = outside ? tn("vault.filter_outside", outside) : closed.length ? tn("vault.not_searched", closed.length) : null;
    if (!this.itemsQuery) return emptyNote("search", t("quickpick.no_matches"), text, action);
    if (!action) action = h("button", { class: "btn small", type: "button", on: { click: () => this.newItem("login") } }, icon("plus"), t("vault.add_login"));
    return emptyNote("search", t("vault.nothing_found", { query: this.itemsQuery }), text || t("vault.nothing_found_text"), action);
  }

  /** Shows a login that was just added in the list: a search or filter that hides it goes. An edited one can leave its filter. */
  async revealAdded(id) {
    if (this.visibleItems().some((i) => i.id === id)) return;
    const searched = !this.items.some((i) => i.id === id) && !!this.query;
    this.clearFilters();
    if (!searched) return;
    this.query = "";
    await this.reload();
  }

  /** Whether the vault has items at all: a search that finds none doesn't make it empty. */
  hasItems() {
    return this.items.length > 0 || (!!this.itemsQuery && this.allItems.length > 0);
  }

  /** What the page beside the list is about: "items" to choose from, "none" in sight, an "empty" vault, or "unknown" until the list loaded. */
  emptyState() {
    if (this.hasItems()) return this.visibleItems().length ? "items" : "none";
    return this.loaded === "yes" ? "empty" : "unknown";
  }

  renderList() {
    if (this.mode === "empty" && this.emptyFor !== this.emptyState()) this.showEmpty();
    this.renderSelectBar();
    this.renderVaultTitle();
    const items = this.visibleItems();
    // The rows are made anew: the focus must not fall out of the list with the old ones (arrows and Delete work there).
    const active = document.activeElement;
    const focused = active !== this.list && this.list.contains(active) ? active.closest(".list-item") : null;
    const refocus = focused || (active !== this.list && this.list.contains(active));
    this.countText = items.length ? tn("common.items", items.length) : "";
    this.listHead.textContent = this.countText;
    if (this.tagCount) this.tagCount.textContent = this.countText;
    if (!items.length) {
      mount(this.list, h("li", { class: "empty" },
        this.hasItems() ? this.noMatches() : emptyNote("key", t("vault.empty_title"))));
      if (refocus) this.focusList();
      return;
    }
    // The row the arrows go to first while none is chosen (`listKeys`): it has the list's focus ring.
    const from = items.some((i) => i.id === this.selectedId) ? -1 : Math.min(this.goneAt ?? 0, items.length - 1);
    const place = listPlace(this.list);
    mount(
      this.list,
      items.map((item, index) => {
        const more = iconButton("more", t("vaults.options_for", { vault: item.title }), (e) => {
          e.stopPropagation();
          const r = more.getBoundingClientRect();
          this.openItemMenu(item, r.right, r.bottom + 2);
        }, "ghost more");
        more.tabIndex = -1; // the keyboard opens the menu with Shift+F10 / the menu key
        const star = this.rowStar(item);
        return h(
          "li",
          {
            class: `list-item has-star${item.id === this.selectedId ? " selected" : ""}${item.id === this.menuFor ? " ctx" : ""}${this.multi.has(item.id) ? " multi" : ""}${index === from ? " from" : ""}`,
            role: "option",
            "aria-selected": String(item.id === this.selectedId || this.multi.has(item.id)),
            tabindex: "-1",
            dataset: { id: item.id },
            on: {
              click: (e) => this.rowClicked(item.id, e),
              contextmenu: (e) => {
                e.preventDefault();
                this.openItemMenu(item, e.clientX, e.clientY);
              },
            },
          },
          itemAvatar(item),
          h(
            "div",
            { class: "grow" },
            h("div", { class: "title-line" }, h("span", { class: "title ellipsis", text: item.title || t("common.untitled") }), rowBadges(item, this.vaultNameOf(item))),
            h("div", { class: "sub ellipsis", text: rowSubtitle(item) }),
          ),
          more,
          star,
        );
      }),
      this.outsideRow(),
    );
    watchIcons(this.list);
    this.keepPlace(place);
    if (refocus) this.focusList(this.multi.size && focused ? focused.dataset.id : this.selectedId || (focused && focused.dataset.id));
  }

  /** Puts the focus on the row of item `id`, or on the list when it has none, without scrolling it. */
  focusList(id = this.selectedId) {
    const row = id && [...this.list.children].find((li) => li.dataset.id === id);
    (row || this.list).focus({ preventScroll: true });
  }

  /**
   * Where the list stands after it was drawn again: at the open item if another one was opened or the list shows
   * something else (a search, a filter), else where it was, whatever a sync or a Ctrl+click changed.
   */
  keepPlace(place) {
    const shows = JSON.stringify([this.itemsQuery || "", this.filter, this.vaultFilter, this.tagFilter]);
    const sel = this.list.querySelector(".selected");
    if (shows === this.placeShows) {
      restorePlace(this.list, place);
      if (!sel || this.selectedId === this.placeAt) return;
    }
    this.placeShows = shows;
    this.placeAt = sel ? this.selectedId : null;
    if (sel) sel.scrollIntoView({ block: "nearest" });
    else this.list.scrollTop = 0;
  }

  rowStar(item) {
    const btn = h("button", {
      class: "row-star",
      type: "button",
      tabindex: "-1", // the keyboard has it in the item's menu (Shift+F10 / the menu key)
      on: {
        click: (e) => { e.stopPropagation(); this.toggleFavorite(item.id, { inPlace: true }); },
        keydown: (e) => { if (e.key === "Enter" || e.key === " ") e.stopPropagation(); },
        dblclick: (e) => e.stopPropagation(),
      },
    });
    this.paintRowStar(btn, item.favorite);
    return btn;
  }

  paintRowStar(btn, on) {
    const label = on ? t("favorites.remove") : t("favorites.add");
    btn.classList.toggle("on", on);
    btn.title = label;
    btn.setAttribute("aria-label", label);
    btn.setAttribute("aria-pressed", String(on));
    mount(btn, icon(on ? "starFilled" : "star"));
  }

  updateRowFavorite(id, on) {
    const it = this.items.find((i) => i.id === id);
    if (it) it.favorite = on;
    if (this.filter === "favorites" && !on) {
      const li = [...this.list.querySelectorAll(".list-item")].find((el) => el.dataset.id === id);
      if (li && this.visibleItems().length) li.remove();
      else this.renderList();
      return;
    }
    const li = [...this.list.querySelectorAll(".list-item")].find((el) => el.dataset.id === id);
    const btn = li && li.querySelector(".row-star");
    if (btn) this.paintRowStar(btn, on);
    if (this.multi.has(id)) this.renderSelectBar();
  }

  listKeys(e) {
    if (this.searchesSettings && e.target === this.search) {
      this.settingsSearchKeys(e);
      return;
    }
    const items = this.visibleItems();
    if (!items.length) return;
    const index = items.findIndex((i) => i.id === this.selectedId);
    // Nothing selected after a deletion: the arrows go on from where the deleted item was.
    const gone = index < 0 ? this.goneAt : null;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      this.select(items[Math.min(items.length - 1, gone ?? index + 1)].id);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      this.select(items[Math.min(items.length - 1, Math.max(0, (gone ?? index) - 1))].id);
    } else if (e.key === "Enter" && e.target === this.search) {
      e.preventDefault();
      this.select((items[index] || items[0]).id);
    } else if (e.key === "Escape" && e.target === this.search && this.search.value) {
      e.preventDefault();
      this.search.value = "";
      this.reload();
    } else if (e.key === "Escape" && this.multi.size) {
      e.preventDefault();
      this.clearSelection();
    }
  }

  /** Runs command `name` (a window key or a Mac menu-bar item, through main.js); true when it did something. */
  command(name, e = null) {
    if (name === "close") return this.closeCommand();
    if (this.unlockDialog || this.mergeSheet || this.mergePicker) return false;
    switch (name) {
      case "search": this.search.focus(); this.search.select(); return true;
      case "new": this.newItem("login"); return true;
      case "lock": if (!this.locked) this.lockNow(); return true;
      case "lock_full": this.lockCompletely(); return true;
      case "settings": this.showSettings(); return true;
      case "help": this.showSettings({ section: "help" }); return true;
      case "shortcuts": openTutorial("keys", this.tutorialContext()); return true;
      case "edit":
        if (this.mode !== "detail" || !this.current || !itemCaps(this.current).edit) return false;
        this.edit(this.current);
        return true;
      case "trash": return this.trashKey(e);
      case "copy_username": return this.copyKey("username");
      case "copy_password": return this.copyKey("password");
      case "copy_code": return this.copyKey("totp");
      default: return false;
    }
  }

  /** Copies a field of the open item, or of the one chosen in the list. False: the key stays the page's own (Ctrl+C with text selected). */
  copyKey(field) {
    if (!["detail", "empty"].includes(this.mode) || document.querySelector(".modal-backdrop")) return false;
    if (field === "username" && textSelected()) return false;
    const item = this.known.get(this.selectedId) || this.items.find((i) => i.id === this.selectedId);
    if (!item || this.multi.size) return false;
    const copy = copyFieldFor(item, field, itemCaps(item));
    if (copy.why) toast(copy.why);
    else this.copyFor(item.id, field, copy.label);
    return true;
  }

  trashKey(e) {
    if (!e || !this.list.contains(e.target)) return false;
    if (this.multi.size > 1) {
      this.deleteSelected();
      return true;
    }
    const item = this.items.find((i) => i.id === this.selectedId);
    if (!item || !itemCaps(item).edit) return false;
    this.deleteFromList(item);
    return true;
  }

  /**
   * Esc goes back from a page wherever the focus is: opened with the mouse, the focus stays on the rail or on nothing,
   * so the page's own listener never hears it. What handles Esc itself (a field, menu or dialog) comes first.
   */
  pageEscape(e) {
    if (e.key !== "Escape" || e.isComposing || e.ctrlKey || e.altKey || e.metaKey || e.shiftKey) return;
    if (document.querySelector(".modal-backdrop, .menu")) return;
    if (!e.defaultPrevented) {
      if (["empty", "detail", "edit"].includes(this.mode)) return;
      e.preventDefault();
      this.goBack();
    }
    // The page took the focus with it.
    if (this.mode === "empty" && document.activeElement === document.body) this.focusList();
  }

  /** Back from the open page, as its own Esc does. */
  goBack() {
    if (this.mode === "several") this.clearSelection();
    else if (this.mode === "import" && this.importView) this.importView.close();
    else if (!pressEscape(this.pane.firstElementChild)) this.leave(() => this.showEmpty());
  }

  /** Close Window (Cmd+W): closes an open menu or dialog, cancels the editor (asking about changes), goes back from a page, else hides the window. */
  closeCommand() {
    if (this.itemMenu) {
      this.closeItemMenu();
      return true;
    }
    if (document.querySelector(".modal-backdrop")) {
      pressEscape(document.activeElement);
      return true;
    }
    if (this.mode === "edit" && this.editor) {
      this.editor.cancel();
      return true;
    }
    if (!["empty", "detail", "several"].includes(this.mode)) {
      const inside = this.pane.contains(document.activeElement) ? document.activeElement : null;
      if (!inside || !pressEscape(inside)) this.goBack();
      return true;
    }
    invoke("hide_window");
    return true;
  }

  /** Whether the editor, Settings, a Team's policies or an import's review have changes that aren't saved. */
  unsaved() {
    return (this.mode === "edit" && !!this.editor && this.editor.dirty)
      || (this.mode === "settings" && !!this.settingsView && this.settingsView.unsaved())
      || (this.mode === "teams" && !!this.teamsView && this.teamsView.unsaved())
      || (this.mode === "import" && !!this.importView && this.importView.unsaved());
  }

  /** Runs `go` at once, or, with unsaved changes, only after the user chose to save (an item) or discard them. */
  leave(go) {
    if (this.leaving || !this.unsaved()) return go();
    if (this.askingLeave) return undefined;
    this.askingLeave = true;
    const editor = this.mode === "edit" ? this.editor : null;
    const ask = editor
      // A Save that fails keeps the form, with its error.
      ? askSave().then((answer) => (answer === "save" ? editor === this.editor && editor.save() : answer === "discard"))
      : confirmDiscard();
    return ask.then((left) => {
      this.askingLeave = false;
      if (!left || this.destroyed) return undefined;
      if (this.mode === "edit" && this.editor && this.editor.dropDraft) this.editor.dropDraft();
      // `go` may pass through other guarded steps: the user has answered for all of them.
      this.leaving = true;
      try {
        return go();
      } finally {
        this.leaving = false;
      }
    });
  }

  stopLive() {
    if (this.live) this.live.stop();
    this.live = null;
    if (this.healthView) this.healthView.destroy();
    this.healthView = null;
    this.importView = null;
    this.trashView = null;
    if (this.getStarted) this.getStarted.destroy();
    this.getStarted = null;
  }

  showEmpty() {
    if (this.multi.size > 1) {
      this.showSeveral();
      return;
    }
    this.stopLive();
    this.mode = "empty";
    const state = this.emptyState();
    this.emptyFor = state;
    this.current = null;
    this.settingsView = null;
    if (this.status.get_started && !this.locked) {
      this.getStarted = new GetStarted({
        vaultName: () => this.status.active_vault_name || "",
        vaultId: () => this.status.active_vault || "",
        onImport: () => this.showImport(),
        onAdd: () => this.newItem("login"),
        tutorial: () => this.tutorialContext(),
        // Hidden or finished: an empty vault's page takes its place.
        onGone: () => {
          this.status = { ...this.status, get_started: false };
          if (this.mode === "empty" && state === "empty") this.showEmpty();
        },
      });
      this.getStarted.load();
    }
    // The global shortcuts in use (Settings → App); an older status has only the hotkey.
    const keys = this.status.shortcuts || null;
    const quickKeys = keys ? keys.quick_access : null;
    const autoTypeKeys = hiddenHere("help.keys_windows") ? null : keys ? keys.auto_type : this.status.hotkey || "Ctrl+Alt+P";
    mount(
      this.pane,
      h("div", { class: "center-screen" },
        h("div", { class: "empty-wrap" },
        this.draftSlot = h("div", { class: "draft-slot" }),
        this.getStarted ? this.getStarted.el : null,
        this.getStarted && state === "empty" ? null : h("div", { class: "empty-state" },
          state === "items" ? h("span", { class: "empty-icon" }, icon("fileText")) : null,
          state === "items" ? h("p", { class: "t", text: t("vault.choose_item") }) : null,
          // A new vault: its first login. The shortcuts come with the first items.
          state === "empty"
            ? [h("p", { class: "t", text: t("vault.add_first") }),
                h("div", { class: "row empty-actions" },
                  h("button", { class: "btn primary", type: "button", on: { click: () => this.newItem("login") } }, icon("plus"), t("vault.add_login")),
                  h("button", { class: "btn", type: "button", on: { click: () => this.showImport() } }, icon("download"), t("import.import"))),
                h("p", { class: "faint", text: t("vault.drop_hint") })]
            : h("dl", { class: "keys" },
                h("dt", {}, h("kbd", { text: keyLabel("Mod+F") })), h("dd", { text: t("common.search") }),
                h("dt", {}, h("kbd", { text: keyLabel("Mod+N") })), h("dd", { text: t("editor.new_item") }),
                h("dt", {}, h("kbd", { text: keyLabel("Mod+E") })), h("dd", { text: t("common.edit") }),
                h("dt", {}, h("kbd", { text: keyLabel("Mod+L") })), h("dd", { text: t("tray.lock") }),
                h("dt", {}, h("kbd", { text: keyLabel("Mod+Shift+L") })), h("dd", { text: t("tray.lock_completely") }),
                quickKeys ? [h("dt", {}, h("kbd", { text: keyLabel(quickKeys) })), h("dd", { text: t("shortcuts.quick_access") })] : null,
                autoTypeKeys ? [h("dt", {}, h("kbd", { text: keyLabel(autoTypeKeys) })), h("dd", { text: t("vault.auto_type_any") })] : null)))),
    );
    this.paintDrafts();
  }

  tutorialContext() {
    return {
      hotkey: this.status.hotkey,
      shortcuts: this.status.shortcuts || null,
      google: !!this.status.google_available,
      webdav: !!this.status.webdav_supported,
      openSettings: (section, row) => this.showSettings({ section, row }),
      openImport: () => this.showImport(),
    };
  }

  select(id) {
    // The row of the item being edited: the edit stays.
    if (this.mode === "edit" && this.editor && id === this.selectedId) return undefined;
    return this.leave(() => this.openItem(id));
  }

  async openItem(id) {
    this.goneAt = null;
    this.selectedId = id;
    // One item is opened now: a selection of several, and its page, go.
    if (this.multi.size > 1) this.multi = new Set();
    const several = this.mode === "several";
    if (several) {
      this.mode = "empty";
      this.emptyFor = this.emptyState();
    }
    this.renderList();
    const { editor } = this;
    try {
      const item = await invoke("get_item", { id });
      // Not over an editor opened (or an item chosen) meanwhile.
      if (this.selectedId === id && this.editor === editor) this.showDetail(item);
    } catch (e) {
      if (several && this.mode === "empty") this.showEmpty();
      toast(errorText(e), "error");
    }
  }

  copy(field, label) {
    this.copyFor(this.current.id, field, label);
  }

  /** Copies in Rust. The username works while soft-locked; the password and 2FA code unlock first. */
  copyFor(id, field, label) {
    const run = () => invoke("copy_field", { id, field }).then(() => copyToast(t("vault.copied_label", { label })));
    Promise.resolve(PUBLIC_FIELDS.has(field) ? run() : this.withUnlock(run))
      .catch((e) => this.failed(e, () => this.copyFor(id, field, label)));
  }

  listMenuKey(e) {
    if (!(e.key === "ContextMenu" || (e.key === "F10" && e.shiftKey))) return;
    const row = (e.target.closest && e.target.closest(".list-item")) || this.list.querySelector(".list-item.selected");
    const item = row && this.items.find((i) => i.id === row.dataset.id);
    if (!item) return;
    e.preventDefault();
    const r = row.getBoundingClientRect();
    this.openItemMenu(item, r.left + 40, r.bottom - 4);
  }

  /** Move or copy to another vault, share with a person: what `item`'s vault, role and the Team's rules allow. */
  shareActions(item) {
    const caps = itemCaps(item);
    const policy = this.teams && this.teams.password_policy;
    const blocked = (policy && policy.blocked_vaults) || [];
    const actions = [];
    if (shareTargets(item, this.openVaults, "move", blocked).length) actions.push(["share", t("share.move_to_vault"), () => this.shareItem(item, "move")]);
    if (shareTargets(item, this.openVaults, "copy", blocked).length) actions.push(["copy", t("share.copy_to_vault"), () => this.shareItem(item, "copy")]);
    if (this.teams && this.teams.visible && caps.reveal && directShareAllowed(policy)) actions.push(["userPlus", t("share.with_person"), () => this.shareWithPerson(item)]);
    return actions;
  }

  /** `page`: the menu of the item's own page, which has its copy buttons, star and Edit in sight. */
  itemMenuActions(item, { page = false } = {}) {
    const login = item.kind === "login";
    // A view or fill member's item: nothing that changes it; fill only: no password, card number or code either.
    const caps = itemCaps(item);
    const actions = [];
    if (!page) {
      if (login && item.username) actions.push(["user", t("vault.copy_username"), () => this.copyFor(item.id, "username", t("field.username"))]);
      if (login && item.has_password && caps.reveal) actions.push(["key", t("vault.copy_password"), () => this.copyFor(item.id, "password", t("field.password"))]);
      if (login && item.has_totp) actions.push(["timer", t("vault.copy_totp"), () => this.copyFor(item.id, "totp", t("vault.code"))]);
      if (login && item.has_totp && caps.reveal) actions.push(["qr", t("typed.show_qr"), () => this.showTotpQr(item)]);
      if (caps.reveal && item.kind === "card" && item.card && item.card.last4) actions.push(["creditCard", t("vault.copy_card_number"), () => this.copyFor(item.id, "card_number", t("card.number"))]);
      if (caps.reveal && item.kind === "card") actions.push(["key", t("vault.copy_security_code"), () => this.copyFor(item.id, "card_code", t("vault.security_code"))]);
      if (item.kind === "identity" && item.identity && identityName(item.identity)) actions.push(["user", t("vault.copy_name"), () => this.copyFor(item.id, "identity.full_name", t("identity.group_name"))]);
      if (item.kind === "identity" && item.identity && item.identity.email) actions.push(["mail", t("vault.copy_email"), () => this.copyFor(item.id, "identity.email", t("identity.email"))]);
      if (isTypedKind(item.kind) && item.has_password && caps.reveal) actions.push(["key", t("vault.copy_password"), () => this.copyFor(item.id, "password", t("field.password"))]);
      if (actions.length) actions.push("sep");
      if (this.multi.size > 1 && this.multi.has(item.id)) return actions.concat(this.selectionMenuActions());
    }
    if (caps.edit && !page) {
      actions.push(["edit", t("common.edit"), () => this.editFromList(item.id)]);
      actions.push([item.favorite ? "star" : "starFilled", item.favorite ? t("favorites.remove") : t("favorites.add"), () => this.toggleFavorite(item.id)]);
    }
    if (caps.reveal) actions.push(["copy", t("vault.duplicate"), () => this.duplicateItem(item.id)]);
    if (caps.edit) actions.push(["merge", t("vault.merge_with"), () => this.mergeWith(item)]);
    const teamsActions = this.shareActions(item);
    const sep = () => { if (actions.length && actions[actions.length - 1] !== "sep") actions.push("sep"); };
    if (teamsActions.length) {
      sep();
      actions.push(...teamsActions);
    }
    if (caps.edit) {
      sep();
      actions.push(["trash", t("vault.move_to_trash"), () => this.deleteFromList(item), "danger", page ? "" : keyLabel(commandKeys("trash", isMac()))]);
    }
    if (actions[actions.length - 1] === "sep") actions.pop();
    return actions;
  }

  /** Share and "..." on the item's page. The open vaults and the Team's rules can come after the page: drawn again then. */
  paintPageActions() {
    const slot = this.pageActions;
    if (!slot || this.mode !== "detail" || !this.current) return;
    const item = this.current;
    const menu = (iconName, label, actions, text) => {
      const btn = h("button", {
        class: text ? "btn" : "btn icon ghost",
        type: "button",
        title: text ? null : label,
        "aria-label": text ? null : label,
        "aria-haspopup": "menu",
        "aria-expanded": "false",
        on: { click: () => {
          if (this.skipAnchorClick === btn && Date.now() - this.skipAnchorAt < 1000) {
            this.skipAnchorClick = null;
            return;
          }
          const r = btn.getBoundingClientRect();
          this.openMenu(actions(), r.left, r.bottom + 4, label, { anchor: btn });
          btn.setAttribute("aria-expanded", "true");
        } },
      }, icon(iconName), text);
      return btn;
    };
    mount(slot,
      this.shareActions(item).length ? menu("share", t("share.title", { title: item.title || t("common.untitled") }), () => this.shareActions(item), t("share.submit")) : null,
      this.itemMenuActions(item, { page: true }).length ? menu("more", t("vaults.options_for", { vault: item.title || t("common.untitled") }), () => this.itemMenuActions(item, { page: true })) : null);
  }

  selectionMenuActions() {
    const n = this.multi.size;
    const on = favoriteTarget(this.selectedFavorites());
    const actions = [[on ? "starFilled" : "star", on ? tn("vault.selected_add_favorites", n) : tn("vault.selected_remove_favorites", n), () => this.favoriteSelected()]];
    if (n === 2) actions.push(["merge", t("vault.merge_two_selected"), () => this.mergeSelected()]);
    if (this.selectedTargets("move").targets.length) actions.push(["share", t("share.move_to_vault"), () => this.shareSelected("move")]);
    if (this.selectedTargets("copy").targets.length) actions.push(["copy", t("share.copy_to_vault"), () => this.shareSelected("copy")]);
    actions.push("sep");
    actions.push(["trash", tn("vault.selected_to_trash", n), () => this.deleteSelected(), "danger"]);
    return actions;
  }

  openItemMenu(item, x, y) {
    const actions = this.itemMenuActions(item);
    if (!actions.length) return;
    this.openMenu(actions, x, y, t("vaults.options_for", { vault: item.title }), { forId: item.id });
  }

  /**
   * Shows a menu of `actions` (`[icon, label, fn, cls?, hint?, pin?, checked?]`, `"sep"` or `{ heading }`) at `x`, `y`.
   * A boolean `checked` makes the row a radio item. `options.forId` / `options.anchor` get focus back on close.
   */
  openMenu(actions, x, y, label, options = {}) {
    const sub = !!options.sub;
    if (sub) this.closeSubMenu(); else this.closeItemMenu(false);
    if (!sub) {
      this.menuFor = options.forId || null;
      this.menuAnchor = options.anchor || null;
    }
    const row = !sub && this.menuFor && [...this.list.children].find((li) => li.dataset && li.dataset.id === this.menuFor);
    if (row) row.classList.add("ctx");
    // `pin` and `more` (a vault's row): buttons at the row's end, also reachable with ArrowRight and the context menu.
    const entry = (iconName, text, fn, cls = "", hint = "", pin = null, checked = null, more = null) => {
      const pinnedNote = pin && pin.pinned ? h("span", { class: "visually-hidden", text: `, ${t("vault.pinned")}` }) : null;
      const radio = typeof checked === "boolean";
      const item = h("button", {
        class: `menu-item ${cls}`,
        type: "button",
        role: radio ? "menuitemradio" : "menuitem",
        ...(radio ? { "aria-checked": String(checked) } : {}),
        on: { click: () => { this.closeItemMenu(); fn(); } },
      }, iconName ? icon(iconName) : h("span", { class: "menu-icon-space", "aria-hidden": "true" }), hint ? h("span", { class: "menu-text" }, h("span", { text }), h("span", { class: "menu-hint", text: hint })) : text, pinnedNote);
      if (!pin && !more) return item;
      const rowMenu = (x, y) => this.openMenu([
        ...(pin ? [[pin.pinned ? "pinOff" : "pin", t(pin.pinned ? "vault.unpin" : "vault.pin"), pin.onToggle]] : []),
        ...(pin && more && more.length ? ["sep"] : []),
        ...(more || []),
      ], x, y, t("vaults.options_for", { vault: text }), { sub: true, opener });
      let opener = item;
      item.addEventListener("contextmenu", (e) => {
        e.preventDefault();
        e.stopPropagation();
        const r = item.getBoundingClientRect();
        const [x, y] = e.clientX || e.clientY ? [e.clientX, e.clientY] : [r.left + 24, r.bottom];
        opener = moreBtn || item;
        rowMenu(x, y);
      });
      const pinTitle = pin ? t(pin.pinned ? "vault.unpin_named" : "vault.pin_named", { vault: text }) : "";
      const moreTitle = t("vaults.options_for", { vault: text });
      const moreBtn = more
        ? h("button", {
            class: "menu-pin menu-more",
            type: "button",
            tabindex: "-1",
            title: moreTitle,
            "aria-label": moreTitle,
            "aria-haspopup": "menu",
            on: { click: (e) => {
              e.stopPropagation();
              opener = e.currentTarget;
              const r = opener.getBoundingClientRect();
              rowMenu(r.left, r.bottom + 2);
            } },
          }, icon("more"))
        : null;
      return h("div", { class: `menu-row${pin && pin.pinned ? " pinned" : ""}` }, item,
        pin
          ? h("button", {
              class: "menu-pin",
              type: "button",
              tabindex: "-1",
              title: pinTitle,
              "aria-label": pinTitle,
              "aria-pressed": String(pin.pinned),
              on: { click: () => { this.closeItemMenu(false); pin.onToggle(); } },
            }, icon("pin"))
          : null,
        moreBtn);
    };
    const menu = h("div", { class: "menu", role: "menu", "aria-label": label });
    let group = null;
    for (const a of actions) {
      if (a === "sep") {
        group = null;
        menu.append(h("div", { class: "menu-sep", role: "separator" }));
      } else if (a.heading) {
        group = h("div", { class: "menu-group", role: "group", "aria-label": a.heading }, h("div", { class: "menu-heading", "aria-hidden": "true", text: a.heading }));
        menu.append(group);
      } else {
        (group || menu).append(entry(...a));
      }
    }
    if (sub) this.subMenu = menu; else this.itemMenu = menu;
    document.body.append(menu);
    const r = menu.getBoundingClientRect();
    menu.style.left = `${Math.max(8, Math.min(x, window.innerWidth - r.width - 8))}px`;
    // Below `y`, else above it; a menu taller than both sits under the title bar and scrolls.
    const bar = document.querySelector(".titlebar");
    const top = bar ? bar.getBoundingClientRect().bottom + 4 : 8;
    const height = Math.min(r.height, window.innerHeight - top - 8);
    menu.style.maxHeight = `${window.innerHeight - top - 8}px`;
    menu.style.top = `${y + height <= window.innerHeight - 8 ? Math.max(top, y) : y - height >= top ? y - height : window.innerHeight - 8 - height}px`;
    menu.addEventListener("keydown", (e) => {
      const items = [...menu.querySelectorAll(".menu-item")];
      const row = document.activeElement.closest(".menu-row");
      const i = items.indexOf(row ? row.querySelector(".menu-item") : document.activeElement);
      const extras = row ? [...row.querySelectorAll(".menu-pin")] : [];
      const j = extras.indexOf(document.activeElement);
      if (e.key === "ArrowRight" && extras.length && j < extras.length - 1) { e.preventDefault(); extras[j + 1].focus(); }
      else if (e.key === "ArrowLeft" && j >= 0) { e.preventDefault(); (j > 0 ? extras[j - 1] : items[i]).focus(); }
      else if (e.key === "ArrowDown") { e.preventDefault(); items[(i + 1) % items.length].focus(); }
      else if (e.key === "ArrowUp") { e.preventDefault(); items[(i - 1 + items.length) % items.length].focus(); }
      else if (e.key === "Home") { e.preventDefault(); items[0].focus(); }
      else if (e.key === "End") { e.preventDefault(); items[items.length - 1].focus(); }
      else if (e.key === "Escape" || e.key === "Tab") { e.preventDefault(); e.stopPropagation(); if (escapeCloses(sub) === "sub") this.closeSubMenu(true); else this.closeItemMenu(); }
    });
    const anchor = sub ? null : this.menuAnchor;
    const close = (e) => {
      const sa = this.subMenu;
      const inMenu = !!(e && e.target && e.target.nodeType && menu.contains(e.target));
      const inSub = !sub && !!(sa && e && e.target && e.target.nodeType && sa.contains(e.target));
      const what = sub ? (inMenu ? "none" : "sub") : pressCloses({ inMenu, inSub, hasSub: !!sa });
      if (what === "none") return;
      if (what === "sub") return this.closeSubMenu();
      // A press on the button that opened it just closes it (its click must not reopen it).
      this.skipAnchorClick = anchor && e && e.type === "mousedown" && anchor.contains(e.target) ? anchor : null;
      this.skipAnchorAt = Date.now();
      this.closeItemMenu(false);
    };
    const cleanup = () => {
      document.removeEventListener("mousedown", close, true);
      document.removeEventListener("wheel", close, true);
      this.list.removeEventListener("scroll", close);
      window.removeEventListener("blur", close);
      window.removeEventListener("resize", close);
    };
    if (sub) { this.subCleanup = cleanup; this.subOpener = options.opener || null; } else this.menuCleanup = cleanup;
    document.addEventListener("mousedown", close, true);
    document.addEventListener("wheel", close, true);
    this.list.addEventListener("scroll", close);
    window.addEventListener("blur", close);
    window.addEventListener("resize", close);
    menu.querySelector(".menu-item").focus();
  }

  closeSubMenu(restoreFocus = false) {
    if (this.subCleanup) this.subCleanup();
    this.subCleanup = null;
    if (this.subMenu) this.subMenu.remove();
    this.subMenu = null;
    const opener = this.subOpener;
    this.subOpener = null;
    if (restoreFocus && opener && opener.isConnected) opener.focus({ preventScroll: true });
  }

  closeItemMenu(restoreFocus = true) {
    this.closeSubMenu();
    if (this.menuCleanup) this.menuCleanup();
    this.menuCleanup = null;
    if (this.itemMenu) this.itemMenu.remove();
    this.itemMenu = null;
    const id = this.menuFor;
    const anchor = this.menuAnchor;
    this.menuFor = null;
    this.menuAnchor = null;
    if (anchor && anchor.hasAttribute("aria-expanded")) anchor.setAttribute("aria-expanded", "false");
    this.list.querySelectorAll(".list-item.ctx").forEach((li) => li.classList.remove("ctx"));
    if (restoreFocus && id) {
      const row = [...this.list.children].find((li) => li.dataset && li.dataset.id === id);
      if (row) row.focus({ preventScroll: true });
    } else if (restoreFocus && anchor && anchor.isConnected) anchor.focus({ preventScroll: true });
  }

  rowClicked(id, e) {
    if (e && modKey(e)) {
      this.multi = toggleSelected(this.multi, id, this.selectedId);
      this.anchorId = id;
      this.renderList();
      return;
    }
    if (e && e.shiftKey) {
      const ids = this.visibleItems().map((i) => i.id);
      this.multi = new Set(selectRange(ids, this.anchorId || this.selectedId, id));
      this.renderList();
      return;
    }
    if (this.multi.size) this.multi = new Set();
    this.anchorId = id;
    this.select(id);
  }

  /**
   * With two or more items selected the page is about all of them: one item's page beside "4 selected" had an Edit and
   * a Delete for that one only. An open editor stays, its changes aren't saved yet.
   */
  paintSeveral() {
    const several = this.multi.size > 1;
    if (several && ["empty", "detail", "several"].includes(this.mode)) this.showSeveral();
    else if (!several && this.mode === "several") {
      const open = this.selectedId && this.items.some((i) => i.id === this.selectedId);
      if (open) this.openItem(this.selectedId);
      else this.showEmpty();
    }
  }

  showSeveral() {
    const at = this.pane.contains(document.activeElement) ? document.activeElement.dataset.act : null;
    this.stopLive();
    this.mode = "several";
    this.current = null;
    this.settingsView = null;
    this.editor = null;
    const titles = [...this.multi].map((id) => this.known.get(id)).filter(Boolean).map((i) => i.title || t("common.untitled"));
    const actions = this.selectionMenuActions().filter((a) => a !== "sep");
    mount(this.pane,
      h("div", { class: "center-screen" },
        h("div", { class: "empty-wrap" },
          h("div", { class: "empty-state several" },
            h("p", { class: "t", role: "status", text: tn("vault.items_selected", this.multi.size) }),
            h("p", { class: "several-names", text: titles.join(", ") }),
            h("div", { class: "several-actions" },
              actions.map(([iconName, label, run, cls = ""], i) => h("button", { class: `btn ${cls}`.trim(), type: "button", dataset: { act: String(i) }, on: { click: run } }, icon(iconName), label)),
              h("button", { class: "btn ghost", type: "button", dataset: { act: "clear" }, on: { click: () => { this.clearSelection(); this.focusList(); } } }, t("vault.clear_selection")))))));
    const again = at && this.pane.querySelector(`[data-act="${at}"]`);
    if (again) again.focus({ preventScroll: true });
  }

  clearSelection(render = true) {
    this.multi = new Set();
    if (render) this.renderList();
  }

  renderSelectBar() {
    this.paintSeveral();
    const n = this.multi.size;
    this.selectBar.hidden = n < 1;
    if (n < 1) {
      mount(this.selectBar);
      return;
    }
    const on = favoriteTarget(this.selectedFavorites());
    const merge = h("button", {
      class: "btn primary small",
      type: "button",
      title: n === 2 ? t("vault.merge_these") : t("vault.select_two"),
      disabled: n !== 2,
      on: { click: () => this.mergeSelected() },
    }, icon("merge"), t("merge.merge"));
    mount(this.selectBar,
      h("span", { class: "grow", text: tn("vault.n_selected", n) }),
      iconButton(on ? "star" : "starFilled", favoriteLabel(on), () => this.favoriteSelected(), "ghost small"),
      n > 1 && this.selectedTargets("copy").targets.length
        ? iconButton("share", tn("share.title_several", n), () => this.shareSelected(this.selectedTargets("move").targets.length ? "move" : "copy"), "ghost small")
        : null,
      iconButton("trash", n === 1 ? t("vault.selected_one_to_trash") : tn("vault.selected_to_trash", n), () => this.deleteSelected(), "ghost small"),
      h("div", { class: "select-bar-end" }, merge,
        iconButton("close", withShortcut(t("vault.clear_selection"), t("keys.esc")), () => this.clearSelection(), "ghost small")));
  }

  selectedFavorites() {
    return [...this.multi].map((id) => this.known.get(id)).filter(Boolean).map((i) => !!i.favorite);
  }

  async favoriteSelected() {
    if (this.locked) return this.withUnlock(() => this.favoriteSelected());
    const ids = [...this.multi];
    if (!ids.length) return;
    const favorite = favoriteTarget(this.selectedFavorites());
    try {
      await invoke("set_favorites", { ids, favorite });
      await this.reload();
      toast(favoritesText(ids.length, favorite));
    } catch (e) {
      this.failed(e, () => this.favoriteSelected());
    }
  }

  async deleteSelected() {
    if (this.locked) return this.withUnlock(() => this.deleteSelected());
    const ids = [...this.multi];
    if (!ids.length) return;
    const open = this.mode === "several" || ((this.mode === "detail" || this.mode === "edit") && ids.includes(this.selectedId));
    if (open) return this.leave(() => this.deleteItems(ids, true));
    return this.deleteItems(ids, false);
  }

  async deleteItems(ids, open) {
    try {
      const { deleted } = await invoke("delete_items", { ids });
      this.multi = new Set();
      const onPage = this.pane.contains(document.activeElement);
      if (open) {
        this.selectedId = null;
        this.showEmpty();
      }
      await this.reload();
      // Deleted from the page about them, which is gone: the keyboard goes on in the list.
      if (open && onPage) this.focusList();
      toast(deletedText(deleted), "", 0, {
        action: { label: t("common.undo"), icon: "undo", onClick: () => this.restoreDeleted(ids) },
      });
    } catch (e) {
      this.failed(e, () => this.deleteSelected());
    }
  }

  async restoreDeleted(ids) {
    try {
      const restored = await invoke("restore_items", { ids });
      this.multi = new Set(restored.map((i) => i.id));
      await this.reload();
      toast(restoredText(restored.length));
    } catch (e) {
      toast(errorText(e), "error");
    }
  }

  mergeSelected() {
    if (this.multi.size !== 2) return;
    const [a, b] = [...this.multi];
    this.openMerge(a, b);
  }

  async mergeWith(item) {
    if (this.locked) return this.withUnlock(() => this.mergeWith(item));
    this.closeMergeUi();
    let all;
    try {
      all = await invoke("list_items");
    } catch (e) {
      this.failed(e, () => this.mergeWith(item));
      return;
    }
    const token = (this.pickerToken = {});
    const dialog = await openMergePicker(item, all, {
      onPick: (id) => this.openMerge(item.id, id),
      onClose: () => { if (this.pickerToken === token) this.mergePicker = null; },
      onError: (e) => this.failed(e, () => this.mergeWith(item)),
    });
    if (this.pickerToken === token && dialog) this.mergePicker = dialog;
  }

  /** The merge sheet for items `a` and `b`; `opts` carries the step/heading of a series and the onNext/onCancel/onError hooks. */
  openMerge(a, b, opts = {}) {
    if (this.locked) return this.withUnlock(() => this.openMerge(a, b, opts));
    return this.leave(() => this.openMergeSheet(a, b, opts));
  }

  openMergeSheet(a, b, opts) {
    this.closeMergeUi();
    const sheet = new MergeSheet(a, b, {
      step: opts.step,
      heading: opts.heading,
      onMerged: (result) => {
        if (this.mergeSheet === sheet) this.mergeSheet = null;
        this.merged(result);
        if (opts.onNext) opts.onNext();
      },
      onSkip: () => {
        if (this.mergeSheet === sheet) this.mergeSheet = null;
        if (opts.onNext) opts.onNext();
      },
      onClose: () => {
        if (this.mergeSheet === sheet) this.mergeSheet = null;
        if (opts.onCancel) opts.onCancel();
      },
      onError: (e) => {
        if (this.mergeSheet === sheet) this.mergeSheet = null;
        if (opts.onError) opts.onError(e);
        else this.failed(e, () => this.openMerge(a, b, opts));
      },
    });
    this.mergeSheet = sheet;
    return sheet;
  }

  closeMergeUi() {
    const sheet = this.mergeSheet;
    this.mergeSheet = null;
    if (sheet) {
      sheet.hooks.onClose = null;
      sheet.close();
    }
    const picker = this.mergePicker;
    this.mergePicker = null;
    this.pickerToken = null;
    if (picker) picker.close();
  }

  async merged(result) {
    const item = result.item;
    this.multi = new Set();
    await this.reload();
    this.selectedId = item.id;
    this.renderList();
    this.showDetail(item);
    toast(t("vault.merged_into", { title: item.title }), "", 0, {
      action: { label: t("common.undo"), icon: "undo", onClick: () => this.undoMerge(item.id) },
    });
  }

  async undoMerge(id) {
    try {
      const restored = await invoke("undo_merge", { id });
      await this.reload();
      this.showRestored(restored);
      toast(t("vault.merge_undone"));
    } catch (e) {
      toast(errorText(e), "error");
    }
  }

  reviewMerges(pairs, onDone) {
    let i = 0;
    const done = () => {
      this.refreshMergeHint();
      if (onDone) onDone();
    };
    const next = () => {
      if (this.destroyed) return;
      if (i >= pairs.length) {
        done();
        return;
      }
      const s = pairs[i];
      i += 1;
      this.openMerge(s.login_id, s.otp_id, {
        step: pairs.length > 1 ? { index: i, total: pairs.length } : null,
        heading: t("vault.add_totp_heading", { title: s.login_title || t("common.untitled") }),
        onNext: next,
        onCancel: done,
        // Locked meanwhile: unlock and show it again; gone (merged already): the next one.
        onError: (e) => {
          if (isLockedError(e)) {
            i -= 1;
            this.failed(e, next);
          } else {
            next();
          }
        },
      });
    };
    next();
  }

  async refreshMergeHint() {
    if (this.locked || this.destroyed) return;
    const seq = (this.hintSeq = (this.hintSeq || 0) + 1);
    let list = [];
    try {
      ({ suggestions: list } = await invoke("merge_suggestions"));
    } catch {
      list = [];
    }
    if (seq !== this.hintSeq || this.locked) return;
    this.suggestions = list || [];
    this.renderMergeHint();
  }

  renderMergeHint() {
    const pending = this.locked ? [] : pendingSuggestions(this.suggestions, hintDismissed());
    if (!pending.length) {
      this.mergeHint.hidden = true;
      mount(this.mergeHint);
      return;
    }
    mount(
      this.mergeHint,
      h("div", { class: "offer merge-offer", role: "region", "aria-label": t("vault.authenticator_codes") },
        icon("merge"),
        h("div", { class: "grow" },
          h("div", { class: "t", text: hintText(pending.length) }),
          h("div", { class: "hint", text: t("vault.hint_text") }),
          h("div", { class: "row" },
            h("button", { class: "btn primary small", type: "button", text: t("import.review"), on: { click: () => this.reviewMerges(pending) } }),
            h("button", {
              class: "btn ghost small",
              type: "button",
              text: t("common.not_now"),
              on: {
                click: () => {
                  dismissHint(pending);
                  this.renderMergeHint();
                },
              },
            })))),
    );
    this.mergeHint.hidden = false;
  }

  async editFromList(id) {
    if (id !== this.selectedId) await this.select(id);
    if (this.selectedId === id && this.mode === "detail" && this.current && this.current.id === id) this.edit(this.current);
  }

  async toggleFavorite(id, { inPlace = false } = {}) {
    if (this.locked) return this.withUnlock(() => this.toggleFavorite(id, { inPlace }));
    // A second click while the first is on its way would read the old star and do nothing.
    if (this.starring.has(id)) return;
    this.starring.add(id);
    try {
      // Rust reads the current version and flips only the star, so the toggle can't write back
      // fields another device changed (nor a copy without secrets).
      const fresh = await invoke("get_item", { id });
      if (fresh.locked) {
        this.failed({ message: LOCKED_ERROR }, () => this.toggleFavorite(id, { inPlace }));
        return;
      }
      await invoke("set_favorites", { ids: [id], favorite: !fresh.favorite });
      const saved = await invoke("get_item", { id });
      if (this.mode === "detail" && this.current && this.current.id === id) this.showDetail(saved);
      if (inPlace) this.updateRowFavorite(id, !!saved.favorite);
      else this.reload();
      toast(saved.favorite ? t("favorites.added_one") : t("favorites.removed_one"));
    } catch (e) {
      this.failed(e, () => this.toggleFavorite(id, { inPlace }));
    } finally {
      this.starring.delete(id);
    }
  }

  duplicateItem(id) {
    if (this.locked) return this.withUnlock(() => this.duplicateItem(id));
    return this.leave(() => this.makeDuplicate(id));
  }

  async makeDuplicate(id) {
    if (this.duplicating) return;
    this.duplicating = true;
    try {
      const fresh = await invoke("get_item_for_edit", { id });
      const saved = await invoke("save_item", { item: { ...fresh, id: "", title: t("vault.copy_title", { title: fresh.title }), passkeys: [] } });
      await this.reload();
      this.openItem(saved.id);
      toast(t("vault.duplicated", { title: saved.title }));
    } catch (e) {
      this.failed(e, () => this.duplicateItem(id));
    } finally {
      this.duplicating = false;
    }
  }

  deleteFromList(item) {
    // Only the item being edited takes its editor with it; any other can go while the edit stays.
    if (item.id !== this.selectedId) return this.deleteItem(item);
    return this.leave(() => this.deleteItem(item));
  }

  async showItem(id) {
    if (this.mode === "edit" && this.selectedId === id) return;
    this.closeItemMenu(false);
    if (this.query || this.filter !== "all" || this.tagFilter || this.vaultFilter) {
      this.query = "";
      this.filter = "all";
      this.tagFilter = null;
      this.vaultFilter = null;
      this.renderFilters();
      this.renderTags();
    }
    await this.reload();
    if (!this.items.some((i) => i.id === id)) return;
    await this.select(id); // asks before discarding an unsaved edit
  }

  revealAfterUnlock(id, field) {
    this.withUnlock(async () => {
      if (this.selectedId !== id) return;
      const fresh = await invoke("get_item", { id });
      if (this.selectedId !== id || this.locked) return;
      const reveal = hidden(id);
      if (field === "password" || field === "totp") reveal[field] = true;
      else if (field !== "notes" && field !== "fields") reveal.values[field] = await invoke("item_secret", { id, field });
      if (this.selectedId !== id || this.locked) return;
      this.reveal = reveal;
      this.showDetail(fresh);
    }).catch((e) => this.failed(e, () => this.revealAfterUnlock(id, field)));
  }

  /** A secret shown as dots (`mask`) until Show fetches it (`item_secret`); Copy copies in Rust. Soft-locked: both unlock first. */
  secretRow(item, label, field, { mask, copyLabel, format = (text) => text, mono = true } = {}) {
    // A fill member's item: the secret is filled, never shown or copied.
    if (itemCaps(item).fillOnly) return this.fillOnlyRow(label, mask);
    const value = h("span", { class: `value${mono ? " mono" : ""}` });
    const eye = iconButton("eye", t("vault.show_field", { field: inSentence(label) }), () => toggle());
    const paint = () => {
      const text = this.reveal.id === item.id ? this.reveal.values[field] : undefined;
      const shown = typeof text === "string";
      value.textContent = shown ? format(text) : mask;
      value.classList.toggle("masked", !shown);
      value.classList.toggle("selectable", shown);
      eye.title = shown ? t("vault.hide_field", { field: inSentence(label) }) : t("vault.show_field", { field: inSentence(label) });
      eye.setAttribute("aria-label", eye.title);
      eye.setAttribute("aria-pressed", String(shown));
      mount(eye, icon(shown ? "eyeOff" : "eye"));
    };
    let busy = false;
    const toggle = async () => {
      if (typeof this.reveal.values[field] === "string" && this.reveal.id === item.id) {
        delete this.reveal.values[field];
        paint();
        return;
      }
      if (item.locked) {
        this.revealAfterUnlock(item.id, field);
        return;
      }
      if (busy) return;
      busy = true;
      try {
        const text = await invoke("item_secret", { id: item.id, field });
        if (!this.locked && this.mode === "detail" && this.current && this.current.id === item.id && value.isConnected) {
          this.reveal.values[field] = text;
          paint();
        }
      } catch (e) {
        this.failed(e, toggle);
      } finally {
        busy = false;
      }
    };
    paint();
    const copy = iconButton("copy", t("vault.copy_field", { field: inSentence(label) }), () => this.copyFor(item.id, field, copyLabel || label));
    return h("div", { class: "frow" }, h("span", { class: "label", text: label }), value,
      h("div", { class: "actions" }, item.locked ? lockedCap(eye.title, toggle) : eye, copy));
  }

  fillOnlyRow(label, mask = PASSWORD_MASK) {
    return h("div", { class: "frow fill-only" },
      h("span", { class: "label", text: label }),
      h("span", { class: "value mono masked", text: mask || PASSWORD_MASK, "aria-label": t("teams.fill_only_value", { field: label }) }),
      h("div", { class: "actions" }, h("span", { class: "locked-cap fill-cap", title: t("teams.fill_only_tip") }, icon("fill"), t("teams.fill_only_cap"))));
  }

  copyRow(item, label, field, text, { mono = false, multiline = false } = {}) {
    return h("div", { class: "frow" },
      h("span", { class: "label", text: label }),
      h("span", { class: `value selectable${mono ? " mono" : ""}${multiline ? " pre" : ""}`, text }),
      h("div", { class: "actions" }, iconButton("copy", t("vault.copy_field", { field: inSentence(label) }), () => this.copyFor(item.id, field, label))));
  }

  cardRows(item) {
    const c = item.card || {};
    const rows = [];
    if (c.cardholder_name) rows.push(this.copyRow(item, t("vault.cardholder"), "card_holder", c.cardholder_name));
    if (c.has_number || c.last4) {
      rows.push(this.secretRow(item, t("vault.number"), "card_number", { mask: c.last4 ? `•••• •••• •••• ${c.last4}` : "•••• •••• •••• ••••", copyLabel: t("card.number"), format: groupDigits }));
    }
    const exp = expiryText(c.expiry_month, c.expiry_year);
    if (exp) {
      const expired = cardExpired(c.expiry_month, c.expiry_year);
      rows.push(h("div", { class: "frow" },
        h("span", { class: "label", text: t("card.expires") }),
        h("span", { class: "value selectable" }, exp, expired ? h("span", { class: "chip warn inline-chip", text: t("vault.expired") }) : null),
        h("div", { class: "actions" }, iconButton("copy", t("vault.copy_expiry"), () => this.copyFor(item.id, "card_expiry", t("vault.expiry_date"))))));
    }
    if (c.has_security_code || (item.locked && c.has_number)) {
      rows.push(this.secretRow(item, t("vault.security_code"), "card_code", { mask: "•••", copyLabel: t("vault.security_code") }));
    }
    if (c.has_pin) rows.push(this.secretRow(item, t("card.pin"), "card_pin", { mask: "••••", copyLabel: t("card.pin") }));
    return rows;
  }

  /** A typed item's rows (item-types-model.js `detailRows`): secrets as dots until shown, the rest with Copy. */
  typedRows(item) {
    const caps = itemCaps(item);
    return detailRows(item).map((r) => {
      if (r.key === "password") return this.typedPasswordRow(item, r.label, caps);
      if (r.secret) return this.secretRow(item, r.label, r.key, { mask: r.mask, copyLabel: r.label, mono: !!r.mono });
      if (r.key === "url") {
        const open = /^(https?:\/\/|[^:/\s]+\.[^:/\s]+)/i.test(r.value)
          ? iconButton("external", t("vault.open_in_browser"), () => invoke("open_item_url", { id: item.id, field: "url.0" }).catch((e) => this.failed(e)))
          : null;
        return h("div", { class: "frow" }, h("span", { class: "label", text: r.label }), h("span", { class: "value selectable link-text", text: r.value }),
          h("div", { class: "actions" }, open, iconButton("copy", t("vault.copy_field", { field: inSentence(r.label) }), () => invoke("copy_secret", { text: r.value }).then(() => copyToast(t("vault.copied_label", { label: r.label }))).catch((e) => this.failed(e)))));
      }
      const field = r.key;
      if (r.type === "date" && /^\d{4}-\d{2}-\d{2}$/.test(r.value)) {
        const text = formatDate(new Date(`${r.value}T00:00:00`), { dateStyle: "long" });
        const expired = /expires/.test(r.key) && dateExpired(r.value);
        return h("div", { class: "frow" },
          h("span", { class: "label", text: r.label }),
          h("span", { class: "value selectable" }, text, expired ? h("span", { class: "chip warn inline-chip", text: t("vault.expired") }) : null),
          h("div", { class: "actions" }, iconButton("copy", t("vault.copy_field", { field: inSentence(r.label) }), () => this.copyFor(item.id, field, r.label))));
      }
      // "Yes" is nothing to copy.
      if (r.type === "check") return h("div", { class: "frow" }, h("span", { class: "label", text: r.key === "wifi.hidden" ? t("typed.hidden_network_short") : r.label }), h("span", { class: "value", text: r.value }));
      return this.copyRow(item, r.label, field, r.value, { mono: !!r.mono, multiline: r.type === "area" });
    });
  }

  /** A typed item's password (a Wi-Fi network's, an API secret, a wallet's): like a login's, the value only in the DOM while shown. */
  typedPasswordRow(item, label, caps) {
    if (caps.fillOnly) return this.fillOnlyRow(label);
    const value = h("span", { class: "value mono" });
    const copy = iconButton("copy", t("vault.copy_field", { field: inSentence(label) }), () => this.copyFor(item.id, "password", label));
    const eye = iconButton("eye", t("vault.show_field", { field: inSentence(label) }), () => {
      this.reveal.password = !this.reveal.password;
      paint();
    });
    const paint = () => {
      const shown = !!this.reveal.password && !!item.password;
      value.textContent = shown ? item.password : PASSWORD_MASK;
      value.classList.toggle("masked", !shown);
      value.classList.toggle("selectable", shown);
      eye.title = shown ? t("vault.hide_field", { field: inSentence(label) }) : t("vault.show_field", { field: inSentence(label) });
      eye.setAttribute("aria-label", eye.title);
      eye.setAttribute("aria-pressed", String(shown));
      mount(eye, icon(shown ? "eyeOff" : "eye"));
    };
    paint();
    return h("div", { class: "frow" }, h("span", { class: "label", text: label }), value, h("div", { class: "actions" }, eye, copy));
  }

  /**
   * "Show QR code" of item `id`: `command` (`wifi_qr`, `totp_qr`) fetches it and it is drawn only now, in a dialog
   * that holds it until closed. A lock closes it.
   */
  async showQr(command, id, title, hint) {
    if (this.locked) return this.withUnlock(() => this.showQr(command, id, title, hint));
    let qr;
    try {
      qr = await invoke(command, { id });
    } catch (e) {
      this.failed(e, () => this.showQr(command, id, title, hint));
      return undefined;
    }
    if (this.locked || this.destroyed) return undefined;
    const quiet = 4;
    const side = qr.size + quiet * 2;
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "qr-code");
    svg.setAttribute("viewBox", `0 0 ${side} ${side}`);
    svg.setAttribute("shape-rendering", "crispEdges");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", title);
    const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    path.setAttribute("d", qrPath(qr.rows, quiet));
    svg.append(path);
    qr = null;
    this.closeQr();
    const dialog = modal({ label: title, onClose: () => { if (this.qrDialog === dialog) this.qrDialog = null; } });
    this.qrDialog = dialog;
    mount(dialog.box, h("div", { class: "qr-dialog" },
      h("h2", { text: title }),
      svg,
      h("p", { class: "hint", text: hint }),
      h("div", { class: "row" }, h("span", { class: "spacer" }), h("button", { class: "btn", type: "button", text: t("common.close"), on: { click: () => dialog.close() } }))));
    dialog.box.querySelector("button").focus();
    return undefined;
  }

  showWifiQr(item) {
    return this.showQr("wifi_qr", item.id, t("typed.qr_title", { network: (item.wifi && item.wifi.ssid) || item.title }), t("typed.qr_hint"));
  }

  showTotpQr(item) {
    return this.showQr("totp_qr", item.id, t("typed.totp_qr_title"), t("typed.totp_qr_hint"));
  }

  closeQr() {
    if (this.qrDialog) this.qrDialog.close();
  }

  identitySections(item) {
    const d = item.identity || {};
    const sections = [];
    const name = [d.honorific, identityName(d)].filter(Boolean).join(" ");
    for (const [group, fields] of IDENTITY_GROUPS) {
      const rows = [];
      const first = fields[0][0];
      if (first === "honorific") {
        if (name) rows.push(this.copyRow(item, t("identity.group_name"), "identity.full_name", name));
      } else if (first === "address1") {
        const city = [d.postal_code, d.city].filter(Boolean).join(" ");
        const lines = [d.address1, d.address2, d.address3, city, d.region, d.country].filter(Boolean);
        if (lines.length) rows.push(this.copyRow(item, t("identity.address1"), "identity.address", lines.join("\n"), { multiline: true }));
      } else {
        for (const [key, label] of fields) {
          if (!d[key]) continue;
          const text = key === "birth_date" && /^\d{4}-\d{2}-\d{2}$/.test(d[key])
            ? formatDate(new Date(`${d[key]}T00:00:00`), { dateStyle: "long" })
            : d[key];
          rows.push(this.copyRow(item, label, `identity.${key}`, text));
        }
      }
      if (rows.length) sections.push(h("div", { class: "col" }, h("div", { class: "section-title", text: group }), h("div", { class: "fields" }, rows)));
    }
    if (item.locked) {
      sections.push(h("div", { class: "faint", text: t("vault.identity_locked") }));
    }
    return sections;
  }

  customFields(item) {
    if (item.locked) {
      if (!item.has_fields) return null;
      return h("div", { class: "col" }, h("div", { class: "section-title", text: t("editor.custom_fields") }),
        h("div", { class: "card notes locked-secret" }, h("span", { class: "masked grow", text: "••••••••••••" }),
          lockedCap(t("vault.unlock_to_view"), () => this.revealAfterUnlock(item.id, "fields"))));
    }
    const fields = item.fields || [];
    if (!fields.length) return null;
    const rows = fields.map((f, i) => {
      const label = f.name || t("vault.field");
      const field = `field.${i}`;
      if (f.kind === "hidden") return this.secretRow(item, label, field, { mask: f.has_value ? "••••••••" : "", copyLabel: label });
      const copy = iconButton("copy", t("vault.copy_field", { field: inSentence(label) }), () => this.copyFor(item.id, field, label));
      if (f.kind === "url" && f.value) {
        const open = iconButton("external", t("vault.open_in_browser"), () => invoke("open_item_url", { id: item.id, field }).catch((e) => this.failed(e)));
        return h("div", { class: "frow" }, h("span", { class: "label", text: label }), h("span", { class: "value selectable link-text", text: f.value }), h("div", { class: "actions" }, open, copy));
      }
      return h("div", { class: "frow" }, h("span", { class: "label", text: label }), h("span", { class: "value selectable", text: f.value }), h("div", { class: "actions" }, copy));
    });
    return h("div", { class: "col" }, h("div", { class: "section-title", text: t("editor.custom_fields") }), h("div", { class: "fields" }, rows));
  }

  tagChips(item) {
    const tags = item.tags || [];
    if (!tags.length) return null;
    return h("div", { class: "tag-chips detail-tags", "aria-label": t("editor.tags") }, tags.map((tag) =>
      h("button", { class: "chip tag-chip", type: "button", title: t("vault.tag_show", { tag }), on: { click: () => this.setTagFilter(tag) } }, icon("tag"), tag)));
  }

  /** "Password history (N)": old passwords masked; one is fetched only when shown (`password_history_entry`) and leaves the page when hidden. */
  passwordHistory(item) {
    const dates = item.password_history_at || [];
    const entries = dates.map((at, index) => {
      const value = h("span", { class: "value mono masked", text: PASSWORD_MASK });
      let shown = false;
      let busy = false;
      const eye = iconButton("eye", t("password.show"), () => toggle());
      const paint = (text) => {
        shown = text !== null;
        value.textContent = shown ? text : PASSWORD_MASK;
        value.classList.toggle("masked", !shown);
        value.classList.toggle("selectable", shown);
        eye.title = shown ? t("password.hide") : t("password.show");
        eye.setAttribute("aria-label", eye.title);
        eye.setAttribute("aria-pressed", String(shown));
        mount(eye, icon(shown ? "eyeOff" : "eye"));
      };
      const toggle = async () => {
        if (shown) return paint(null);
        if (busy) return;
        busy = true;
        try {
          const text = await invoke("password_history_entry", { id: item.id, index, replacedAt: at });
          if (!this.locked && this.mode === "detail" && this.current && this.current.id === item.id) paint(text);
        } catch (e) {
          this.failed(e, toggle);
        } finally {
          busy = false;
        }
      };
      const copy = iconButton("copy", t("vault.copy_this_password"), () => {
        const run = () =>
          invoke("copy_history_password", { id: item.id, index, replacedAt: at })
            .then(() => copyToast(t("vault.copied_label", { label: t("field.password") })))
            .catch((e) => this.failed(e, run));
        run();
      });
      const when = at ? t("vault.replaced_on", { date: formatDate(at, { dateStyle: "medium" }) }) : t("vault.earlier");
      return h("div", { class: "frow" }, h("span", { class: "label", text: when, title: at ? formatDateTime(at, { dateStyle: "medium", timeStyle: "medium" }) : "" }), value, h("div", { class: "actions" }, eye, copy));
    });
    return h("details", { class: "more history" },
      h("summary", {}, t("vault.password_history", { count: formatNumber(dates.length) }), icon("chevronDown")),
      h("div", { class: "fields" }, entries));
  }

  /** The item pane; `item.locked` means no secrets in it (dots with "Unlock to view"). */
  showDetail(item) {
    this.stopLive();
    // Another item starts at its top; the same one, drawn again, stays where it was read.
    if (!this.current || this.current.id !== item.id) this.pane.scrollTop = 0;
    this.mode = "detail";
    this.current = item;
    this.settingsView = null;
    this.editor = null;
    if (this.reveal.id !== item.id) this.reveal = hidden(item.id);
    // A changed item (an edit, a sync): secrets fetched for the old version go.
    if (this.reveal.updated_at !== item.updated_at) this.reveal.values = {};
    this.reveal.updated_at = item.updated_at;
    const reveal = this.reveal;
    const locked = !!item.locked;
    const caps = itemCaps(item);

    const rows = [];
    const row = (label, value, ...actions) =>
      h("div", { class: "frow" }, h("span", { class: "label", text: label }), value, h("div", { class: "actions" }, ...actions));
    const unlockTo = (field, label) => lockedCap(label, () => this.revealAfterUnlock(item.id, field));

    if (item.kind === "login") {
      if (item.username) {
        rows.push(row(t("field.username"), h("span", { class: "value selectable", text: item.username }),
          iconButton("copy", t("vault.copy_username"), () => this.copy("username", t("field.username")))));
      }
      const copyPassword = iconButton("copy", t("vault.copy_password"), () => this.copy("password", t("field.password")));
      if (caps.fillOnly) {
        if (item.has_password || item.password_hidden) rows.push(this.fillOnlyRow(t("field.password")));
      } else if (locked && item.has_password) {
        rows.push(row(t("field.password"), h("span", { class: "value masked mono", text: PASSWORD_MASK }),
          unlockTo("password", t("vault.unlock_show_password")), copyPassword));
      } else if (item.password) {
        const value = h("span", { class: "value mono" });
        const eye = iconButton("eye", t("password.show"), () => {
          reveal.password = !reveal.password;
          paint();
        });
        // The password is only in the DOM while shown.
        const paint = () => {
          const shown = reveal.password;
          value.textContent = shown ? item.password : PASSWORD_MASK;
          value.classList.toggle("masked", !shown);
          value.classList.toggle("selectable", shown);
          eye.title = shown ? t("password.hide") : t("password.show");
          eye.setAttribute("aria-label", eye.title);
          eye.setAttribute("aria-pressed", String(shown));
          mount(eye, icon(shown ? "eyeOff" : "eye"));
        };
        paint();
        rows.push(row(t("field.password"), value, eye, copyPassword));
      }
      const copyCode = iconButton("copy", t("vault.copy_code"), () => this.copy("totp", t("vault.code")));
      if (locked && item.has_totp) {
        rows.push(row(t("field.totp"), h("div", { class: "value totp" }, h("span", { class: "code masked", text: "••• •••" })),
          unlockTo("totp", t("vault.unlock_show_code")), copyCode));
      } else if (item.totp || item.has_totp) {
        // A fill-only member's item has no secret here (has_totp): the code comes from Rust either way.
        const code = maskedCode({ revealed: reveal.totp, onToggle: (on) => { reveal.totp = on; } });
        const countdown = ring();
        const showQr = caps.reveal ? iconButton("qr", t("typed.show_qr"), () => this.showTotpQr(item)) : null;
        const resume = h("button", { class: "btn small", type: "button", text: t("code.show"), hidden: true });
        const startLive = () => {
          resume.hidden = true;
          this.stopLive();
          this.live = liveTotp(() => invoke("totp", { id: item.id }), {
            shouldRefresh: userActive,
            onCode: (c, remaining, period) => {
              if (c === null) {
                code.set(null);
                resume.hidden = false;
                this.stopLive();
                return;
              }
              if (c) code.set(c);
              countdown.set(remaining, period);
            },
            onError: (msg) => { code.setText(msg); },
          });
        };
        resume.addEventListener("click", startLive);
        rows.push(row(t("field.totp"), h("div", { class: "value totp" }, countdown.el, code.el, resume), code.eye, showQr, copyCode));
        startLive();
      }
      if (item.urls && item.urls.length) {
        rows.push(row(t("field.websites"), h("div", { class: "value col" },
          item.urls.map((u, i) => APP_PIN.test(u)
            ? h("span", { class: "url-line" },
                h("span", { class: "selectable" }, tx("vault.desktop_app", { app: h("span", { class: "faint", text: t("vault.desktop_app_label") }), exe: u.replace(APP_PIN, "") })),
                itemRuleBadge(item, { url: u }))
            : h("span", { class: "url-line" },
                h("span", { class: "selectable grow", text: u }),
                itemRuleBadge(item, { url: u }),
                /^(https?:\/\/|[^:/\s]+\.[^:/\s]+)/i.test(u)
                  ? iconButton("external", t("vault.open_in_browser"), () => invoke("open_item_url", { id: item.id, field: `url.${i}` }).catch((e) => this.failed(e)), "ghost small")
                  : null,
                iconButton("copy", t("vault.copy_field", { field: u }), () => invoke("copy_secret", { text: u }).then(() => copyToast(t("vault.copied_label", { label: t("editor.website") }))).catch((e) => this.failed(e)), "ghost small"))))));
      }
      if (item.android_apps && item.android_apps.length) {
        rows.push(row(t("field.android_apps"), h("div", { class: "value col faint" }, item.android_apps.map((a) => h("span", { class: "url-line" }, h("span", { text: a }), itemRuleBadge(item, { app: a }))))));
      }
    }

    // A way to sign in, like the password: with it, not after the notes and files.
    for (const pk of item.passkeys || []) {
      rows.push(row(t("merge.passkey"), h("div", { class: "value passkey-value" }, icon("passkey"),
        h("div", { class: "grow" },
          h("div", { class: "selectable", text: pk.user_name || pk.user_display_name || t("editor.no_user_name") }),
          h("div", { class: "faint", text: pk.created_at ? t("editor.passkey_created", { site: pk.rp_id, date: formatDate(pk.created_at, { dateStyle: "short" }) }) : pk.rp_id })))));
    }

    if (item.kind === "card") rows.push(...this.cardRows(item));
    if (isTypedKind(item.kind)) rows.push(...this.typedRows(item));
    const identity = item.kind === "identity" ? this.identitySections(item) : null;
    const wifiQr = !locked && item.kind === "wifi" && caps.reveal && item.wifi && item.wifi.ssid
      ? h("div", { class: "row" }, h("button", { class: "btn", type: "button", on: { click: () => this.showWifiQr(item) } }, icon("qr"), t("typed.show_qr")))
      : null;

    const fav = caps.edit ? iconButton(item.favorite ? "starFilled" : "star", item.favorite ? t("favorites.remove") : t("favorites.add"), () => this.toggleFavorite(item.id)) : null;

    let notes = null;
    if (locked && item.has_notes) {
      notes = h("div", { class: "col" }, h("div", { class: "section-title", text: t("field.notes") }),
        h("div", { class: "card notes locked-secret" }, h("span", { class: "masked grow", text: PASSWORD_MASK }), unlockTo("notes", t("vault.unlock_show_notes"))));
    } else if (item.notes) {
      notes = h("div", { class: "col" }, h("div", { class: "section-title", text: t("field.notes") }), h("div", { class: "card notes selectable", text: item.notes }));
    }
    const lockedNote = locked
      ? h("div", { class: "locked-note", role: "note" },
          icon("lock"),
          h("span", { class: "grow", text: item.kind === "card"
            ? t("vault.locked_card")
            : isTypedKind(item.kind) ? t("vault.typed_locked") : t("vault.locked_item") }),
          h("button", { class: "btn primary", type: "button", on: { click: () => this.unlock({ hello: true }) } }, t("unlock.unlock")))
      : null;

    this.files = new AttachmentsSection(item, {
      caps,
      onChanged: () => this.refreshAfterFiles(item.id),
      onUnlock: () => this.withUnlock(() => this.showAgain(item.id)).catch((e) => this.failed(e)),
      onError: (e, retry) => this.failed(e, retry),
    });
    const files = this.files.el;

    const del = caps.edit ? h("button", { class: "btn danger", type: "button", title: t("vault.delete_title"), on: { click: () => this.deleteItem(item) } }, icon("trash"), t("vault.move_to_trash")) : null;
    const unverified = this.unverifiedBanner(item, caps);
    const vaultName = this.vaultNameOf(item);
    const roleNote = itemRoleNote(item);
    // The day is enough on the line, which stays one line for every kind; the exact time is its tooltip.
    const thisYear = item.updated_at && new Date(item.updated_at).getFullYear() === new Date().getFullYear();
    const updated = item.updated_at ? t("vault.updated_on", { date: formatDate(item.updated_at, thisYear ? { month: "short", day: "numeric" } : { dateStyle: "medium" }) }) : "";
    const updatedAt = item.updated_at ? t("vault.updated_on", { date: formatDateTime(item.updated_at, { dateStyle: "medium", timeStyle: "short" }) }) : "";
    const kindText = item.kind === "card" ? cardLabel(item.card) : item.kind === "identity" ? t("kind.identity") : item.kind === "note" ? t("kind.note") : isTypedKind(item.kind) ? kindLabel(item.kind) : "";

    mount(
      this.pane,
      h("div", { class: "pane-inner" },
        unverified,
        h("div", { class: "pane-header" },
          itemAvatar(item),
          h("div", { class: "grow" }, h("h2", { class: `selectable item-title${item.title.length > 32 ? " long" : ""}`, text: item.title }),
            updated || kindText ? h("div", { class: "faint ellipsis", title: updatedAt, text: [kindText !== item.title ? kindText : "", updated].filter(Boolean).join(" · ") }) : null,
            vaultName ? h("div", { class: "faint ellipsis item-vault" }, icon("folder"), t("teams.in_vault", { vault: vaultName })) : null),
          h("div", { class: "header-actions" },
            fav,
            caps.edit ? h("button", { class: "btn", type: "button", title: withShortcut(t("common.edit"), "Mod+E"), on: { click: () => this.edit(item) } }, icon("edit"), t("common.edit")) : null,
            this.pageActions = h("span", { class: "page-actions" }))),
        this.draftSlot = h("div", { class: "draft-slot" }),
        lockedNote,
        roleNote ? h("div", { class: "locked-note role-note", role: "note" }, icon(caps.fillOnly ? "fill" : "eye"), h("span", { class: "grow", text: roleNote })) : null,
        this.tagChips(item),
        rows.length ? h("div", { class: "fields" }, rows) : null,
        wifiQr,
        identity,
        this.customFields(item),
        notes,
        files,
        !locked && caps.reveal && item.password_history_at && item.password_history_at.length ? this.passwordHistory(item) : null,
        del ? h("div", { class: "row item-end" }, h("span", { class: "spacer" }), del) : null,
      ),
    );
    this.paintPageActions();
    this.paintDrafts();
    watchIcons(this.pane);
  }

  /** "Unverified copy" (a quarantined copy): what it is, Keep this copy and Move to trash. Keeping it is the choice to think about, so neither is filled. */
  unverifiedBanner(item, caps) {
    const view = unverifiedCopy(item, caps.edit, this.locked || !!item.locked);
    if (!view) return null;
    const keep = view.keep ? h("button", { class: "btn", type: "button", on: { click: () => this.keepCopy(item) } }, t("vault.keep_copy")) : null;
    const remove = view.remove ? h("button", { class: "btn danger", type: "button", on: { click: () => this.deleteItem(item) } }, icon("trash"), t("vault.move_to_trash")) : null;
    return h("div", { class: "banner warn unverified-banner", role: "note" },
      icon("alert"),
      h("div", { class: "col grow" },
        h("div", { class: "t", text: t("vault.unverified_copy") }),
        h("div", { text: t("vault.unverified_copy_text") }),
        keep || remove ? h("div", { class: "row" }, keep, remove) : null));
  }

  /**
   * Keeps the copy as shown: the version read when the page opened goes back to Rust. Locked, the
   * unlock shows the copy again with its version first. Changed since: shown again, to check.
   */
  async keepCopy(item) {
    const view = unverifiedCopy(item, true, this.locked || !!item.locked);
    if (!view) return;
    if (view.unlockFirst) {
      await this.withUnlock(() => this.showAgain(item.id));
      return;
    }
    try {
      const r = await invoke("accept_quarantined", { id: item.id, version: item.quarantined_version });
      if (r && r.changed) {
        await this.showAgain(item.id);
        toast(t("vault.copy_changed"), "", 8000);
        return;
      }
      await this.reload();
      await this.showAgain(item.id);
      toast(t("vault.copy_kept"));
    } catch (e) {
      this.failed(e, () => this.keepCopy(item));
    }
  }

  /** Files were added, renamed or removed on item `id`'s page: its current version, and the list (its file count). */
  async refreshAfterFiles(id, fallback = null) {
    let fresh = null;
    try {
      fresh = await invoke("get_item", { id });
    } catch (e) {
      if (!fallback) this.failed(e);
    }
    const item = fresh || fallback;
    // Still on this item's page (or back from its editor) and not locked meanwhile.
    if (item && !this.locked && !this.editor && this.selectedId === id && (this.mode === "detail" || this.mode === "edit")) this.showDetail(item);
    this.reload({ quiet: true });
  }

  /** The current version of item `id` on its page, if it is still the one open. */
  async showAgain(id) {
    const fresh = await invoke("get_item", { id });
    if (!this.locked && this.selectedId === id && (this.mode === "detail" || this.mode === "empty")) {
      this.renderList();
      this.showDetail(fresh);
    }
  }

  /** An item brought back by Undo opens, unless the user is in the middle of something else. */
  showRestored(item) {
    if (this.locked || this.destroyed || (this.mode !== "empty" && this.mode !== "detail")) return;
    this.selectedId = item.id;
    this.renderList();
    this.showDetail(item);
  }

  async deleteItem(item) {
    if (this.locked) return this.withUnlock(() => this.deleteItem(item));
    try {
      await invoke("delete_item", { id: item.id });
      if (this.selectedId === item.id) {
        const at = this.visibleItems().findIndex((i) => i.id === item.id);
        this.goneAt = at < 0 ? null : at;
        this.selectedId = null;
        this.showEmpty();
      }
      this.reload();
      toast(t("vault.moved_to_trash", { title: item.title }), "", 0, {
        action: {
          label: t("common.undo"),
          icon: "undo",
          onClick: async () => {
            try {
              const restored = await invoke("restore_item", { id: item.id });
              await this.reload();
              this.showRestored(restored);
            } catch (e) {
              toast(errorText(e), "error");
            }
          },
        },
      });
    } catch (e) {
      this.failed(e, () => this.deleteItem(item));
    }
  }

  /** `draft`: the draft of a new item to go on with; `fill`: a new item's first values; `focus`: the field to start in ("password");
   * `after`: the page that comes back once it is saved or cancelled, instead of the item. An item's own draft is always gone on with. */
  async edit(item, kind = "login", { draft = null, fill = null, focus = null, after = null } = {}) {
    if (this.locked) return this.withUnlock(() => this.edit(item, kind, { draft, fill, focus, after }));
    let shown = null;
    if (item && item.id) {
      // Read again: the first write of this edit would replace a draft that isn't known here yet.
      const { mode, selectedId } = this;
      await this.loadDrafts();
      if (this.destroyed || this.locked || this.mode !== mode || this.selectedId !== selectedId) return;
    }
    const own = item && item.id ? draftOf(this.drafts, item.id) : draft;
    let opened = null;
    if (item && item.id) {
      const { mode, selectedId } = this;
      // Edit the current version, whole (card number and codes, hidden fields), not the copy
      // shown when the item was opened. Locked meanwhile: this fails, unlocks and retries.
      const original = item;
      try {
        [item, shown] = await Promise.all([invoke("get_item_for_edit", { id: item.id }), invoke("get_item", { id: item.id })]);
      } catch (e) {
        this.failed(e, () => this.edit(original, kind, { focus, after }));
        return;
      }
      // Meanwhile the user opened something else, or a second Edit got here first.
      if (this.destroyed || this.locked || this.mode !== mode || this.selectedId !== selectedId) return;
    }
    if (own) {
      const { mode, selectedId } = this;
      // Gone meanwhile (saved in another window, too old): the editor opens without it.
      opened = await invoke("draft_open", { id: own.id }).catch(() => null);
      // A new item's vault is chosen among the open ones: right after an unlock they aren't known yet.
      if (opened && !own.item_id && !this.openVaults.length) await this.loadTeams();
      if (this.destroyed || this.locked || this.mode !== mode || this.selectedId !== selectedId) return;
    }
    this.stopLive();
    this.mode = "edit";
    this.settingsView = null;
    const editor = this.editor = new Editor(this.pane, item, {
      onSaved: (saved, { addFile = false } = {}) => {
        // Saved after the user left the editor (or the vault locked): whatever is open now stays.
        if (this.editor !== editor || this.mode !== "edit") {
          this.reload();
          return;
        }
        this.editor = null;
        if (after) {
          this.selectedId = null;
          this.reload();
          after();
          return;
        }
        this.selectedId = saved.id;
        this.showDetail(saved);
        this.focusList();
        const added = !(item && item.id);
        this.reload().then(() => {
          // Not when Save was the answer to "Save your changes?": the user is somewhere else by now.
          if (added && this.selectedId === saved.id) this.revealAdded(saved.id);
          const files = this.mode === "detail" ? this.files : null;
          if (addFile && files && files.item.id === saved.id && files.canAdd) files.add();
        });
      },
      // The newer version instead of what was typed (the item changed while it was edited).
      onNewer: (id) => {
        if (this.editor !== editor) return;
        this.editor = null;
        this.mode = "detail";
        this.select(id);
        this.reload();
      },
      onCancel: () => {
        const filesChanged = !!(this.editor && this.editor.filesChanged);
        this.editor = null;
        if (after) {
          after();
          return;
        }
        // The detail view's copy, never the editor's (which holds the card number and codes).
        if (shown && filesChanged) this.refreshAfterFiles(shown.id, shown);
        else if (shown) this.showDetail(shown);
        else this.showEmpty();
        // The form took the focus with it: back to the list, so the arrow keys go on.
        this.focusList();
      },
    }, {
      kind,
      focus,
      tags: this.tagFilter ? [this.tagFilter] : [],
      vaults: this.openVaults,
      vault: (opened && saveVaultChoices(this.openVaults).some((v) => v.id === opened.summary.vault_id) && opened.summary.vault_id)
        || defaultSaveVault(this.openVaults, this.vaultFilter),
      drafts: {
        put: (d) => invoke("draft_put", { draft: d }),
        discard: (id) => {
          this.drafts = this.drafts.filter((d) => d.id !== id);
          return invoke("draft_discard", { id }).then(() => this.loadDrafts());
        },
      },
    });
    if (fill) editor.resume(layDraft(editor.collect({ peek: true }), fill));
    if (!opened) return;
    const form = await this.draftForm(opened, editor);
    if (this.editor !== editor || this.mode !== "edit") return;
    if (form) {
      editor.resume(form, opened.summary.id);
      return;
    }
    this.editor = null;
    this.showDetail(shown);
    this.loadDrafts();
  }

  newItem(kind = "login") {
    if (this.locked) {
      this.withUnlock(() => this.newItem(kind));
      return;
    }
    this.leave(() => {
      this.selectedId = null;
      this.renderList();
      this.edit(null, kind);
    });
  }

  openNewMenu() {
    if (this.skipAnchorClick === this.newBtn && Date.now() - this.skipAnchorAt < 1000) {
      this.skipAnchorClick = null;
      return;
    }
    const r = this.newBtn.getBoundingClientRect();
    // The type picker: login, note, card and identity, then the typed kinds.
    const choices = KINDS.map(([kind, label, iconName]) => [iconName, label, () => this.newItem(kind), "", kind === "login" ? keyLabel("Mod+N") : ""]);
    const first = KINDS.findIndex(([kind]) => isTypedKind(kind));
    if (first > 0) choices.splice(first, 0, "sep");
    this.openMenu(choices, r.left, r.bottom + 4, t("editor.new_item"), { anchor: this.newBtn });
  }

  openMoreMenu() {
    if (this.skipAnchorClick === this.moreBtn && Date.now() - this.skipAnchorAt < 1000) {
      this.skipAnchorClick = null;
      return;
    }
    const r = this.moreBtn.getBoundingClientRect();
    this.openMenu([
      ["download", t("vault.import_title"), () => this.showImport()],
      ["merge", t("import.find_duplicates"), () => this.showImport({ duplicates: true })],
      ["upload", t("export.submit"), () => this.exportVault(), "", t("vault.export_hint")],
      "sep",
      ["mail", t("settings.generator"), () => this.showSettings({ page: "generator" })],
      ["lock", t("tray.lock_completely"), () => this.lockCompletely(), "", keyLabel("Mod+Shift+L")],
    ], r.right + 6, r.top, t("vault.more"), { anchor: this.moreBtn });
  }

  goHome(filter = "all") {
    if (!["empty", "detail", "edit", "several"].includes(this.mode)) {
      this.leave(() => {
        this.showEmpty();
        this.showHome(filter);
      });
      return;
    }
    this.showHome(filter);
  }

  showHome(filter) {
    const searched = !!this.query;
    this.filter = filter;
    this.tagFilter = null;
    this.vaultFilter = null;
    this.query = "";
    this.renderFilters();
    this.renderTags();
    if (searched) this.reload();
    else this.renderList();
  }

  showGenerator() {
    this.leave(() => this.openGenerator());
  }

  /** The extension filled a generated password: "Recently generated", while its page is open. */
  loadGenerated() {
    if (this.mode === "generator" && this.generated) this.generated.load();
  }

  openGenerator() {
    this.leavePane();
    this.mode = "generator";
    const close = () => this.showEmpty();
    const recent = recentlyGenerated({
      onSave: (password, site) => this.leave(() => {
        this.selectedId = null;
        this.renderList();
        this.edit(null, "login", { fill: { password, ...(site ? { urls: [`https://${site}`] } : {}) } });
      }),
      onOpen: (id) => this.showItem(id),
    });
    const inner = h("div", { class: "pane-inner generator-page" },
      h("div", { class: "pane-header" },
        iconButton("back", withShortcut(t("common.back"), t("keys.esc")), close),
        h("h2", { class: "grow", text: t("rail.generator") })),
      h("p", { class: "muted", text: t("rail.generator_intro") }),
      generatorPanel({ onCopied: () => recent.load() }),
      recent.el,
      h("div", { class: "row" },
        h("button", { class: "btn", type: "button", on: { click: () => this.showSettings({ page: "generator" }) } }, icon("mail"), t("settings.generator"))));
    this.generated = recent;
    recent.load();
    inner.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !e.defaultPrevented && !document.querySelector(".modal-backdrop")) {
        e.preventDefault();
        close();
      }
    });
    mount(this.pane, inner);
  }

  railKey() {
    const mode = this.mode;
    if (this.fromSettings) return "settings";
    if (mode === "settings") return this.settingsView && this.settingsView.sectionKey === "help" ? "help" : "settings";
    if (["generator", "health", "trash", "teams"].includes(mode)) return mode;
    if (mode === "import") return "more";
    return this.filter === "favorites" ? "favorites" : "home";
  }

  paintRail() {
    if (this.rail) this.rail.setActive(this.railKey());
  }

  get importView() {
    return this.currentImport || null;
  }

  /** Leaving Import ends it: a preview still being read must not draw over the next page. */
  set importView(view) {
    if (this.currentImport && this.currentImport !== view) this.currentImport.destroy();
    this.currentImport = view;
  }

  get mode() {
    return this.currentMode;
  }

  get settingsView() {
    return this.currentSettings || null;
  }

  /** The Settings page on show; the one it replaces must not draw over the pane any more. */
  set settingsView(view) {
    if (this.currentSettings && this.currentSettings !== view) this.currentSettings.destroyed = true;
    this.currentSettings = view;
  }

  set mode(mode) {
    this.currentMode = mode;
    this.fromSettings = null;
    this.paintChrome();
  }

  /** The sidebar and the rail for the page on show: Settings' sections also around a page opened from there. */
  paintChrome() {
    const settings = this.mode === "settings" || !!this.fromSettings;
    if (this.app) this.app.classList.toggle("settings-open", settings);
    if (this.settingsNav) this.settingsNav.hidden = !settings;
    if (this.settingsNav) this.settingsNav.setAttribute("aria-label", t("settings.sections"));
    if (!settings) this.navSections = null;
    this.paintSearch(settings);
    this.paintRail();
  }

  /** The box searches Settings while they are open. What was typed for the items waits and comes back with them. */
  paintSearch(settings) {
    if (!this.search || settings === !!this.searchesSettings) return;
    this.searchesSettings = settings;
    const items = this.itemQuery || "";
    this.itemQuery = settings ? this.search.value : "";
    this.search.value = settings ? "" : items;
    this.settingsHit = null;
    this.search.placeholder = withShortcut(settings ? t("settings.search") : t("common.search"), "Mod+F");
    this.search.setAttribute("aria-label", settings ? t("settings.search") : t("quickpick.search"));
  }

  /** The items' search text, also while the box is about Settings. */
  get query() {
    return this.searchesSettings ? this.itemQuery || "" : this.search.value;
  }

  set query(text) {
    if (this.searchesSettings) this.itemQuery = text;
    else this.search.value = text;
  }

  /** Typing in the box searches the items: a Team's sections make room for the list, and come back once it is empty. */
  searchItems() {
    if (this.mode === "teams" && this.navSections) {
      const listing = !!this.search.value;
      this.app.classList.toggle("settings-open", !listing);
      this.settingsNav.hidden = listing;
    }
    return this.reload();
  }

  renderSettingsNav(sections, current) {
    this.navSections = { sections, current };
    this.paintSettingsNav();
  }

  /** The sidebar in Settings: the sections, or what the search box finds in them. */
  paintSettingsNav() {
    const query = this.searchesSettings ? this.search.value.trim() : "";
    const { sections, current } = this.navSections || { sections: [], current: null };
    const focused = this.settingsNav.contains(document.activeElement);
    if (query) this.renderSettingsHits(query);
    else {
      this.settingsHit = null;
      mount(this.settingsNav, h("ul", { class: "settings-nav-list" }, sections.map(({ key, label }) => {
        const on = key === current;
        return h("li", {}, h("button", {
          class: `settings-nav-item${on ? " current" : ""}`,
          type: "button",
          tabindex: on ? "0" : "-1",
          "aria-current": on ? "page" : null,
          dataset: { section: key },
          on: { click: () => this.openSection(key) },
        }, label));
      })));
    }
    if (focused) {
      const button = this.settingsNav.querySelector(".settings-nav-item.current") || this.settingsNav.querySelector(".settings-nav-item");
      if (button) button.focus({ preventScroll: true });
    }
  }

  openSection(key) {
    const page = this.mode === "teams" ? this.teamsView : this.settingsView;
    // Settings around a page opened from there (Import, Teams and Family): its sections lead back.
    if (this.fromSettings && !(this.mode === "teams" && this.navSections.own)) {
      if (key !== "teams" || this.mode !== "teams") this.showSettings({ section: key });
    } else if (page) page.showSection(key);
  }

  /** What there is to find in Settings: read off the page, kept for the pages opened from it. */
  settingsEntries() {
    if (this.settingsView && this.settingsView.pages) this.settingsIndex = this.settingsView.entries();
    return this.settingsIndex || [];
  }

  renderSettingsHits(query) {
    const hits = searchSettings(this.settingsEntries(), query);
    this.settingsHits = hits;
    if (!hits.length) {
      // It may have been an item they meant.
      mount(this.settingsNav, h("div", { class: "settings-none", role: "status" }, emptyNote("search", t("vault.nothing_found", { query }), t("settings.search_none"),
        h("button", { class: "btn small", type: "button", text: t("settings.search_items"), on: { click: () => this.searchItemsFor(query) } }))));
      return;
    }
    const at = hits.findIndex((hit) => hit.id === this.settingsHit);
    mount(this.settingsNav, h("ul", { class: "settings-nav-list", "aria-label": t("settings.search_results") }, hits.map((hit, i) =>
      h("li", {}, h("button", {
        class: `settings-nav-item settings-hit${i === at ? " current" : ""}`,
        type: "button",
        tabindex: i === Math.max(0, at) ? "0" : "-1",
        "aria-current": i === at ? "true" : null,
        dataset: { hit: hit.id },
        on: { click: () => this.openHit(hit) },
      }, h("span", { class: "hit-title", text: hit.title }), hit.place ? h("span", { class: "hit-place", text: hit.place }) : null)))));
  }

  /** A setting that was found: its section opens at the row. The search stays, for the next one. */
  openHit(hit) {
    this.settingsHit = hit.id;
    this.showSettings(hit.id === "teams" ? { section: "teams" } : { section: hit.section, row: hit.id });
    if (this.mode === "settings") this.paintSettingsNav();
  }

  /** Leaves Settings and looks for `query` in the items. */
  searchItemsFor(query) {
    this.leave(() => {
      this.showEmpty();
      this.clearFilters();
      this.search.value = query;
      this.search.focus();
      this.reload();
    });
  }

  settingsSearchKeys(e) {
    if (e.isComposing) return;
    const query = this.search.value.trim();
    if (e.key === "Escape" && this.search.value) {
      e.preventDefault();
      this.search.value = "";
      this.paintSettingsNav();
    } else if (e.key === "Enter" && query) {
      e.preventDefault();
      if ((this.settingsHits || []).length) this.openHit(this.settingsHits[0]);
    } else if (e.key === "ArrowDown") {
      const first = this.settingsNav.querySelector(".settings-nav-item[tabindex='0']") || this.settingsNav.querySelector(".settings-nav-item");
      if (!first) return;
      e.preventDefault();
      first.focus();
    }
  }

  /** A Team's page lists its sections in the sidebar, as Settings does; `sections` null: the item list, or Settings, again. */
  teamSections(sections, current, name) {
    if (this.mode !== "teams") return;
    if (!sections && this.fromSettings) {
      this.settingsNav.setAttribute("aria-label", t("settings.sections"));
      this.renderSettingsNav(this.fromSettings.sections, "teams");
      return;
    }
    this.app.classList.toggle("settings-open", !!sections);
    this.settingsNav.hidden = !sections;
    if (!sections) {
      this.navSections = null;
      return;
    }
    this.settingsNav.setAttribute("aria-label", name);
    this.navSections = { sections, current, own: true };
    this.paintSettingsNav();
  }

  settingsNavKeys(e) {
    const buttons = [...this.settingsNav.querySelectorAll(".settings-nav-item")];
    const i = buttons.indexOf(document.activeElement);
    if (i < 0) return;
    const to = { ArrowDown: i + 1, ArrowUp: i - 1, Home: 0, End: buttons.length - 1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    // Up from the first hit: back to the box it was typed in.
    if (to < 0 && this.searchesSettings && this.search.value.trim()) {
      this.search.focus();
      return;
    }
    const next = buttons[(to + buttons.length) % buttons.length];
    for (const b of buttons) b.tabIndex = b === next ? 0 : -1;
    next.focus();
  }

  showTrash() {
    if (this.locked) {
      this.withUnlock(() => this.showTrash());
      return;
    }
    this.leave(() => this.openTrash());
  }

  openTrash() {
    this.leavePane();
    this.mode = "trash";
    this.trashView = new TrashView(this.pane, {
      onClose: () => { this.trashView = null; this.closePage(); },
      onChanged: () => this.reload(),
      onError: (e, retry) => this.failed(e, retry),
    });
  }

  showHealth() {
    if (this.locked) {
      this.withUnlock(() => this.showHealth());
      return;
    }
    this.leave(() => this.openHealth());
  }

  openHealth() {
    this.leavePane();
    this.mode = "health";
    this.healthView = new HealthView(this.pane, {
      onClose: () => { this.healthView = null; this.closePage(); },
      // The form at its password; saved or not, the list of passwords to change comes back.
      onEdit: (id) => this.editById(id, { focus: "password", after: () => this.openHealth() }),
      onFindDuplicates: () => this.showImport({ duplicates: true }),
      onRead: () => this.loadFinds(),
      onError: (e, retry) => this.failed(e, retry),
    });
  }

  exportVault() {
    if (this.locked) {
      this.withUnlock(() => this.exportVault());
      return;
    }
    openExportDialog({ onError: (e, retry) => this.failed(e, retry) });
  }

  /** Password health, after something else changed the vault: a password changed in the browser leaves its list. */
  loadHealth() {
    if (this.healthView && !this.locked) this.healthView.load();
  }

  async editById(id, options = {}) {
    const { mode } = this;
    this.filter = "all";
    this.tagFilter = null;
    this.query = "";
    this.renderFilters();
    await this.reload();
    if (this.destroyed || this.mode !== mode) return;
    this.selectedId = id;
    this.renderList();
    this.edit({ id }, "login", options);
  }

  leavePane() {
    this.stopLive();
    this.editor = null;
    this.settingsView = null;
    this.current = null;
    this.selectedId = null;
    this.renderList();
  }

  showSettings(options = {}) {
    // The dot on the gear says an update is ready: that is what a click on it is for.
    if (!Object.keys(options).length && !this.gearBadge.hidden && this.mode !== "settings") options = { section: "help", row: "version" };
    if (this.locked) {
      this.withUnlock(() => this.showSettings(options));
      return;
    }
    // Teams and Family is a page of its own.
    if (options.section === "teams" && this.mode !== "settings") {
      this.showTeams();
      return;
    }
    // Already in Settings: go to the page or section asked for, keeping what was changed there.
    if (this.mode === "settings" && this.settingsView) {
      this.settingsView.go(options);
      return;
    }
    this.leave(() => this.openSettings(options));
  }

  openSettings(options) {
    this.stopLive();
    this.mode = "settings";
    this.editor = null;
    this.selectedId = null;
    this.renderList();
    this.settingsView = new SettingsView(this.pane, {
      leave: (go) => this.leave(go),
      onClose: () => this.leave(() => this.showEmpty()),
      onPage: () => this.paintRail(),
      hasTeams: () => !!(this.teams && this.teams.visible),
      onTeams: () => this.viaSettings(() => this.openTeams(), "teams"),
      onSynced: () => {
        this.reload();
        this.onLockChange();
      },
      onSwitchVault: (anchor) => this.openVaultMenu(anchor),
      onSections: (sections, current) => {
        // Settings that didn't load have none: the items stay beside the message.
        this.app.classList.toggle("settings-open", sections.length > 0);
        this.settingsNav.hidden = !sections.length;
        this.paintSearch(sections.length > 0);
        this.renderSettingsNav(sections, current);
      },
      vaultName: (id) => (((this.status && this.status.vaults) || []).find((v) => v.id === id) || {}).name || "",
      activeVault: () => this.activeVault(),
      onVaultChanged: () => this.onLockChange(),
      onRenamed: () => this.onLockChange(),
      onAccount: () => { this.loadTeams(); this.loadAccount(); this.reload({ quiet: true }); },
      onImport: () => this.viaSettings(() => this.showImport(), "import"),
      onExport: () => this.exportVault(),
      onGetStarted: () => {
        this.status = { ...this.status, get_started: true };
        this.showEmpty();
      },
    }, options);
    this.settingsView.filesWaiting(this.waiting);
    this.paintRail();
  }

  /** The files section dropped files can go to: that of the open item, on its page or in the editor. */
  dropSection() {
    const s = this.mode === "edit" ? this.editor && this.editor.files : this.mode === "detail" ? this.files : null;
    return s && !this.locked && s.canAdd ? s : null;
  }

  /** What the drop overlay says: `{ title, sub }`. */
  dropText() {
    const s = this.dropSection();
    return s
      ? { title: t("main.drop_attach_title"), sub: t("main.drop_attach_sub", { title: s.item.title || t("common.untitled") }) }
      : { title: t("main.drop_title"), sub: t("main.drop_sub") };
  }

  /** `files`: the names of the files dropped on the window; null for an export read from the screen, which is imported. */
  async importDropped(files = null) {
    if (files && !files.length) {
      toast(t("main.drop_folder"));
      return;
    }
    if (this.locked) return this.withUnlock(() => this.importDropped(files));
    const section = files && this.dropSection();
    if (section) {
      const choice = await askDropped(files, section.item.title || t("common.untitled"));
      if (!choice) return;
      if (choice === "attach") {
        if (this.dropSection() === section) section.add("attachment_add_dropped");
        return;
      }
    }
    if (files && files.length > 1) toast(t("main.drop_ignored", { files: files.slice(1).join(", ") }), "", 10000);
    this.showImport({ dropped: true });
  }

  /** Opens a page from its row in Settings: Settings stays around it, and Back returns to that row. */
  viaSettings(open, row) {
    this.leave(() => {
      const section = this.settingsView && this.settingsView.sectionKey;
      const { sections } = this.navSections || {};
      const query = this.searchesSettings ? this.search.value : "";
      this.settingsEntries();
      open();
      if (this.mode === "settings") return;
      this.fromSettings = { section, back: row, sections };
      this.paintChrome();
      this.search.value = query;
      this.renderSettingsNav(sections || [], row === "teams" ? "teams" : section);
    });
  }

  /** Back from a page: to the Settings section it was opened from, else to the vault. */
  closePage() {
    if (this.fromSettings) this.openSettings({ section: this.fromSettings.section, back: this.fromSettings.back });
    else this.showEmpty();
  }

  showImport(options = {}) {
    if (this.locked) {
      this.withUnlock(() => this.showImport(options));
      return;
    }
    this.leave(() => this.openImport(options));
  }

  openImport(options) {
    if (this.currentImport) this.currentImport.destroy({ cancel: false });
    this.currentImport = null;
    this.stopLive();
    this.mode = "import";
    this.editor = null;
    this.settingsView = null;
    this.selectedId = null;
    this.renderList();
    this.importView = new ImportView(this.pane, {
      // Imported: on to the items.
      onClose: (done) => {
        this.importView = null;
        if (done) this.showEmpty();
        else this.closePage();
      },
      onImported: () => this.reload(),
      vaultName: () => (this.status && this.status.active_vault_name) || "",
      onReviewMerges: (pairs, done) => this.reviewMerges(pairs, done),
    }, options);
  }

  pillClicked() {
    if (this.locked) {
      this.withUnlock(() => this.pillClicked());
      return;
    }
    if (this.signedOut) openSignInAgainDialog({ onDone: () => this.reload() });
    else if (this.signInNeeded) this.googleSignInAgain();
    else if (!(this.syncState || {}).last_error && Object.values(this.sharedSync()).some((l) => l.length)) this.showTeams("shared");
    else if (!(this.syncState || {}).last_error && waitingCount(this.waiting)) this.showSettings({ section: "vaults", row: "files_waiting" });
    else this.syncNow();
  }

  async googleSignInAgain() {
    const google = this.status && this.status.google_drive;
    try {
      const account = await googleSignIn({ email: google ? google.email : null });
      if (!account) return;
      this.syncStatus({ running: true });
      await invoke("google_drive_enable", { email: account.email });
      this.syncStatus({});
      toast(t("settings.google_signed_in_again"));
      this.reload();
    } catch (e) {
      toast(errorText(e), "error");
      this.syncStatus({ sign_in_needed: true });
    }
  }

  async syncNow() {
    if (this.locked) return this.withUnlock(() => this.syncNow());
    this.syncStatus({ running: true });
    try {
      const r = await invoke("sync_now");
      this.syncStatus({ last_sync_ms: Date.now() });
      const changes = r ? r.added + r.updated + r.deleted : 0;
      toast(changes ? t("settings.synced_toast", { added: formatNumber(r.added), updated: formatNumber(r.updated), deleted: formatNumber(r.deleted) }) : t("settings.up_to_date"));
      this.reload();
    } catch (e) {
      const text = errorText(e);
      // sync_now's error says whether this device is signed out (any language).
      this.syncStatus({ last_error: text, signed_out: !!(e && e.signed_out) });
      this.syncFailed(text);
    }
  }
}
