// Settings: one section at a time, listed in the window's sidebar while open (vault.js `hooks.onSections`). Which
// sections there are, what is in each and the search over them: settings-map.js. A row carries its id there as
// `data-row`; whoever sends the user here names the section and the row. Tools (Password health, generator, trash,
// duplicates) aren't settings: they are in the rail. Rows mirror Android's Rows.kt (lib.js settingsRow).
// Every change applies at once (`applyNow`), the vault's name when its field is left. Only what has to be complete
// before it can work, the WebDAV account and the developer extension IDs, has a Save button, right under its fields.

import { agoText, clearErrorOnEdit, confirmDialog, emptyNote, errorBanner, errorText, formatNumber, h, icon, iconButton, infoTip, invoke, isRed, keyLabel, mount, passwordField, reportable, says, sensybleCredit, settingsGroup, settingsRow, showError, t, tn, toast, withoutStop, withShortcut } from "../lib.js";
import { AiToolsPage } from "./aitools.js";
import { DeveloperPage } from "./developer.js";
import { GeneratorSettings } from "./aliases.js";
import { DevicesList } from "./devices.js";
import { openExtensionGuide } from "./extension.js";
import { googleSignIn, ZERO_KNOWLEDGE_NOTE } from "./google.js";
import { driveCleanupRows } from "./google-cleanup.js";
import { openDownloads, openTutorial, tutorials } from "./help.js";
import { openSupport, reportProblem } from "./support.js";
import { openCreateRecoveryDialog, recoveryRow } from "./recovery.js";
import { handlerRow } from "./otpauth-model.js";
import { openServerDialog } from "./server.js";
import { openChangeMasterPasswordDialog, openChangePasswordDialog, openSignInAgainDialog } from "./signin.js";
import { SecurityActivity, TwoFactorSettings } from "./twofactor.js";
import { availableLanguages, languagePreference } from "../i18n.js";
import { accountRow } from "./account.js";
import { openDeleteFromAccountDialog, removeVault, revealVault } from "./vault-actions.js";
import { AccountDevices } from "./account-devices.js";
import { deviceKeyRow, passwordSection, vaultKeyControls } from "./account-keys.js";
import { keepsAccountKey } from "./account-keys-model.js";
import { durationText } from "./teams-model.js";
import { autoLockAllowed, autoLockLabel, autoLockUpdate, autoLockValue, choicesWith, SETTINGS_CHOICES } from "./auto-lock-model.js";
import { openSetup } from "./setup.js";
import { hidden, platformReady } from "../platform.js";
import { SECTIONS, sectionOfRow, wordsOfRow } from "./settings-map.js";
import { actionInfo, actionLabel, canReset, recordKey, shortcutProblem } from "./shortcuts-model.js";

// Windows Hello policy (Settings → Security); values as `hello/policy.rs` stores them.
const HELLO_INTERVALS = [
  ["never", t("settings.hello_never")],
  ["1d", t("settings.hello_every_day")],
  ["7d", tn("settings.hello_every_days", 7)],
  ["14d", tn("settings.hello_every_days", 14)],
  ["30d", tn("settings.hello_every_days", 30)],
  ["restart", t("settings.hello_after_start")],
];
const HELLO_GRACE = [
  [0, t("settings.grace_every_time")],
  [1, tn("settings.grace_minutes", 1)],
  [5, tn("settings.grace_minutes", 5)],
];
const MANAGED_UPDATE = t("updates.managed");
/** Session storage key: Settings was open when the language changed (main.js reopens it). */
export const REOPEN_SETTINGS = "pass.reopen-settings";

/** A text-only button at the end of a settings row (`iconName` is unused). */
function rowButton(iconName, label, onClick, cls = "") {
  return h("button", { class: `btn small ${cls}`.trim(), type: "button", on: { click: onClick } }, label);
}

/** A status line with a coloured dot (Filling → Windows passkeys). */
function statusChip(ok, label, title) {
  return h("span", { class: "status-chip", title: title || null }, h("span", { class: `status-dot ${ok ? "ok" : "bad"}` }), label);
}

/** A browser the extension helper is set up for, or not: not an error (the PC may not have that browser), so an empty ring. */
function browserChip(ok, label) {
  return h("span", { class: "status-chip" }, h("span", { class: `status-dot ${ok ? "ok" : "off"}` }), label,
    h("span", { class: "visually-hidden", text: ok ? `: ${t("settings.browser_ready")}` : `: ${t("settings.browser_not_ready")}` }));
}

const select = (id, options, value) => {
  const el = h("select", { class: "input", id }, options.map(([v, text]) => h("option", { value: String(v), text })));
  el.value = String(value);
  return el;
};

const bytes = (n) => (n >= 1048576
  ? t("common.size_mb", { size: formatNumber(n / 1048576, { minimumFractionDigits: 1, maximumFractionDigits: 1 }) })
  : t("common.size_kb", { size: formatNumber(Math.max(1, Math.round(n / 1024))) }));
const hostOf = (url) => { try { return new URL(url).host; } catch { return url; } };

/** The fields with a Save button of their own (this class's fields): kept when the page is drawn again before a save. */
const DAV_FIELDS = ["davUrl", "davUser", "davPass"];
const TYPED_FIELDS = [...DAV_FIELDS, "extIds"];

/** The section shown last, until the window reloads: Settings opens there again. */
let lastSection = null;

/** Where a link leads while its own row has nothing to say: with no sync yet, to what sets one up. */
const STAND_INS = {
  sync_status: ["drive_backup", "server_sync", "sync_missing"],
  files_waiting: ["sync_status"],
};

/** Gives `row` its id on the map (settings-map.js): what a link and the search find it by. */
function named(id, row) {
  if (row) row.dataset.row = id;
  return row;
}

export class SettingsView {
  /**
   * `options.section`: the section to show (left out: the one shown last, else Account); `options.page`: a page in it;
   * `options.row`: the row to scroll to and point out; `options.back`: the row whose page was just left (it gets the focus).
   */
  constructor(pane, hooks, options = {}) {
    this.pane = pane;
    this.hooks = hooks;
    this.update = null;
    this.page = options.page || "main";
    this.section = options.section || sectionOfRow(options.row) || null;
    this.row = options.row || null;
    this.backTo = options.back || null;
    this.load();
  }

  /** Settings is open already: shows the page, section or row asked for. Edits stay. */
  go({ page = null, section = null, row = null } = {}) {
    if (!this.pages) {
      // Still loading: the first drawing opens it.
      this.page = page || "main";
      this.section = section || sectionOfRow(row);
      this.row = row;
      return;
    }
    if (page) this.showPage(page);
    else if (section || row) this.showSection(section || sectionOfRow(row));
    else if (this.page === "main" && this.sectionKey === "help") this.showSection(lastSection || "account");
    else this.showPage("main");
    if (row) this.pointOut(row);
  }

  async load() {
    const seq = this.loadSeq = (this.loadSeq || 0) + 1;
    let loaded;
    try {
      // An older backend has no policy; the platform decides what this OS leaves out (linux-hidden.js).
      loaded = await Promise.all([
        invoke("get_settings"),
        invoke("update_status").catch(() => null),
        invoke("policy_status").catch(() => null),
        platformReady(),
      ]);
    } catch (e) {
      if (this.destroyed || seq !== this.loadSeq) return;
      this.renderFailed(errorText(e));
      return;
    }
    // The user left Settings, or a newer load is on its way.
    if (this.destroyed || seq !== this.loadSeq) return;
    [this.s, this.update, this.policy, this.platform] = loaded;
    this.render();
  }

  /** Settings that couldn't be read: the page's title and Back, why, and Try again. */
  renderFailed(text) {
    const retry = h("button", { class: "btn primary", type: "button", on: { click: () => { retry.disabled = true; this.load(); } } }, icon("retry"), t("common.try_again"));
    mount(this.pane, h("div", { class: "pane-inner settings-view" },
      h("div", { class: "pane-header" },
        iconButton("back", withShortcut(t("common.back"), t("keys.esc")), () => this.hooks.onClose()),
        h("h2", { class: "grow", text: t("settings.title") })),
      h("div", { class: "card load-failed", role: "alert" },
        emptyNote("alert", t("settings.load_failed"), text),
        h("div", { class: "row" },
          // Settings that don't load are nobody's mistake: also a text nobody listed is ours.
          isRed(text) ? h("button", { class: "btn", type: "button", text: t("support.report"), on: { click: () => reportProblem(text) } }) : null,
          retry))));
    if (this.hooks.onSections) this.hooks.onSections([], null);
    retry.focus();
  }

  /** Draws the page from `this.s`; changes not saved yet are put back into the new fields. */
  render() {
    if (this.destroyed) return;
    const edits = this.unsavedEdits();
    this.touchedFields = new Set();
    this.message = h("div", { class: "col" });
    this.title = h("h2", { class: "grow ellipsis" });
    this.back = iconButton("back", withShortcut(t("common.back"), t("keys.esc")), () => this.goBack());
    // Rows that wait for the account's state and stand in other sections than Account.
    this.deviceKeySlot = h("div", { class: "account-keys" });
    this.vaultKey = null;
    this.pages = {
      main: h("div", { class: "settings" },
        this.sectionOf("account", this.accountSection()),
        this.sectionOf("vaults", this.vaultSection(), this.syncSection(), this.importSection(), this.vaultListSection()),
        this.sectionOf("security", this.unlockSection(), this.lockingSection(), this.beforeFillingSection(), this.breachWatchGroup()),
        this.sectionOf("filling", this.fillingSection()),
        this.sectionOf("app", this.appSection(), this.shortcutsSection()),
        this.sectionOf("server", this.serverSection()),
        this.sectionOf("developers", this.developersSection()),
        this.sectionOf("help", this.startSection(), this.guidesSection(), this.supportSection(), this.aboutSection(),
          h("div", { class: "set-credit" }, sensybleCredit()))),
      devices: h("div", { class: "settings" }, this.accountDevicesPage()),
      "server-devices": h("div", { class: "settings" }, this.serverDevicesPage()),
      activity: h("div", { class: "settings" }, this.activityPage()),
      generator: h("div", { class: "settings" }, this.generatorPage()),
      ssh: h("div", { class: "settings" }, (this.ssh = new DeveloperPage("ssh")).el),
      cli: h("div", { class: "settings" }, (this.cli = new DeveloperPage("cli")).el),
      ai: h("div", { class: "settings" }, (this.aiTools = new AiToolsPage()).el),
    };
    this.pages.main.addEventListener("input", (e) => {
      if (TYPED_FIELDS.some((name) => this[name] === e.target)) this.touchedFields.add(e.target);
    });
    const inner = h("div", { class: "pane-inner settings-view" },
      h("div", { class: "pane-header" }, this.back, this.title),
      this.message,
      Object.values(this.pages));
    inner.addEventListener("keydown", (e) => {
      if (e.key !== "Escape" || e.defaultPrevented || document.querySelector(".modal-backdrop, .menu")) return;
      e.preventDefault();
      this.goBack();
    });
    mount(this.pane, inner);
    this.renderUpdate();
    const drawn = new Set([...this.pages.main.children].map((el) => el.dataset.section));
    const teams = !!(this.hooks.hasTeams && this.hooks.hasTeams());
    this.sections = SECTIONS.filter(([key]) => (key === "teams" ? teams : drawn.has(key))).map(([key, name]) => ({ key, label: key === "server" && this.inAccount() ? t("settings.section_account_security") : name.includes(".") ? t(name) : name }));
    // Drawn again, it stays at the section it showed.
    this.showSection(this.section || this.sectionKey || lastSection, { quiet: true });
    // The pages were just made, so none is open yet: a page with content of its own loads it now.
    const page = this.pages[this.page] ? this.page : "main";
    this.page = null;
    this.showPage(page);
    const left = this.backTo && this.pages.main.querySelector(`[data-page="${this.backTo}"]`);
    this.backTo = null;
    if (left) left.focus();
    const row = this.row;
    this.row = null;
    if (row) this.pointOut(row);
    this.restoreEdits(edits);
  }

  /** From a page to the main one, from there out of Settings. */
  goBack() {
    if (this.page !== "main") this.showPage("main");
    else this.hooks.onClose();
  }

  /** Whether a page holds something typed and not saved. Asked before Settings is left, so a new vault name goes out now. */
  unsaved() {
    if (this.commitName) this.commitName();
    return !!(this.touchedFields && this.touchedFields.size) || !!(this.generator && this.generator.typed());
  }

  /** The fields typed in and not saved: `[name, value]`, the name as in this class. */
  unsavedEdits() {
    if (!this.touchedFields) return [];
    return TYPED_FIELDS
      .filter((name) => this[name] && this.touchedFields.has(this[name]))
      .map((name) => [name, this[name].value]);
  }

  restoreEdits(edits) {
    for (const [name, value] of edits) {
      const field = this[name];
      if (!field) continue;
      field.value = value;
      field.dispatchEvent(new Event("input", { bubbles: true }));
      if (DAV_FIELDS.includes(name)) this.davPanel.hidden = false;
    }
  }

  /**
   * Saves one change now: `update` holds only its fields. One after another, because Rust writes each over the settings
   * the one before left. Not saved: `undo` puts the control back and a message says why. `redraw` names the control whose
   * rows show something new after the change (they are drawn again, the focus stays on it). Answers what Rust
   * answered, or null.
   */
  applyNow(update, { undo = null, redraw = null, onError = null } = {}) {
    const run = async () => {
      let result;
      try {
        result = (await invoke("set_settings", { update })) || {};
      } catch (e) {
        if (undo) undo();
        if (onError) onError(e);
        else toast(errorText(e), "error");
        return null;
      }
      toast(t("common.saved"), "", 0, { group: "saved" });
      const notes = result.notes || [];
      // A new vault location or sync account locks the vault, which swaps this view for the unlock screen.
      if (result.locked || this.destroyed) {
        for (const n of notes) toast(n, "", 9000);
        return result;
      }
      const s = await invoke("get_settings").catch(() => null);
      if (s) this.s = s;
      if (redraw && !this.destroyed) this.redraw(redraw);
      if (notes.length) {
        mount(this.message, notes.map((n) => h("div", { class: "banner", role: "status", text: n })));
        this.message.scrollIntoView({ block: "nearest" });
      }
      return result;
    };
    this.applying = (this.applying || Promise.resolve()).then(run);
    return this.applying;
  }

  /** Draws the page again where it stands; the focus goes back to field `name` when it was on the page. */
  redraw(name) {
    const { scrollTop } = this.pane;
    const focused = this.pane.contains(document.activeElement);
    this.render();
    this.pane.scrollTop = scrollTop;
    if (focused && this[name]) this[name].focus({ preventScroll: true });
  }

  /** A switch that applies at once: `update(on)` is what it saves, `after` runs when it was put back. */
  liveSwitch(box, update, { redraw = null, after = null } = {}) {
    box.addEventListener("change", () => {
      const on = box.checked;
      this.applyNow(update(on), { redraw, undo: () => { box.checked = !on; if (after) after(); } });
    });
  }

  /** The same for a choice from a list. */
  liveSelect(el, update, { after = null } = {}) {
    let saved = el.value;
    el.addEventListener("change", () => {
      const before = saved;
      saved = el.value;
      this.applyNow(update(el.value), { undo: () => { saved = el.value = before; if (after) after(); } });
    });
  }

  /** The Save row under fields that go out together: `names` are this class's fields, `update()` what they say. */
  saveRow(names, update) {
    const error = h("div", { class: "error-text", role: "alert" });
    const save = h("button", { class: "btn small primary", type: "submit", text: t("common.save") });
    const form = (...children) => {
      const el = h("form", { class: "col", novalidate: true, on: { submit: async (e) => {
        e.preventDefault();
        if (save.disabled) return;
        save.disabled = true;
        error.textContent = "";
        const sent = names.map((name) => [this[name], this[name].value]);
        // The rows are drawn again: what is typed while this saves stays unsaved.
        for (const [field] of sent) this.touchedFields.delete(field);
        const result = await this.applyNow(update(), { onError: (err) => {
          for (const [field] of sent) this.touchedFields.add(field);
          showError(error, err);
        } });
        save.disabled = false;
        if (!result || result.locked || this.destroyed) return;
        if (!sent.some(([field]) => this.touchedFields.has(field))) this.redraw(names[0]);
      } } }, ...children, h("div", { class: "row" }, error, h("span", { class: "spacer" }), save));
      clearErrorOnEdit(el, error);
      return el;
    };
    return form;
  }

  /** The Passyble account, and for a signed-in one its password and devices (account-keys.js). */
  accountSection() {
    const rows = passwordSection({
      onChanged: () => this.load(),
      onStatus: (s, again) => this.accountKeys(s, again),
      onDevices: () => this.showPage("devices"),
    });
    return settingsGroup(null, [
      named("account", accountRow({
        onChanged: () => {
          rows.reload();
          if (this.hooks.onAccount) this.hooks.onAccount();
        },
        onSignedIn: () => {
          this.signedOutSeen = false;
          rows.reload({ offer: true });
        },
      })),
      rows,
    ]);
  }

  /** The account's state is known (or read again): its rows in Security and Vaults, and the Devices page. */
  accountKeys(s, again) {
    if (this.destroyed) return;
    mount(this.deviceKeySlot, keepsAccountKey(s) ? named("device_key", deviceKeyRow(s, again)) : null);
    this.vaultKey = s ? vaultKeyControls(s, again) : null;
    this.drawVaultPassword();
    if (this.accountDevices) this.accountDevices.account(s);
  }

  /** Shows one section (Account when there is no `key`) and tells the sidebar. */
  showSection(key, { quiet = false } = {}) {
    const sections = this.sections || [];
    if (key === "teams" && !quiet) {
      if (this.hooks.onTeams) this.hooks.onTeams();
      return;
    }
    const has = (k) => k !== "teams" && sections.some((s) => s.key === k);
    const current = has(key) ? key : sections.length ? sections[0].key : null;
    this.section = null;
    this.sectionKey = current;
    // Help has a button of its own in the rail: the gear goes on where the settings were.
    if (current !== "help") lastSection = current;
    for (const el of this.pages.main.children) el.hidden = el.dataset.section !== current;
    if (!quiet && this.page !== "main") this.showPage("main");
    else this.drawTitle();
    this.pane.scrollTop = 0;
    if (this.hooks.onPage) this.hooks.onPage(this.page);
    if (this.hooks.onSections) this.hooks.onSections(sections, current);
  }

  /** One section: its line under the page's title, then its groups. Null without any (no server, no section). */
  sectionOf(key, ...groups) {
    const shown = groups.filter(Boolean);
    if (!shown.length) return null;
    const sub = (SECTIONS.find(([k]) => k === key) || [])[2];
    return h("div", { class: "set-section", dataset: { section: key } }, sub ? h("p", { class: "set-intro", text: t(sub) }) : null, shown);
  }

  /** The page's title: the section on show, or the page opened from it. */
  drawTitle() {
    const own = { devices: "devices.title", "server-devices": "settings.devices", activity: "twofactor.activity", generator: "settings.generator", ssh: "developer.ssh_agent", cli: "developer.cli", ai: "aitools.title" }[this.page];
    const section = (this.sections || []).find((s) => s.key === this.sectionKey);
    this.title.textContent = own ? t(own) : section ? section.label : t("settings.title");
  }

  /**
   * Every row there is to find now, in the order of the page (settings-map.js `searchSettings`): what this system, vault
   * or build leaves out isn't among them.
   */
  entries() {
    if (!this.pages) return [];
    const labels = new Map((this.sections || []).map((s) => [s.key, s.label]));
    const out = [];
    for (const section of this.pages.main.children) {
      for (const row of section.querySelectorAll("[data-row]")) {
        if (row.closest("[hidden]") && row.closest("[hidden]") !== section) continue;
        const words = wordsOfRow(row.dataset.row);
        const title = row.querySelector(".set-title, .set-label > label, summary");
        if (!title) continue;
        out.push({
          id: row.dataset.row,
          section: section.dataset.section,
          place: labels.get(section.dataset.section) || "",
          title: title.textContent.trim(),
          value: row.valueEl ? row.valueEl.textContent : "",
          help: row.infoText || "",
          words: words ? t(words) : "",
        });
      }
    }
    if (labels.has("teams")) {
      out.push({ id: "teams", section: "teams", place: "", title: labels.get("teams"), value: "", help: "", words: t(wordsOfRow("teams")) });
    }
    return out;
  }

  /**
   * Scrolls to row `id`, puts the focus on it and marks it for a moment. A row that comes with an answer from Rust is
   * waited for, a few seconds at most.
   */
  pointOut(id, tries = 30) {
    clearTimeout(this.pointing);
    if (this.destroyed || !this.pages) return;
    const on = (name) => {
      const el = this.pages.main.querySelector(`[data-row="${name}"]`);
      return el && !el.closest("[hidden]") ? el : null;
    };
    const row = on(id) || (STAND_INS[id] || []).map(on).find(Boolean);
    if (!row) {
      if (tries > 0) this.pointing = setTimeout(() => this.pointOut(id, tries - 1), 100);
      return;
    }
    if (row.tagName === "DETAILS") row.open = true;
    row.scrollIntoView({ block: "center" });
    // The row, not its control: a key pressed right after shouldn't switch or delete anything.
    if (!row.hasAttribute("tabindex")) row.tabIndex = -1;
    row.focus({ preventScroll: true });
    for (const el of this.pane.querySelectorAll(".pointed-out")) el.classList.remove("pointed-out");
    row.classList.add("pointed-out");
    setTimeout(() => row.classList.remove("pointed-out"), 2200);
  }

  showPage(page) {
    if (!this.pages[page] || (page === "server-devices" && !this.devices) || (page === "activity" && !this.activity)) page = "main";
    const from = this.page;
    this.page = page;
    for (const [name, el] of Object.entries(this.pages)) el.hidden = name !== page;
this.drawTitle();
    if (page === "activity" && from !== "activity") this.activity.load();
    if (page === "generator" && from !== "generator") this.generator.load();
    if (page === "ai" && from !== "ai") this.aiTools.load();
    if (page === "ssh" && from !== "ssh") this.ssh.load();
    if (page === "cli" && from !== "cli") this.cli.load();
    if (page === "devices" && from !== "devices") this.accountDevices.load();
    // A page opened from elsewhere (the generator, a tutorial): Back goes to its row, in its section.
    const opener = page === "main" ? null : this.pages.main.querySelector(`[data-page="${page}"]`);
    const owner = opener && opener.closest("[data-section]");
    if (owner && owner.dataset.section !== this.sectionKey) this.showSection(owner.dataset.section, { quiet: true });
    if (this.hooks.onPage) this.hooks.onPage(page);
    if (this.hooks.onSections && this.sections) this.hooks.onSections(this.sections, this.sectionKey);
    this.pane.scrollTop = 0;
    if (page !== "main") this.back.focus();
    else if (from && from !== "main") {
      const row = this.pane.querySelector(`[data-page="${from}"]`);
      if (row) row.focus();
    }
  }

  vaultSection() {
    const s = this.s;
    const ps = s.pass_server;
    this.vaultName = h("input", { class: "input", id: "s-vname", value: s.vault_name, maxlength: "80", spellcheck: "false", autocomplete: "off" });
    this.commitName = () => {
      const name = this.vaultName.value.trim();
      if (!name) this.vaultName.value = this.namedAs;
      if (!name || name === this.namedAs) return;
      const before = this.namedAs;
      this.namedAs = name;
      this.applyNow({ vault_name: name }, { undo: () => { this.namedAs = this.vaultName.value = before; } }).then((r) => {
        if (!r || r.locked) return;
        this.vaultHead.querySelector(".set-head > span").textContent = name;
        if (this.hooks.onRenamed) this.hooks.onRenamed();
      });
    };
    this.namedAs = s.vault_name;
    this.vaultName.addEventListener("change", () => this.commitName());
    this.vaultName.addEventListener("keydown", (e) => {
      if (e.isComposing) return;
      if (e.key === "Enter") this.commitName();
      // Esc takes back what was typed; with nothing typed it goes on to the page (Back).
      if (e.key !== "Escape" || this.vaultName.value === this.namedAs) return;
      e.preventDefault();
      this.vaultName.value = this.namedAs;
    });
    // Both lock the vault, so they ask first and say where it goes.
    const pick = (cmd, title, text, confirm) => async () => {
      const path = await invoke(cmd).catch(() => null);
      if (!path || this.destroyed) return;
      const ok = await confirmDialog({ title: t(title), text: t(text, { path }), confirm: t(confirm), iconName: "folder", safe: true });
      if (ok && !this.destroyed) this.applyNow({ vault_path: path }, { redraw: "vaultName" });
    };
    const vault = this.hooks.activeVault ? this.hooks.activeVault() : null;
    const fileRow = settingsRow("folder", t("settings.file"), {
      value: s.vault_path,
      cls: "set-path",
      info: `${t("settings.file_info")}

${t("settings.vault_file_info")}`,
      control: [
        rowButton("folder", t("settings.move"), pick("pick_vault_save", "settings.file_move_title", "settings.file_move_text", "settings.move")), rowButton("search", t("settings.locate"), pick("pick_vault_file", "settings.file_use_title", "settings.file_use_text", "settings.file_use"))],
    });
    fileRow.valueEl.classList.add("selectable");
    // Size on disk and item count on a second line of the File row (count unknown while fully locked).
    const sizeText = s.vault_file_text ? (s.vault_file_text.match(/\(([^()]+)\)\s*$/) || [null, s.vault_file_text])[1] : t("settings.not_found");
    fileRow.querySelector(".set-text").append(h("span", { class: "set-sub set-size" }, sizeText,
      vault ? [" · ", h("button", { class: "link", type: "button", text: t("vaults.show_in_folder"), on: { click: () => revealVault(vault) } })] : null));
    this.vaultPasswordSlot = h("div", { class: "account-keys" });
    this.drawVaultPassword();
    // The page is about one vault, named here: the open one.
    return this.vaultHead = settingsGroup(s.vault_name, [
      named("vault_name", settingsRow("edit", t("settings.name"), { id: "s-vname", control: this.vaultName })),
      named("vault_file", fileRow),
      this.vaultPasswordSlot,
      // Linked vaults have no recovery code of their own (Account has the account's).
      s.linked_account ? null : named("vault_recovery", recoveryRow(s.recovery_code, { vaultName: s.vault_name, onChanged: () => this.load() })),
    ]);
  }

  /**
   * What opens the vault: its own master password, the Passyble password (a linked vault) or the Passyble Server
   * account's. The Passyble password's part (link, separate password, a Team's rule) comes with the account's state.
   */
  drawVaultPassword() {
    const s = this.s;
    const ps = s.pass_server;
    const key = this.vaultKey || {};
    const change = s.linked_account
      ? null
      : rowButton(null, t("settings.change"), () => (ps ? openChangePasswordDialog : openChangeMasterPasswordDialog)({ onDone: () => this.load() }));
    mount(this.vaultPasswordSlot, named("vault_password", settingsRow("lock", key.title || t("settings.vault_password"), {
      value: key.value || (s.linked_account ? t("account_keys.opens_with_password") : ps ? ps.host : t("settings.own_password")),
      valueClass: key.valueClass || "",
      info: s.linked_account
        ? t("account_keys.unlink_info")
        : [ps ? t("settings.change_password_server_info") : t("settings.change_password_info"), key.info].filter(Boolean).join("\n\n"),
      control: [change, key.button || null],
    })));
  }

  /** Which vault is open, and taking this one off the list or away for good (vault-actions.js). */
  vaultListSection() {
    const s = this.s;
    const vault = this.hooks.activeVault ? this.hooks.activeVault() : null;
    const changed = () => this.hooks.onVaultChanged && this.hooks.onVaultChanged();
    return settingsGroup(t("settings.vault_list"), [
      named("switch_vault", settingsRow("swap", t("settings.switch_vault"), {
        value: s.vault_count > 1 ? tn("vaults.count", s.vault_count) : null,
        info: t("settings.switch_vault_info"),
        control: h("button", {
          class: "btn small", type: "button", title: t("settings.switch_vault_title"),
          on: { click: (e) => this.hooks.onSwitchVault && this.hooks.onSwitchVault(e.currentTarget) },
        }, t("settings.switch")),
      })),
      vault
        ? named("remove_here", settingsRow("close", t("vaults.remove_here"), {
            value: t("settings.remove_here_value"),
            info: t("settings.remove_here_info"),
            control: rowButton(null, t("settings.vault_remove"), () => removeVault(vault, changed)),
          }))
        : null,
      vault && vault.account_deletable
        ? named("delete_vault", settingsRow("trash", t("vaults.delete_account"), {
            value: t("settings.delete_account_value"),
            info: t("settings.delete_account_info"),
            control: rowButton(null, t("settings.vault_delete"), () => openDeleteFromAccountDialog({ vault, onDeleted: changed }), "danger"),
          }))
        : null,
    ]);
  }

  /** Marks a chevron row with the page it opens (focus returns to it on Back). */
  pageRow(row, page) {
    row.dataset.page = page;
    return row;
  }

  unlockSection() {
    const s = this.s;
    const hp = s.hello_policy || {};
    const hs = s.hello_status || {};
    this.hello = h("input", { type: "checkbox", checked: s.windows_hello, disabled: !s.hello_available && !s.windows_hello });
    this.helloInterval = select("s-hello-pw", HELLO_INTERVALS, hp.password_interval || "30d");
    this.helloEachFill = h("input", { type: "checkbox", checked: !!hp.verify_each_fill });
    const grace = hp.fill_grace_minutes ?? 1;
    const graceChoices = HELLO_GRACE.some(([m]) => m === grace) ? HELLO_GRACE : [...HELLO_GRACE, [grace, tn("settings.grace_minutes", grace)]];
    this.helloGrace = select("s-hello-grace", graceChoices, grace);

    const helloState = !s.hello_available && !s.windows_hello
      ? { text: t("settings.hello_not_set_up"), tip: t("settings.hello_not_set_up_tip") }
      : !s.windows_hello
        ? { text: t("settings.hello_off") }
        : !hs.enrolled
          ? { text: t("settings.hello_pending") }
          : hs.bound
            ? { cls: "ok", text: t("settings.hello_bound"), tip: t("settings.hello_bound_tip") }
            : { cls: "warn", text: t("settings.hello_dpapi"), tip: hs.note || t("settings.hello_dpapi_tip") };
    this.helloState = helloState;
    this.helloInfo = [
      t("settings.hello_info"),
      helloState.tip,
    ].filter(Boolean).join("\n\n");

    this.keepList = h("input", { type: "checkbox", checked: s.keep_list_when_locked !== false });
    const lockValue = autoLockValue(s);
    this.autoLock = select("s-lock", choicesWith(SETTINGS_CHOICES, lockValue).map((v) => [v, autoLockLabel(v)]), lockValue);
    // A policy may cap auto-lock: longer choices are disabled, with the reason.
    const lockMax = this.policy ? this.policy.auto_lock_max_minutes ?? (this.policy.effective && this.policy.effective.max_auto_lock_minutes) : null;
    let lockLimited = false;
    for (const option of this.autoLock.options) {
      if (autoLockAllowed(option.value, lockMax)) continue;
      option.disabled = true;
      option.textContent = t("policy.auto_lock_above", { time: option.textContent });
      lockLimited = true;
    }

    this.lockRow = named("auto_lock", settingsRow("timer", t("settings.auto_lock"), {
      id: "s-lock",
      control: this.autoLock,
      info: lockLimited ? `${t("settings.auto_lock_info")}

${t("policy.auto_lock_limit_info")}` : t("settings.auto_lock_info"),
    }));
    const lockNote = () => {
      const text = lockLimited
        ? t("policy.auto_lock_limit", { time: durationText(lockMax) })
        : this.autoLock.value === "restart" ? t("settings.auto_lock_restart_note") : "";
      this.lockRow.valueEl.textContent = text;
      this.lockRow.valueEl.title = text;
    };
    lockNote();
    this.autoLock.addEventListener("change", lockNote);

    const intervalRow = named("ask_master", settingsRow("key", t("settings.ask_master"), {
      id: "s-hello-pw", control: this.helloInterval,
      info: t("settings.ask_master_info"),
    }));
    this.eachFillRow = named("confirm_each_fill", settingsRow("shield", t("settings.confirm_each_fill"), {
      control: this.helloEachFill,
      info: t("settings.confirm_each_fill_info"),
    }));
    this.graceRow = named("after_confirming", settingsRow("timer", t("settings.after_confirming"), { id: "s-hello-grace", control: this.helloGrace, info: t("settings.after_confirming_info") }));
    this.helloLink = h("button", {
      class: "btn small", type: "button", hidden: true, text: t("settings.turn_on_hello"),
      on: { click: (e) => { e.preventDefault(); this.pointOut("hello"); } },
    });
    this.eachFillRow.controlEl.prepend(this.helloLink);
    const sync = () => {
      const on = this.hello.checked;
      intervalRow.hidden = !on;
      this.helloEachFill.disabled = !on;
      this.helloGrace.disabled = !on || !this.helloEachFill.checked;
      this.graceRow.hidden = !this.helloEachFill.checked;
      this.eachFillRow.valueEl.textContent = on ? t("settings.asks_hello") : t("settings.needs_hello");
      // Windows Hello off: "Set up Windows Hello" in place of the switch, which shows once it is on.
      this.helloLink.hidden = on || this.hello.disabled;
      this.eachFillRow.classList.toggle("set-row-off", !on);
    };
    sync();
    this.hello.addEventListener("change", sync);
    this.helloEachFill.addEventListener("change", sync);
    this.liveSelect(this.autoLock, autoLockUpdate, { after: lockNote });
    this.liveSwitch(this.keepList, (on) => ({ keep_list_when_locked: on }));
    // Turning it on asks Windows Hello; its row then says how the vault is protected.
    this.liveSwitch(this.hello, (on) => ({ windows_hello: on }), { redraw: "hello", after: sync });
    const policy = () => ({
      hello_policy: {
        password_interval: this.helloInterval.value,
        verify_each_fill: this.helloEachFill.checked,
        fill_grace_minutes: Number(this.helloGrace.value),
      },
    });
    this.liveSelect(this.helloInterval, policy);
    this.liveSelect(this.helloGrace, policy);
    this.liveSwitch(this.helloEachFill, policy, { after: sync });

    // Linux has no Windows Hello (linux-hidden.js): those rows are left out, values saved unchanged.
    return settingsGroup(t("settings.unlock"), [
      hidden("settings.windows_hello") ? null : named("hello", settingsRow("hello", t("settings.windows_hello"), { control: this.hello, value: this.helloState.text, valueClass: this.helloState.cls || "", info: this.helloInfo })),
      this.deviceKeySlot,
      hidden("settings.ask_master") ? null : intervalRow,
    ]);
  }

  lockingSection() {
    return settingsGroup(t("settings.locking"), [
      this.lockRow,
      named("keep_list", settingsRow("lock", t("settings.keep_list"), {
        control: this.keepList,
        value: t("settings.keep_list_value"),
        info: t("settings.keep_list_info"),
      })),
    ]);
  }

  beforeFillingSection() {
    if (hidden("settings.confirm_each_fill")) return null;
    return settingsGroup(t("settings.before_filling"), [this.eachFillRow, this.graceRow], { sub: t("settings.before_filling_sub") });
  }

  /** Automatic breach checks (off by default), as in Password health. */
  breachWatchGroup() {
    const box = h("input", { type: "checkbox", disabled: true });
    const row = named("breach_watch", settingsRow("shield", t("breach_watch.switch"), { control: box, value: t("breach_watch.text"), info: t("breach_watch.info") }));
    box.addEventListener("change", async () => {
      const enabled = box.checked;
      box.disabled = true;
      try {
        const r = await invoke("breach_watch_set", { enabled });
        box.checked = !!(r && r.enabled);
        toast(box.checked ? t("breach_watch.turned_on") : t("breach_watch.turned_off"));
      } catch (err) {
        box.checked = !enabled;
        toast(errorText(err), "error");
      } finally {
        box.disabled = false;
      }
    });
    invoke("breach_watch_status")
      .then((r) => { box.checked = !!(r && r.enabled); box.disabled = false; })
      .catch((err) => { row.valueEl.textContent = errorText(err); });
    return settingsGroup(t("breach_watch.group"), [row]);
  }

  fillingSection() {
    const s = this.s;
    const nh = s.native_host || {};

    // Windows passkeys: three steps. 1. turning it on registers Passyble's Windows package
    // (Developer mode or a signed build), 2. a restart gives Passyble the package identity and
    // registers the plugin, 3. the user switches Passyble on in Windows' passkey settings.
    const pp = s.passkey_provider_status || {};
    // Debug builds, or extension IDs added by hand (commands.rs `developer_options`): the helper
    // paths, the Developer mode route for Windows passkeys and the extra extension IDs.
    const dev = !!s.developer_options;
    const ppPackaged = pp.packaged || pp.package_registered;
    const ppUsable = pp.supported && (ppPackaged || pp.can_register);
    this.passkeyProvider = h("input", { type: "checkbox", checked: s.passkey_provider, disabled: !s.passkey_provider && !ppUsable });
    this.liveSwitch(this.passkeyProvider, (on) => ({ passkey_provider: on }), { redraw: "passkeyProvider" });
    const openPage = (page) => invoke("passkey_provider_open", { page }).catch((err) => toast(errorText(err), "error"));
    const ppValue = !pp.supported
      ? t("settings.pp_needs_win11")
      : s.passkey_provider
        ? h("span", { class: "status-chips" },
            statusChip(ppPackaged, t("settings.pp_package")),
            statusChip(pp.registered, t("settings.pp_plugin")),
            statusChip(pp.enabled_in_windows, t("settings.pp_on_in_windows"), t("settings.pp_windows_path")),
            pp.synced_passkeys != null ? h("span", { text: tn("settings.pp_listed", pp.synced_passkeys) }) : null)
        : !ppUsable
          ? (pp.package_files === false ? t("settings.pp_files_missing") : t("settings.pp_needs_dev_mode"))
          : t("settings.pp_value");
    const ppTip = !pp.supported
      ? t("settings.pp_tip_unsupported")
      : t("settings.pp_tip");
    let ppStep = null;
    if (pp.supported && s.passkey_provider && pp.restart_needed) {
      ppStep = settingsRow("retry", t("settings.pp_restart_title"), {
        value: t("settings.pp_restart_value"),
        control: rowButton("retry", t("settings.restart"), () => invoke("restart_app").catch((err) => toast(errorText(err), "error")), "tonal"),
      });
    } else if (pp.supported && s.passkey_provider && pp.registered && !pp.enabled_in_windows) {
      ppStep = settingsRow("external", t("settings.pp_switch_on"), {
        value: t("settings.pp_switch_on_value"),
        control: rowButton("external", t("common.open"), () => openPage("passkeys")),
      });
    } else if (dev && pp.supported && !s.passkey_provider && !ppUsable && pp.package_files !== false) {
      ppStep = settingsRow("external", t("settings.pp_dev_mode"), {
        value: t("settings.pp_dev_mode_value"),
        control: rowButton("external", t("common.open"), () => openPage("developers")),
      });
    }

    const banner = (text) => (text ? errorBanner(text) : null);
    this.autoTypeSlot = h("div", { class: "account-keys" });
    return settingsGroup(null, [
      named("extension", nh.supported === false
        ? settingsRow("globe", t("settings.extension"), { value: nh.error || t("settings.extension_unsupported") })
        : settingsRow("globe", t("settings.extension"), {
            value: nh.host_exists
              ? h("span", { class: "status-chips" }, browserChip(nh.chrome, "Chrome"), browserChip(nh.edge, "Edge"), browserChip(nh.brave, "Brave"), browserChip(nh.opera || nh.opera_gx, "Opera"), browserChip(nh.firefox, "Firefox"))
              : t("settings.helper_missing"),
            valueClass: nh.host_exists ? "" : "warn",
            control: rowButton("play", t("extsetup.set_up"), () => openExtensionGuide()),
            info: [
              t("settings.extension_info"),
              nh.host_exists ? null : t("settings.helper_missing_info"),
              dev && nh.host_path ? t("settings.helper_path", { path: nh.host_path }) : null,
              dev && nh.manifest_path ? t("settings.manifest_path", { path: nh.manifest_path }) : null,
            ].filter(Boolean).join(" "),
          })),
      banner(nh.error),
      banner(s.ipc_error),
      // Linux has no passkey provider or auto-type, macOS no passkey provider (linux-hidden.js): rows left out, values saved unchanged.
      ...(hidden("settings.windows_passkeys") ? [] : [
        named("windows_passkeys", settingsRow("passkey", t("settings.windows_passkeys"), { control: this.passkeyProvider, value: ppValue, info: ppTip })),
        named("passkeys_next", ppStep),
        banner(pp.error || (s.passkey_provider || ppUsable || !dev ? null : pp.package_error)),
      ]),
      this.autoTypeSlot,
      this.generatorRow = named("aliases", this.pageRow(settingsRow("user", t("settings.generator"), {
        value: t("settings.generator_value"),
        info: t("settings.generator_info"),
        onClick: () => this.showPage("generator"),
      }), "generator")),
      named("otpauth", this.otpauthHandlerRow()),
    ]);
  }

  developersSection() {
    const s = this.s;
    this.extIds = h("textarea", { class: "input mono", id: "s-ext", rows: "2", spellcheck: "false", placeholder: "abcdefghijklmnopabcdefghijklmnop" });
    this.extIds.value = (s.extra_extension_ids || []).join("\n");
    return settingsGroup(null, [
      named("ssh", this.pageRow(settingsRow("key", t("developer.ssh_agent"), {
        value: t("developer.ssh_row_value"),
        info: t("developer.ssh_agent_info"),
        onClick: () => this.showPage("ssh"),
      }), "ssh")),
      named("cli", this.pageRow(settingsRow("terminal", t("developer.cli"), {
        value: t("developer.cli_row_value"),
        info: t("developer.cli_info"),
        onClick: () => this.showPage("cli"),
      }), "cli")),
      named("ai", this.pageRow(settingsRow("shield", t("aitools.title"), {
        value: t("settings.ai_tools_value"),
        info: t("aitools.how_it_works"),
        onClick: () => this.showPage("ai"),
      }), "ai")),
      s.developer_options
        ? named("extension_ids", h("details", { class: "more" },
            h("summary", {}, t("settings.developer"), icon("chevronDown")),
            this.saveRow(["extIds"], () => ({ extra_extension_ids: this.extIds.value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean) }))(
              h("div", { class: "field" }, h("label", { for: "s-ext", text: t("settings.extension_ids") }), this.extIds))))
        : null,
    ]);
  }

  shortcutsSection() {
    const group = settingsGroup(t("settings.shortcuts"), [h("div", { class: "set-wait" })], { sub: t("settings.shortcuts_sub") });
    this.shortcutsCard = group.querySelector(".set-card");
    this.loadShortcuts();
    return group;
  }

  async loadShortcuts(state) {
    try {
      this.shortcuts = state || (await invoke("shortcuts_state"));
    } catch (e) {
      mount(this.shortcutsCard, errorBanner(e));
      return;
    }
    const actions = this.shortcuts.actions || [];
    const autoType = actions.find((a) => a.id === "auto_type");
    this.hotkeyValue = autoType ? autoType.keys || "" : this.s.hotkey;
    // Linux has no auto-type (linux-hidden.js); reading the screen is Windows only for now.
    const shown = actions.filter((a) => a.supported !== false && !(a.id === "auto_type" && hidden("settings.hotkey")));
    // Auto-type fills: its keys are with the other ways to fill.
    mount(this.autoTypeSlot, shown.filter((a) => a.id === "auto_type").map((a) => named(a.id, this.shortcutRow(a))));
    mount(this.shortcutsCard, shown.filter((a) => a.id !== "auto_type").map((a) => named(a.id, this.shortcutRow(a))));
  }

  shortcutRow(action) {
    const icons = { quick_access: "search", scan_qr: "qr", auto_type: "keyboard", show_app: "monitor", lock: "lock", sync_now: "sync", generate_password: "dice", new_note: "note" };
    const label = actionLabel(action.id);
    const shownKeys = () => (action.keys ? keyLabel(action.keys) : "");
    const input = h("input", {
      class: "input hotkey-input",
      readonly: true,
      value: shownKeys(),
      placeholder: t("shortcuts.none"),
      title: t("settings.hotkey_title"),
      "aria-label": t("shortcuts.record_for", { action: label }),
    });
    const normal = action.default ? t("shortcuts.default", { keys: keyLabel(action.default) }) : t("shortcuts.no_default");
    const clear = h("button", { class: "btn small", type: "button", text: t("shortcuts.clear"), hidden: !action.keys, on: { click: () => this.changeShortcut({ action: action.id, clear: true }, problem) } });
    const reset = h("button", { class: "btn small", type: "button", text: t("shortcuts.reset"), title: normal, hidden: !canReset(action), on: { click: () => this.changeShortcut({ action: action.id, reset: true }, problem) } });
    const row = settingsRow(icons[action.id] || "keyboard", label, {
      value: action.error || normal,
      valueClass: action.error ? "warn" : "",
      info: actionInfo(action.id),
      control: h("span", { class: "shortcut-controls" }, input, clear, reset),
    });
    const problem = (text) => {
      row.valueEl.textContent = text;
      row.valueEl.className = "set-sub warn";
    };
    // While the recorder has the focus, Passyble lets go of its own shortcuts, so pressing one
    // reaches the recorder instead of running its action.
    input.addEventListener("focus", () => {
      input.classList.add("recording");
      input.placeholder = t("shortcuts.recording");
      invoke("shortcuts_recording", { on: true }).catch(() => {});
    });
    input.addEventListener("blur", () => {
      input.classList.remove("recording");
      input.placeholder = t("shortcuts.none");
      input.value = shownKeys();
      invoke("shortcuts_recording", { on: false }).catch(() => {});
    });
    input.addEventListener("keydown", (e) => {
      if (e.key === "Tab") return;
      e.preventDefault();
      if (e.key === "Escape" && !e.ctrlKey && !e.altKey && !e.metaKey) {
        input.blur();
        return;
      }
      const pressed = recordKey(e);
      if (pressed.pending || pressed.ignored) return;
      input.value = keyLabel(pressed.combo);
      const why = pressed.error || shortcutProblem(this.shortcuts.actions, action.id, pressed.combo);
      if (why) {
        problem(why);
        return;
      }
      input.blur();
      this.changeShortcut({ action: action.id, keys: pressed.combo }, problem);
    });
    return row;
  }

  async changeShortcut(change, problem) {
    try {
      const state = await invoke("set_shortcut", { change });
      toast(change.clear ? t("shortcuts.cleared") : t("shortcuts.saved"));
      await this.loadShortcuts(state);
    } catch (e) {
      problem(errorText(e));
    }
  }

  /**
   * Google Drive, or Passyble Server and WebDAV with "Back up to Google Drive" on top when this build has
   * Google sign-in (it replaces WebDAV for the vault; Passyble Server vaults don't offer it).
   */
  syncSection() {
    const s = this.s;
    const g = s.google_drive;
    const ps = s.pass_server;
    this.googleWait = h("div", { class: "set-wait" });
    // One row says how the sync stands, where to and how big the copy there is.
    this.syncRow = named("sync_status", settingsRow("sync", t("settings.not_synced_yet"), {
      info: g ? `${t("settings.google_info", { email: g.email })}\n\n${ZERO_KNOWLEDGE_NOTE}` : null,
    }));
    this.syncRow.hidden = !(g || ps || s.webdav_url);
    this.filesRow = named("files_waiting", h("div", { class: "files-waiting", role: "status" }));
    this.filesWaiting(this.waiting);
    this.syncStatus(s.sync || {});
    // Set below only where the WebDAV fields are shown.
    this.davUrl = this.davUser = this.davPass = null;

    if (!s.webdav_supported && !g) {
      return settingsGroup(t("settings.sync"), [
        named("sync_missing", settingsRow("cloudOff", t("settings.sync"), { value: t("common.not_in_this_version") })),
      ]);
    }

    const stop = () => named("stop_backup", settingsRow("cloudOff", t("settings.turn_off_backup"), { value: t("settings.turn_off_backup_value"), control: rowButton(null, t("twofactor.turn_off_ellipsis"), (e) => this.googleTurnOff(e.currentTarget)) }));
    // Backed up to Drive but this build has no Google sign-in: Turn off is the only action.
    if (g && !s.google_available) {
      this.syncRow.hidden = this.filesRow.hidden = true;
      return settingsGroup(t("settings.sync"), [
        named("sync_missing", settingsRow("cloudOff", "Google Drive", {
          value: t("common.not_in_this_version"),
          valueClass: "warn",
          info: t("settings.google_unavailable_info"),
        })),
        stop(),
      ]);
    }

    if (g) {
      return settingsGroup(t("settings.sync"), [
        this.syncRow,
        this.googleWait,
        this.filesRow,
        stop(),
        ...driveCleanupRows({ vaultName: s.vault_name, onRemoved: () => this.load(), onError: (text) => mount(this.message, errorBanner(text)) }),
      ]);
    }

    this.davUrl = h("input", { class: "input mono", id: "s-davurl", value: s.webdav_url, placeholder: "https://cloud.example.com/…/pass.vault", spellcheck: "false" });
    this.davUser = h("input", { class: "input", id: "s-davuser", value: s.webdav_username, autocomplete: "off" });
    const davPass = passwordField({ id: "s-davpass", autocomplete: "off", placeholder: s.webdav_has_password ? t("settings.saved_placeholder") : "" });
    this.davPass = davPass.input;
    // The three belong together and a new account locks the vault, so they are sent when complete.
    const davForm = this.saveRow(DAV_FIELDS, () => ({
      webdav_url: this.davUrl.value,
      webdav_username: this.davUser.value,
      webdav_password: this.davPass.value || null,
    }));
    const panel = this.davPanel = h("div", { class: "set-panel col", id: "s-davpanel" }, davForm(
      h("div", { class: "field" },
        h("span", { class: "set-label" }, h("label", { for: "s-davurl", text: t("onboarding.webdav_url") }), infoTip(t("settings.webdav_url_info"), t("onboarding.webdav_url"))),
        this.davUrl),
      h("div", { class: "two" },
        h("div", { class: "field" }, h("label", { for: "s-davuser", text: t("settings.webdav_user") }), this.davUser),
        h("div", { class: "field" },
          h("span", { class: "set-label" }, h("label", { for: "s-davpass", text: t("settings.app_password") }), infoTip(t("settings.app_password_info"), t("settings.app_password"))),
          davPass.el))));
    const davOn = !!s.webdav_url && !ps;
    panel.hidden = !davOn;
    const toggle = h("button", { class: "btn icon ghost small expand", type: "button", "aria-expanded": String(davOn), "aria-controls": "s-davpanel", title: t("settings.webdav_show") }, icon("chevronDown"));
    const davRow = named("webdav", settingsRow("cloud", "WebDAV", {
      value: davOn ? hostOf(s.webdav_url) : ps ? t("settings.webdav_used_by_server") : t("settings.webdav_caption"),
      info: t("settings.webdav_info"),
      control: toggle,
    }));
    davRow.classList.add("set-toggle");
    const flip = () => {
      panel.hidden = !panel.hidden;
      toggle.setAttribute("aria-expanded", String(!panel.hidden));
      if (!panel.hidden) this.davUrl.focus();
    };
    davRow.addEventListener("click", (e) => { if (!e.target.closest(".tip")) flip(); });

    const offerGoogle = s.google_available && !ps;
    const backupBtn = rowButton("cloudUpload", t("settings.back_up"), () => this.googleBackup(backupBtn, null));
    const serverBtn = rowButton("qr", ps ? t("settings.pair_again") : t("settings.connect"), () => this.useServer());
    serverBtn.disabled = !s.webdav_supported;

    return settingsGroup(t("settings.sync"), [
      this.syncRow,
      this.filesRow,
      offerGoogle
        ? named("drive_backup", settingsRow("cloudUpload", t("onboarding.google_backup"), {
            value: s.webdav_url ? t("settings.replaces_webdav") : t("settings.google_encrypted"),
            info: `${t("settings.google_backup_info")}\n\n${ZERO_KNOWLEDGE_NOTE}`,
            control: backupBtn,
          }))
        : null,
      offerGoogle ? this.googleWait : null,
      named("server_sync", settingsRow("server", this.inAccount() ? t("account.title") : "Passyble Server", {
        value: ps ? [ps.host, ps.device_name].filter(Boolean).join(" · ") : t("settings.server_caption"),
        info: ps
          ? (ps.pinned ? t("settings.server_pinned") : t("settings.server_trusted"))
          : t("settings.server_info"),
        control: serverBtn,
      })),
      davRow,
      panel,
    ]);
  }

  /** Attached files that wait for their upload: a calm row per vault under the sync status. */
  filesWaiting(waiting) {
    this.waiting = waiting || [];
    if (!this.filesRow) return;
    // Which vault, unless it is the one this page is about.
    const active = this.hooks.activeVault ? this.hooks.activeVault() : null;
    const name = (id) => (active && active.id !== id && this.hooks.vaultName ? this.hooks.vaultName(id) : "");
    this.filesRow.hidden = !this.waiting.length;
    mount(this.filesRow, this.waiting.map((w) => settingsRow("clock", [w.title, name(w.vaultId)].filter(Boolean).join(" · "), { value: w.text })));
  }

  syncStatus(status) {
    if (this.devices) this.devices.syncStatus(status);
    const row = this.syncRow;
    if (!row) return;
    const g = this.s && this.s.google_drive;
    const label = row.querySelector(".set-title");
    let title;
    let value = this.syncPlace(status);
    let warn = false;
    let action = null;
    let problem = null;
    if (status.running) {
      title = t("settings.syncing");
    } else if (status.sign_in_needed && g) {
      [title, value, warn] = [t("settings.not_synced"), t("settings.google_paused"), true];
      action = ["logIn", t("common.sign_in_ellipsis"), (b) => this.googleBackup(b, g.email), true];
    } else if (status.signed_out) {
      [title, value, warn] = [t("settings.not_synced"), t(this.inAccount() ? "devices.account_out_title" : "devices.signed_out_title"), true];
      action = ["logIn", t("common.sign_in_ellipsis"), () => openSignInAgainDialog({ onDone: () => { this.load(); this.hooks.onSynced && this.hooks.onSynced(); } }), true];
    } else if (status.last_error) {
      [title, value, warn] = [t("settings.not_synced"), t("settings.keeps_trying", { error: withoutStop(status.last_error) }), true];
      action = ["retry", t("settings.retry"), () => this.syncNow()];
      problem = reportable(status.last_error);
    } else {
      title = status.pending ? t("settings.changes_pending") : status.last_sync_ms ? t("settings.synced_ago", { ago: agoText(status.last_sync_ms) }) : t("settings.not_synced_yet");
      action = ["sync", t("settings.sync_now"), () => this.syncNow()];
    }
    label.textContent = title;
    row.valueEl.textContent = value;
    row.valueEl.title = value;
    row.valueEl.className = `set-sub${warn ? " warn" : ""}`;
    row.querySelector(".set-ico").replaceWith(icon(warn ? "cloudOff" : "sync", `set-ico${status.running ? " spin" : ""}`));
    if (action) {
      const [iconName, text, run, primary] = action;
      const b = rowButton(iconName, text, () => run(b), primary ? "tonal" : "");
      mount(row.controlEl, b, problem ? rowButton("lifeBuoy", t("support.report"), () => reportProblem(problem)) : null);
    } else {
      mount(row.controlEl);
    }
  }

  /** Where the vault's copy is, whose it is and how big: the calm line of the sync row. */
  syncPlace(status) {
    const s = this.s || {};
    const where = s.google_drive ? "Google Drive" : s.pass_server ? (this.inAccount() ? t("account.title") : "Passyble Server") : s.webdav_url ? "WebDAV" : null;
    if (!where) return "";
    const who = s.google_drive ? s.google_drive.email : s.pass_server ? s.pass_server.host : hostOf(s.webdav_url);
    return [where, who, (status && status.remote_size) || null].filter(Boolean).join(" · ");
  }

  accountDevicesPage() {
    this.accountDevices = new AccountDevices({
      // The service had signed this PC out: the account's rows are old news too. Once, until it is signed in again.
      onSignedOut: () => {
        if (this.signedOutSeen) return;
        this.signedOutSeen = true;
        this.load();
      },
      onAccount: () => this.showSection("account"),
    });
    return this.accountDevices.el;
  }

  /** The open vault is kept in the Passyble account (its sign-out texts name the account, not Passyble Server). */
  inAccount() {
    const vault = this.hooks.activeVault ? this.hooks.activeVault() : null;
    return !!(vault && vault.account_vault);
  }

  serverDevicesPage() {
    this.devices = null;
    if (!this.s.pass_server) return null;
    this.devices = new DevicesList({ inAccount: this.inAccount(), onSignedIn: () => { this.load(); this.hooks.onSynced && this.hooks.onSynced(); } });
    // The sync state may already say "signed out" (the list then shows it too).
    if (this.s.sync && this.s.sync.signed_out) this.devices.showSignedOut();
    const inAccount = this.inAccount();
    return settingsGroup(t(inAccount ? "settings.devices_account_title" : "settings.devices_title"), this.devices.el, {
      cls: "devices",
      sub: inAccount ? t("settings.devices_account_sub") : t("settings.devices_host_sub", { host: this.s.pass_server.host }),
    });
  }

  serverSection() {
    this.twoFactor = null;
    const ps = this.s.pass_server;
    if (!ps) return null;
    const signIn = () => openSignInAgainDialog({ onDone: () => { this.load(); this.hooks.onSynced && this.hooks.onSynced(); } });
    this.twoFactor = new TwoFactorSettings({ inAccount: this.inAccount(), onActivity: () => this.showPage("activity"), onSignIn: signIn });
    const signedOut = !!(this.s.sync && this.s.sync.signed_out);
    return settingsGroup(null, [
      named("server_devices", this.pageRow(settingsRow("monitor", t("settings.devices"), {
        value: signedOut ? t("settings.signed_out") : ps.host,
        valueClass: signedOut ? "warn" : "",
        onClick: () => this.showPage("server-devices"),
      }), "server-devices")),
      this.twoFactor.el,
    ], { sub: this.inAccount() ? t("settings.account_security_info") : t("settings.server_section_info", { host: ps.host }) });
  }

  generatorPage() {
    this.generator = new GeneratorSettings({
      typed: this.generator ? this.generator.typed() : null,
      onClose: () => this.goBack(),
      onChanged: (summary) => {
        if (this.generatorRow) this.generatorRow.valueEl.textContent = summary;
      },
    });
    return [h("p", { class: "set-intro", text: t("settings.generator_info") }), this.generator.el];
  }

  activityPage() {
    this.activity = null;
    const ps = this.s.pass_server;
    if (!ps) return null;
    this.activity = new SecurityActivity({ inAccount: this.inAccount(), onSignIn: () => openSignInAgainDialog({ onDone: () => this.activity.load() }) });
    return settingsGroup(this.inAccount() ? t("account.title") : ps.host, this.activity.el, {
      info: t(this.inAccount() ? "settings.account_activity_info" : "settings.activity_info"),
    });
  }

  importSection() {
    return settingsGroup(t("settings.import_export"), [
      named("import", this.pageRow(settingsRow("download", t("settings.import"), {
        value: t("settings.import_value"),
        onClick: () => this.hooks.onImport && this.hooks.onImport(),
      }), "import")),
      named("export", settingsRow("upload", t("settings.export"), {
        value: t("settings.export_value"),
        info: t("settings.export_info"),
        control: rowButton("upload", t("export.submit"), () => this.hooks.onExport && this.hooks.onExport()),
      })),
    ]);
  }

  appSection() {
    const s = this.s;
    this.siteIcons = h("input", { type: "checkbox", checked: s.show_site_icons !== false });
    this.notifications = h("input", { type: "checkbox", checked: s.notifications !== false });
    this.liveSwitch(this.siteIcons, (on) => ({ show_site_icons: on }));
    this.liveSwitch(this.notifications, (on) => ({ notifications: on }));
    const languages = availableLanguages();
    this.language = select("s-lang", [["", t("settings.language_system")], ...languages.map((l) => [l.code, l.native === l.name ? l.native : `${l.native} (${l.name})`])], s.language || languagePreference() || "");
    this.liveLanguage(this.language);
    this.startWithWindows = h("input", { type: "checkbox", checked: !!s.start_with_windows });
    this.startMin = h("input", { type: "checkbox", checked: s.start_minimized });
    this.liveSwitch(this.startWithWindows, (on) => ({ start_with_windows: on }));
    this.liveSwitch(this.startMin, (on) => ({ start_minimized: on }));
    return settingsGroup(null, [
      named("language", settingsRow("globe", t("settings.language"), {
        id: "s-lang",
        control: this.language,
        info: t("settings.language_info"),
      })),
      named("notifications", settingsRow("bell", t("settings.notifications"), { control: this.notifications, value: t("settings.notifications_value"), info: t("settings.notifications_info") })),
      s.site_icons_supported
        ? named("site_icons", settingsRow("image", t("settings.site_icons"), {
            control: this.siteIcons,
            info: t("settings.site_icons_info"),
          }))
        : null,
      named("start_with_windows", settingsRow("power", t("settings.start_with_windows"), { control: this.startWithWindows, info: t("settings.start_with_windows_info") })),
      named("start_in_tray", settingsRow("monitor", t("settings.start_in_tray"), { control: this.startMin, value: t("settings.start_in_tray_value") })),
    ]);
  }

  /**
   * The language reloads every window. Arrow keys on the closed list change it with each press, so then it waits for
   * Enter or until the list is left; a choice from the open list applies at once.
   */
  liveLanguage(el) {
    let saved = el.value;
    let stepping = false;
    const apply = async () => {
      stepping = false;
      const language = el.value;
      if (language === saved) return;
      // The reload would drop what is typed elsewhere in Settings.
      let go = false;
      await this.hooks.leave(() => { go = true; });
      if (!go) {
        el.value = saved;
        return;
      }
      // main.js opens Settings again, here.
      try {
        sessionStorage.setItem(REOPEN_SETTINGS, "app");
      } catch {
        // No session storage: the window shows the vault list after reloading.
      }
      const before = saved;
      saved = language;
      this.applyNow({ language }, { undo: () => {
        saved = el.value = before;
        try {
          sessionStorage.removeItem(REOPEN_SETTINGS);
        } catch {
          // Nothing stored.
        }
      } });
    };
    el.addEventListener("pointerdown", () => { stepping = false; });
    el.addEventListener("keydown", (e) => {
      if (e.key === "Enter") apply();
      // Alt+arrow, Space and F4 open the list.
      else if (e.altKey || e.key === " " || e.key === "F4") stepping = false;
      else if (e.key !== "Tab" && e.key !== "Escape") stepping = true;
    });
    el.addEventListener("change", () => { if (!stepping) apply(); });
    el.addEventListener("blur", () => { if (stepping && !this.destroyed) apply(); });
  }

  otpauthHandlerRow() {
    const button = h("button", { class: "btn small", type: "button", hidden: true });
    const row = settingsRow("qr", t("settings.otpauth_title"), { value: "", info: t("settings.otpauth_info"), control: button });
    row.hidden = true;
    let action = null;
    const show = (handler, claimed) => {
      const state = handlerRow(handler, claimed, this.platform);
      action = state.action;
      row.valueEl.textContent = state.value;
      row.valueEl.className = `set-sub ${state.valueClass}`.trim();
      button.textContent = state.label;
      button.hidden = !state.action;
    };
    button.addEventListener("click", async (e) => {
      e.preventDefault();
      button.disabled = true;
      try {
        if (action === "windows") await invoke("otpauth_handler_open_settings");
        else show((await invoke("otpauth_handler_claim")).handler, true);
      } catch (err) {
        toast(errorText(err), "error");
      }
      button.disabled = false;
    });
    invoke("otpauth_handler_status")
      .then((status) => {
        if (!status.supported) return;
        row.hidden = false;
        show(status.handler, false);
      })
      .catch(() => {});
    return row;
  }

  tutorialContext() {
    const s = this.s;
    return {
      hotkey: this.hotkeyValue || s.hotkey,
      shortcuts: this.shortcuts ? Object.fromEntries((this.shortcuts.actions || []).filter((a) => a.supported !== false).map((a) => [a.id, a.keys])) : null,
      google: !!s.google_available && !s.pass_server,
      webdav: !!s.webdav_supported,
      openSettings: (section, row) => this.go({ section, row }),
      openImport: () => this.hooks.onImport && this.hooks.onImport(),
      openGuide: () => openExtensionGuide(),
      openRecovery: () => openCreateRecoveryDialog({
        replacing: !!(s.recovery_code && s.recovery_code.exists),
        vaultName: s.vault_name,
        onDone: (created) => created && this.load(),
      }),
    };
  }

  startSection() {
    const s = this.s;
    const showAgain = rowButton(null, t("help.show_again"), async () => {
      try {
        await invoke("get_started_show", { show: true });
        // The checklist is on the empty pane: leaving Settings asks about unsaved changes.
        if (this.hooks.onGetStarted) this.hooks.leave(() => this.hooks.onGetStarted());
      } catch (e) {
        toast(errorText(e), "error");
      }
    });
    showAgain.disabled = !!s.get_started;
    const setup = rowButton(null, t("setup.open"), () => openSetup());
    invoke("get_started").then((g) => {
      if (g && g.setup) setup.textContent = t("setup.continue_setup");
    }).catch(() => {});
    return settingsGroup(t("start.title"), [
      named("setup", settingsRow("play", t("setup.title"), {
        value: t("setup.row_value"),
        control: setup,
      })),
      named("checklist", settingsRow("check", t("help.checklist"), {
        value: s.get_started ? t("help.checklist_on") : t("help.checklist_off"),
        info: t("help.checklist_info"),
        control: showAgain,
      })),
    ]);
  }

  guidesSection() {
    return settingsGroup(t("help.how_to"), tutorials().map(([id, iconName, title]) =>
      named(`guide_${id}`, settingsRow(iconName, title, { onClick: () => openTutorial(id, this.tutorialContext()) }))));
  }

  supportSection() {
    return settingsGroup(t("support.title"), [
      named("support", settingsRow("lifeBuoy", t("support.contact"), {
        value: t("support.row_value"),
        info: t("support.row_info"),
        onClick: () => openSupport(),
      })),
      named("downloads", settingsRow("download", t("help.downloads"), {
        value: t("help.downloads_value"),
        info: t("help.downloads_info"),
        control: rowButton("external", t("help.downloads_open"), openDownloads),
      })),
    ]);
  }

  aboutSection() {
    const s = this.s;
    this.autoUpdate = h("input", { type: "checkbox", checked: s.update_auto_check !== false });
    this.liveSwitch(this.autoUpdate, (on) => ({ update_auto_check: on }));
    this.versionRow = named("version", settingsRow("info", "Passyble", {}));
    this.versionRow.classList.add("set-version");
    this.updateProgress = h("div", { class: "progress", role: "progressbar", "aria-valuemin": "0", "aria-valuemax": "100", hidden: true }, h("div", { class: "progress-bar" }));
    this.versionRow.querySelector(".set-text").append(this.updateProgress);
    const device = named("device_id", settingsRow("idCard", t("settings.device_id"), { value: s.device_id, cls: "selectable" }));
    device.valueEl.classList.add("mono");
    // A managed (MSI, per-machine) install is updated by deploying a newer MSI (updates.rs).
    const managed = !!(this.update && this.update.managed);
    return settingsGroup(t("settings.about"), [
      this.versionRow,
      (this.autoUpdateRow = managed ? null : named("auto_update", settingsRow("update", t("settings.auto_update"), {
        control: this.autoUpdate,
        info: t("settings.auto_update_info"),
      }))),
      named("log_file", settingsRow("fileText", t("settings.log_file"), {
        info: t("settings.log_file_info"),
        control: rowButton("folder", t("settings.open_folder"), () => invoke("open_log_folder").catch((e) => toast(errorText(e), "error"))),
      })),
      device,
    ]);
  }

  updateState(u) {
    this.update = u;
    this.renderUpdate();
  }

  renderUpdate() {
    const row = this.versionRow;
    if (!row) return;
    const u = this.update;
    const version = (u && u.current) || this.s.version || "";
    row.querySelector(".set-title").textContent = version ? t("settings.version", { version }) : "Passyble";
    const value = row.valueEl;
    value.className = "set-sub";
    value.title = "";
    this.updateProgress.hidden = true;
    if (!u) {
      mount(value);
      mount(row.controlEl);
      return;
    }
    // A copy of Passyble that doesn't ask the update feed (updates.rs `enabled`): no check, no
    // switch. A Mac without its updater still gets the download page (`way` "download").
    if (this.autoUpdateRow) this.autoUpdateRow.hidden = u.enabled === false;
    if (u.enabled === false) {
      const link = u.way === "download";
      mount(value, link ? t("updates.download_hint") : t("common.not_in_this_version"));
      mount(row.controlEl, link ? this.downloadButton() : null);
      return;
    }
    const check = rowButton("sync", u.checking ? t("server.checking") : t("settings.check_now"), () => this.checkUpdate());
    check.disabled = u.checking;
    if (u.checking) check.querySelector("svg").classList.add("spin");
    let action = check;
    if (u.installing) {
      mount(value, t("settings.installing"));
      action = null;
    } else if (u.downloading) {
      const { done, total } = u.downloading;
      const pct = total ? Math.min(100, Math.round((done / total) * 100)) : null;
      mount(value, pct != null
        ? (u.available ? t("settings.downloading_version", { version: u.available.version, percent: pct }) : t("settings.downloading_percent", { percent: pct }))
        : t("settings.downloading_bytes", { size: bytes(done) }));
      this.updateProgress.hidden = false;
      this.updateProgress.classList.toggle("busy", pct == null);
      if (pct != null) this.updateProgress.setAttribute("aria-valuenow", String(pct));
      this.updateProgress.firstChild.style.width = `${pct ?? 30}%`;
      action = null;
    } else if (u.available) {
      const a = u.available;
      value.classList.add("accent");
      value.title = a.notes || "";
      mount(value, t("settings.version_available", { version: a.version }),
        a.notes_url ? [" · ", h("button", { class: "link", type: "button", text: t("settings.whats_new"), on: { click: (e) => { e.stopPropagation(); invoke("update_open_notes").catch((err) => toast(errorText(err), "error")); } } })] : null,
        u.managed ? ` · ${MANAGED_UPDATE}` : null,
        u.way === "download" ? ` · ${t("updates.download_page")}` : null);
      // .deb, .rpm and macOS until its updater is on: a link, never an install from here.
      if (u.way === "download") action = this.downloadButton("tonal");
      else if (!u.managed) action = rowButton("download", t("settings.update_restart"), () => this.installUpdate(), "tonal");
    } else if (u.managed && !u.error && !u.up_to_date) {
      mount(value, MANAGED_UPDATE);
    } else if (u.error) {
      value.classList.add("warn");
      value.title = u.error;
      mount(value, u.error);
    } else if (u.up_to_date) {
      value.classList.add("ok");
      mount(value, u.last_check_ms ? t("settings.up_to_date_checked", { ago: agoText(u.last_check_ms) }) : t("settings.up_to_date"));
    } else {
      mount(value, t("settings.not_checked"));
    }
    // Nothing to check against: the download page always has the newest version.
    if (action === check && !u.managed && u.error && says(u.error, "errors.update_no_info")) action = [this.downloadButton(), check];
    mount(row.controlEl, action);
  }

  async checkUpdate() {
    try {
      this.updateState(await invoke("update_check"));
    } catch (e) {
      // The state (with the error) arrives as an event too.
      this.update = { ...(this.update || {}), checking: false, error: errorText(e) };
      this.renderUpdate();
    }
  }

  downloadButton(style) {
    return rowButton("download", t("updates.download_open"), () => invoke("app_versions_update").catch((e) => toast(errorText(e), "error")), style);
  }

  async installUpdate() {
    try {
      await invoke("update_install");
    } catch (e) {
      toast(errorText(e), "error");
    }
  }

  async googleBackup(button, email) {
    mount(this.message);
    button.disabled = true;
    try {
      const account = await googleSignIn({ host: this.googleWait, email });
      if (!account) return;
      mount(this.googleWait, h("div", { class: "hint", text: t("settings.backing_up") }));
      const r = await invoke("google_drive_enable", { email: account.email });
      toast(email
        ? t("settings.google_signed_in_again")
        : r.created_remote
          ? t("settings.google_backed_up", { email: r.email })
          : t("settings.google_backed_up_merged", { email: r.email }));
      this.s = await invoke("get_settings");
      this.render();
      this.hooks.onSynced && this.hooks.onSynced();
    } catch (e) {
      mount(this.googleWait);
      mount(this.message, errorBanner(e));
    } finally {
      button.disabled = false;
    }
  }

  async googleTurnOff(button) {
    // The copy on Drive stays: deleting it is a row of its own, which asks for the vault's name (google-cleanup.js).
    const ok = await confirmDialog({ title: t("google.stop_title"), text: t("google.stop_body"), confirm: t("common.turn_off"), iconName: "cloudOff", safe: true });
    if (!ok || this.destroyed) return;
    mount(this.message);
    button.disabled = true;
    try {
      await invoke("google_drive_disable");
      toast(t("settings.google_off"));
      this.s = await invoke("get_settings");
      this.render();
    } catch (e) {
      mount(this.message, errorBanner(e));
      button.disabled = false;
    }
  }

  useServer() {
    openServerDialog({
      vaultName: this.s.vault_name,
      onConnected: () => {
        this.load();
        this.hooks.onSynced && this.hooks.onSynced();
      },
      onAddSeparate: (link) => window.dispatchEvent(new CustomEvent("pass-server-add", { detail: link })),
    });
  }

  async syncNow() {
    this.syncStatus({ running: true });
    try {
      const r = await invoke("sync_now");
      this.syncStatus({ last_sync_ms: Date.now() });
      toast(t("settings.synced_toast", { added: formatNumber(r.added), updated: formatNumber(r.updated), deleted: formatNumber(r.deleted) }));
      this.hooks.onSynced && this.hooks.onSynced();
    } catch (e) {
      const text = errorText(e);
      // sync_now's error says whether this device is signed out (any language).
      this.syncStatus({ last_error: text, signed_out: !!(e && e.signed_out) });
    }
  }
}
