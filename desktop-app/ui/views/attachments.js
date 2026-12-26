// An item's files (attachments.rs), in the item page and in the editor: name, size and Open, Save as,
// Rename, Remove and Send this file; "Add file" for an item the user can edit. The bytes never pass
// through the window: Rust picks, encrypts, decrypts to a private temp folder and opens or saves.
// A file another device hasn't uploaded yet answers `not_available`: the row says it waits for that device
// and offers Try again. Files of this device that couldn't go up say so too (`setFilesWaiting`). attachments-model.js holds the pure part.

import { confirmDialog, errorText, formatDate, formatNumber, h, icon, iconButton, invoke, mount, t, tn, toast } from "../lib.js";
import { addMessages, addState, attachmentCount, fileIcon, limitsOf, listOf, overWarning, resultState, rowActions, rowSubtitle, sectionShown, stemRange, checkName } from "./attachments-model.js";
import { waitingFor } from "./sync-model.js";
import { itemVaultId } from "./teams-model.js";
import { formDialog, labelled, openSendCreateDialog, openSendLinkDialog } from "./teams-dialogs.js";

// The vault's file usage, kept a little while so moving between items doesn't ask each time.
const USAGE_MS = 30 * 1000;
const usageCache = new Map();

// The vaults with files that wait for their upload (sync-model.js `filesWaiting`), from the app's status.
let waitingFiles = [];

export function setFilesWaiting(list) {
  waitingFiles = list || [];
}

function forgetUsage() {
  usageCache.clear();
}

async function usageFor(item) {
  const key = itemVaultId(item) || `item:${item.id}`;
  const hit = usageCache.get(key);
  if (hit && Date.now() - hit.at < USAGE_MS) return hit.value;
  const value = await invoke("attachments_usage", { id: item.id });
  usageCache.set(key, { at: Date.now(), value });
  return value;
}

/**
 * The files section. `options`:
 * - `caps`: teams-model `itemCaps(item)` (the editor passes edit rights);
 * - `editor`: in the editor ("Add file" only for an item already saved);
 * - `onChanged(list)`: the files changed (added, renamed, removed);
 * - `onUnlock()`: a soft-locked item's "Unlock to view";
 * - `onError(e, retry)`: a failed command (a lock unlocks and retries).
 * `el` is null when nothing shows (a fill-only member, or no files and no way to add any).
 */
export class AttachmentsSection {
  constructor(item, options = {}) {
    this.item = item;
    this.options = options;
    this.caps = options.caps || { edit: false, reveal: true, readOnly: true, fillOnly: false };
    this.editor = !!options.editor;
    this.list = Array.isArray(item.attachments) ? [...item.attachments] : [];
    // Attachment id → "ready" | "busy" | "unavailable"; with the command to try again.
    this.rows = new Map();
    this.retry = new Map();
    this.usage = null;
    this.adding = false;
    this.shown = sectionShown(item, this.caps, { editor: this.editor });
    if (!this.shown) {
      this.el = null;
      return;
    }
    this.body = h("div", { class: "col attachments-body" });
    this.el = h("div", { class: "col attachments", "data-section": "files" }, this.body);
    this.render();
    this.loadUsage();
  }

  get saved() {
    return !!this.item.id;
  }

  get locked() {
    return !!this.item.locked;
  }

  error(e, retry) {
    if (this.options.onError) this.options.onError(e, retry);
    else toast(errorText(e), "error");
  }

  async loadUsage() {
    // An item page without files skips it (the defaults hold until a file is added).
    if (!this.saved || this.locked || (!this.list.length && !this.editor)) return;
    try {
      this.usage = await usageFor(this.item);
      this.render();
    } catch {
      // The note and the exact limits are extras: without them the defaults apply.
    }
  }

  /** Which files wait for their upload, from the item's current copy: the marks only, the list may be newer here. */
  markWaiting(fresh) {
    for (const a of this.list) a.waiting = !!((fresh || []).find((f) => f.id === a.id) || {}).waiting;
    this.render();
  }

  changed(list) {
    this.list = [...list];
    this.item.attachments = this.list;
    this.item.attachment_count = this.list.length;
    for (const id of [...this.rows.keys()]) if (!this.list.some((a) => a.id === id)) this.rows.delete(id);
    forgetUsage();
    this.render();
    if (this.options.onChanged) this.options.onChanged(this.list);
  }

  render() {
    const limits = limitsOf(this.usage);
    const count = this.list.length || attachmentCount(this.item);
    const add = addState({ caps: this.caps, locked: this.locked, saved: this.saved, count: this.list.length, maxItemFiles: limits.maxItemFiles });
    const addBtn = add.show
      ? h("button", {
          class: this.editor || this.locked || count ? "btn small" : "btn small ghost",
          type: "button",
          disabled: add.disabled || this.adding,
          title: add.hint === "full" ? tn("attachments.full", limits.maxItemFiles) : t("attachments.add_title"),
          on: { click: () => this.add() },
        }, icon("plus"), t("attachments.add"))
      : null;
    // Nothing attached: a quiet way to, not a section with an empty heading.
    const bare = !this.editor && !this.locked && this.saved && !count;
    const head = bare ? null : h("div", { class: "row attachments-head" },
      h("div", { class: "section-title grow", text: count ? t("attachments.title_count", { count: formatNumber(count) }) : t("attachments.title") }),
      addBtn);

    let content;
    if (this.locked) {
      const unlock = h("button", {
        class: "locked-cap",
        type: "button",
        title: t("attachments.unlock_to_view"),
        "aria-label": `${t("vault.locked")}. ${t("attachments.unlock_to_view")}`,
        on: { click: () => this.options.onUnlock && this.options.onUnlock() },
      }, icon("lock"), t("vault.locked"));
      content = h("div", { class: "card notes locked-secret" }, h("span", { class: "grow faint", text: tn("attachments.count", count) }), unlock);
    } else if (!this.saved) {
      content = this.options.onSaveFirst
        ? h("div", { class: "row" }, h("button", { class: "btn small", type: "button", title: t("attachments.save_first"), on: { click: () => this.options.onSaveFirst() } }, icon("plus"), t("attachments.save_and_add")))
        : h("p", { class: "note-line" }, icon("info"), h("span", { text: t("attachments.save_first") }));
    } else if (!this.list.length) {
      // The item page keeps it to Add file; the editor says what fits.
      content = !this.editor ? addBtn && h("div", { class: "row attachments-add" }, addBtn) : h("p", { class: "faint attachments-empty", text: t("attachments.none", { size: sizeLimit(limits.maxFileBytes), count: formatNumber(limits.maxItemFiles) }) });
    } else {
      content = h("div", { class: "fields attachment-list" }, this.list.map((a) => this.row(a)));
    }
    const full = add.hint === "full" ? h("p", { class: "faint", text: tn("attachments.full", limits.maxItemFiles) }) : null;
    const warn = !this.locked && this.usage && overWarning(this.usage)
      ? h("div", { class: "banner warn attachments-warning", role: "note" }, icon("alert"), h("span", { class: "grow", text: t("attachments.over_warning") }))
      : null;
    const wait = this.saved && this.list.length ? waitingFor(waitingFiles, itemVaultId(this.item)) : null;
    const waiting = wait
      ? h("p", { class: "note-line attachments-waiting", role: "status" }, icon("clock"), h("div", {}, h("div", { text: wait.title }), h("div", { text: wait.text })))
      : null;
    mount(this.body, head, content, full, waiting, warn);
  }

  row(a) {
    const state = this.rows.get(a.id) || "ready";
    const busy = state === "busy";
    const actions = rowActions(this.caps, { locked: this.locked });
    const name = a.name || t("attachments.unnamed");
    const button = (action, iconName, label, onClick) => {
      if (!actions.includes(action)) return null;
      const b = iconButton(iconName, label, onClick);
      b.disabled = busy;
      return b;
    };
    let buttons;
    let sub;
    if (state === "unavailable") {
      sub = h("div", { class: "attachment-waiting", role: "status" }, icon("clock"), h("span", { text: t("attachments.not_available") }));
      buttons = [h("button", {
        class: "btn small",
        type: "button",
        on: { click: () => this.run(a, this.retry.get(a.id) || "attachment_open") },
      }, icon("retry"), t("common.try_again"))];
    } else {
      sub = h("div", { class: "faint ellipsis", text: rowSubtitle(a, (ms) => formatDate(ms, { dateStyle: "medium" })) });
      if (a.waiting) sub = h("div", { class: "attachment-waiting" }, icon("clock"), h("span", { class: "ellipsis", text: `${t("attachments.waiting")} · ${sub.textContent}` }));
      buttons = [
        button("open", "external", t("attachments.open_title", { name }), () => this.run(a, "attachment_open")),
        button("save_as", "download", t("attachments.save_as_title", { name }), () => this.run(a, "attachment_save_as")),
        button("send", "send", t("attachments.send_title", { name }), () => this.send(a)),
        button("rename", "edit", t("attachments.rename_title", { name }), () => this.rename(a)),
        button("remove", "trash", t("attachments.remove_title", { name }), () => this.remove(a)),
      ];
    }
    const title = h("div", { class: "ellipsis selectable attachment-name", text: name, title: name });
    if (actions.includes("open") && state !== "unavailable") {
      title.addEventListener("dblclick", () => this.run(a, "attachment_open"));
    }
    return h("div", { class: `frow attachment-row${busy ? " busy" : ""}${state === "unavailable" ? " waits" : ""}`, "data-attachment": a.id },
      icon(fileIcon(a)),
      h("div", { class: "value" }, title, sub),
      h("div", { class: "actions" }, buttons));
  }

  setRow(id, state) {
    this.rows.set(id, state);
    this.render();
  }

  /** Open or Save as (`cmd`); a file that isn't here yet keeps the command for Try again. */
  async run(a, cmd) {
    if (this.rows.get(a.id) === "busy") return;
    this.retry.set(a.id, cmd);
    this.setRow(a.id, "busy");
    let r;
    try {
      r = await invoke(cmd, { id: this.item.id, attachment: a.id });
    } catch (e) {
      this.setRow(a.id, "ready");
      this.error(e, () => this.run(a, cmd));
      return;
    }
    const state = resultState(r);
    this.setRow(a.id, state);
    if (state === "unavailable") return;
    this.retry.delete(a.id);
    if (cmd === "attachment_save_as" && r && r.saved) toast(t("attachments.saved", { name: r.name || a.name }));
  }

  /** Files can be attached here right now. */
  get canAdd() {
    const add = addState({ caps: this.caps, locked: this.locked, saved: this.saved, count: this.list.length, maxItemFiles: limitsOf(this.usage).maxItemFiles });
    return !!this.el && this.el.isConnected && add.show && !add.disabled && !this.adding;
  }

  /** `cmd`: "attachment_add" asks for files, "attachment_add_dropped" takes those dropped on the window. */
  async add(cmd = "attachment_add") {
    if (this.adding || !this.saved) return;
    this.adding = true;
    this.render();
    let r;
    try {
      r = await invoke(cmd, { id: this.item.id });
    } catch (e) {
      this.adding = false;
      this.render();
      this.error(e, () => this.add());
      return;
    }
    this.adding = false;
    if (!r) {
      this.render();
      return;
    }
    if (r.usage) this.usage = { ...(this.usage || {}), ...r.usage };
    const limits = limitsOf(this.usage);
    for (const m of addMessages(r, limits)) toast(m.text, m.kind, m.kind === "error" ? 10000 : 0, { report: false });
    this.changed(listOf(r, this.list));
    // The cache was dropped with the change: keep what the answer said.
    if (r.usage) usageCache.set(itemVaultId(this.item) || `item:${this.item.id}`, { at: Date.now(), value: this.usage });
  }

  async rename(a) {
    const input = h("input", { class: "input", type: "text", value: a.name || "", spellcheck: "false", autocomplete: "off", maxlength: "255" });
    const others = this.list.filter((o) => o.id !== a.id).map((o) => o.name);
    const done = formDialog({
      title: t("attachments.rename_heading"),
      iconName: "edit",
      submit: t("attachments.rename"),
      body: [labelled(t("attachments.name"), input, t("attachments.name_hint"))],
      onSubmit: async () => {
        const check = checkName(input.value, { others });
        if (!check.ok) {
          input.focus();
          throw new Error(check.error);
        }
        if (check.name === a.name) return { attachments: this.list };
        return invoke("attachment_rename", { id: this.item.id, attachment: a.id, name: check.name });
      },
    });
    input.focus();
    const [start, end] = stemRange(input.value);
    input.setSelectionRange(start, end);
    const r = await done;
    if (r && r.attachments) this.changed(listOf(r, this.list));
  }

  async remove(a) {
    const name = a.name || t("attachments.unnamed");
    const ok = await confirmDialog({
      title: t("attachments.remove_heading", { name }),
      text: t("attachments.remove_text"),
      confirm: t("common.remove"),
      iconName: "trash",
      danger: true,
    });
    if (!ok) return;
    this.setRow(a.id, "busy");
    try {
      const r = await invoke("attachment_remove", { id: this.item.id, attachment: a.id });
      this.changed(listOf(r, this.list.filter((o) => o.id !== a.id)));
      toast(t("attachments.removed", { name }));
    } catch (e) {
      this.setRow(a.id, "ready");
      this.error(e, () => this.remove(a));
    }
  }

  async send(a) {
    const r = await openSendCreateDialog({ itemId: this.item.id, attachment: a });
    if (r && r.link) openSendLinkDialog(r);
  }
}

function sizeLimit(bytes) {
  // "10 MB": the limit is a round number of MB.
  const mb = Math.round(bytes / (1024 * 1024));
  return t("common.size_mb", { size: formatNumber(mb) });
}
