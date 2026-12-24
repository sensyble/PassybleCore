// Trash (trash.rs): items deleted in the last 30 days, without secrets. Restore returns an item on
// every device after sync; Delete for good and Empty trash ask first. The core removes items itself
// after 30 days.

import { confirmDialog, emptyNote, errorText, formatDate, h, icon, iconButton, invoke, mount, t, tn, toast, withShortcut } from "../lib.js";
import { itemAvatar, watchIcons } from "../siteicons.js";
import { purgeText, rowSubtitle, trashMatches } from "./items-model.js";

export class TrashView {
  /** `hooks`: `onClose()`, `onChanged()` (something was restored or deleted), `onError(e, retry)`. */
  constructor(pane, hooks) {
    this.pane = pane;
    this.hooks = hooks;
    this.items = [];
    this.retention = 30 * 24 * 60 * 60 * 1000;
    this.chosen = new Set();
    this.list = h("div", { class: "col" });
    this.search = h("input", { class: "input", type: "search", placeholder: t("trash.search"), "aria-label": t("trash.search"), autocomplete: "off", spellcheck: "false", on: { input: () => this.render() } });
    this.all = h("input", { type: "checkbox", on: { change: () => this.chooseAll(this.all.checked) } });
    this.count = h("span", { class: "grow", role: "status" });
    this.restoreBtn = h("button", { class: "btn small", type: "button", on: { click: () => this.restoreChosen() } }, icon("undo"), t("trash.restore"));
    this.tools = h("div", { class: "trash-tools", hidden: true }, this.search,
      h("div", { class: "row" }, h("label", { class: "check" }, this.all, t("trash.select_all")), this.count, this.restoreBtn));
    this.emptyBtn = h("button", { class: "btn danger", type: "button", disabled: true, on: { click: () => this.emptyTrash() } }, icon("trash"), t("trash.empty"));
    const inner = h("div", { class: "pane-inner trash" },
      h("div", { class: "pane-header" },
        iconButton("back", withShortcut(t("common.back"), t("keys.esc")), () => this.hooks.onClose()),
        h("h2", { class: "grow", text: t("trash.title") }),
        this.emptyBtn),
      h("p", { class: "muted", text: t("trash.intro") }),
      this.tools,
      this.list);
    inner.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !e.defaultPrevented && !document.querySelector(".modal-backdrop")) {
        e.preventDefault();
        this.hooks.onClose();
      }
    });
    mount(pane, inner);
    this.load();
  }

  async load() {
    const seq = this.loadSeq = (this.loadSeq || 0) + 1;
    let r;
    try {
      r = await invoke("trash_list");
    } catch (e) {
      if (seq !== this.loadSeq) return;
      mount(this.list, h("div", { class: "banner error", text: errorText(e) }));
      return;
    }
    if (seq !== this.loadSeq || !this.pane.contains(this.list)) return;
    this.items = r.items || [];
    this.retention = r.retention_ms || this.retention;
    this.render();
  }

  /** The rows in view, what is chosen among them, and the bar above. */
  paintTools(shown) {
    const n = shown.filter((i) => this.chosen.has(i.id)).length;
    this.all.checked = n > 0 && n === shown.length;
    this.all.indeterminate = n > 0 && n < shown.length;
    this.all.disabled = !shown.length;
    this.count.textContent = n ? tn("vault.n_selected", n) : tn("common.items", shown.length);
    this.restoreBtn.disabled = !n;
  }

  chooseAll(on) {
    for (const i of this.shown()) {
      if (on) this.chosen.add(i.id);
      else this.chosen.delete(i.id);
    }
    this.render();
  }

  shown() {
    return trashMatches(this.items, this.search.value);
  }

  render() {
    this.emptyBtn.disabled = !this.items.length;
    this.tools.hidden = this.items.length < 2;
    if (this.tools.hidden) this.search.value = "";
    if (!this.items.length) {
      mount(this.list, h("div", { class: "center-screen trash-empty" },
        h("div", { class: "empty-state" },
          h("span", { class: "empty-icon" }, icon("trash")),
          h("p", { class: "t", text: t("trash.empty_title") }),
          h("p", { text: t("trash.empty_text") }))));
      return;
    }
    const shown = this.shown();
    // Only what is in sight can be restored together: a search leaves nothing chosen behind it.
    this.chosen = new Set(shown.filter((i) => this.chosen.has(i.id)).map((i) => i.id));
    this.paintTools(shown);
    if (!shown.length) {
      mount(this.list, emptyNote("search", t("quickpick.no_matches")));
      return;
    }
    const now = Date.now();
    const several = !this.tools.hidden;
    mount(this.list,
      several ? null : h("div", { class: "faint", text: tn("common.items", this.items.length) }),
      h("div", { class: "fields trash-list" }, shown.map((item) => {
        const title = item.title || t("common.untitled");
        const box = h("input", { type: "checkbox", checked: this.chosen.has(item.id), "aria-label": t("trash.select_item", { title }), on: { change: () => {
          if (box.checked) this.chosen.add(item.id);
          else this.chosen.delete(item.id);
          this.paintTools(shown);
        } } });
        const restore = h("button", { class: "btn small", type: "button", title: t("trash.restore_title"), on: { click: () => this.restore(item, restore) } }, icon("undo"), t("trash.restore"));
        const del = iconButton("trash", t("trash.delete_for_good"), () => this.deleteForGood(item), "danger trash-del");
        const deleted = item.trashed_at ? t("trash.deleted_on", { date: formatDate(item.trashed_at, { dateStyle: "medium" }) }) : "";
        return h("div", { class: "frow trash-row" },
          several ? h("label", { class: "check" }, box) : null,
          itemAvatar(item),
          h("div", { class: "value" },
            h("div", { class: "ellipsis trash-title", text: title }),
            h("div", { class: "faint ellipsis", text: [rowSubtitle(item), deleted, purgeText(item.trashed_at, this.retention, now)].filter(Boolean).join(" · ") })),
          h("div", { class: "actions" }, restore, del));
      })));
    watchIcons(this.list);
  }

  async restoreChosen() {
    const ids = [...this.chosen];
    if (!ids.length) return;
    this.restoreBtn.disabled = true;
    try {
      const r = await invoke("trash_restore", { ids });
      toast(r.restored === 1 ? t("trash.restored_one") : tn("trash.restored_many", r.restored));
      this.chosen.clear();
      this.hooks.onChanged();
      await this.load();
    } catch (e) {
      this.restoreBtn.disabled = false;
      this.hooks.onError(e, () => this.restoreChosen());
    }
  }

  async restore(item, button) {
    button.disabled = true;
    try {
      await invoke("trash_restore", { ids: [item.id] });
      toast(t("trash.restored", { title: item.title }));
      this.hooks.onChanged();
      await this.load();
    } catch (e) {
      button.disabled = false;
      this.hooks.onError(e, () => this.restore(item, button));
    }
  }

  async deleteForGood(item) {
    const ok = await confirmDialog({
      title: t("trash.delete_confirm_title"),
      text: t("trash.delete_confirm_text", { title: item.title }),
      confirm: t("trash.delete_for_good"),
      iconName: "trash",
      danger: true,
    });
    if (!ok) return;
    try {
      await invoke("trash_delete", { ids: [item.id] });
      toast(t("trash.deleted_for_good", { title: item.title }));
      this.hooks.onChanged();
      await this.load();
    } catch (e) {
      this.hooks.onError(e, () => this.deleteForGood(item));
    }
  }

  async emptyTrash() {
    const n = this.items.length;
    const ok = await confirmDialog({
      title: t("trash.empty_confirm_title"),
      text: n === 1 ? t("trash.empty_confirm_one") : tn("trash.empty_confirm_many", n),
      confirm: t("trash.empty"),
      iconName: "trash",
      danger: true,
    });
    if (!ok) return;
    try {
      const r = await invoke("trash_empty");
      toast(tn("trash.emptied", r.deleted));
      this.hooks.onChanged();
      await this.load();
    } catch (e) {
      this.hooks.onError(e, () => this.emptyTrash());
    }
  }
}
