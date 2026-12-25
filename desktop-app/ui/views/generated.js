// "Recently generated" on the Generator page: passwords that were copied or filled and maybe never saved. The list
// itself never has a password; one is fetched when it is shown, copied (in Rust) or saved as a login.

import { agoText, confirmDialog, copyToast, errorText, formatDateTime, h, iconButton, invoke, mount, t, toast } from "../lib.js";
import { generatedFrom } from "./generator-model.js";

const DOTS = "\u2022".repeat(12);

/** `onSave(password, site)`: opens a new login with it; `onOpen(itemId)`: the login that has it. `{ el, load }`. */
export function recentlyGenerated({ onSave, onOpen }) {
  const rows = h("div", { class: "fields" });
  const clear = h("button", { class: "btn small ghost", type: "button", text: t("generated.clear"), on: { click: () => clearAll() } });
  const el = h("section", { class: "set-group generated", hidden: true },
    h("div", { class: "row" }, h("h3", { class: "set-head grow", text: t("generated.title") }), clear),
    h("p", { class: "set-intro", text: t("generated.intro") }),
    rows);
  let seq = 0;
  let shownList = "[]";

  const failed = (e) => toast(errorText(e), "error");

  /**
   * Read again after every copy and when the extension changed something; the same list stays as it is, with a
   * password shown in it. Locked, or nothing there: the section isn't shown.
   */
  async function load() {
    const n = ++seq;
    const list = await invoke("generated_list").catch(() => []);
    if (n !== seq) return;
    const entries = Array.isArray(list) ? list : [];
    const now = JSON.stringify(entries);
    if (now === shownList) return;
    shownList = now;
    el.hidden = !entries.length;
    mount(rows, entries.map(row));
  }

  function row(entry) {
    const from = generatedFrom(entry);
    const secret = h("div", { class: "mono gen-secret masked", text: DOTS });
    let shown = false;
    const eye = iconButton("eye", t("generated.show", { from }), async () => {
      if (shown) {
        shown = false;
        secret.textContent = DOTS;
      } else {
        try {
          secret.textContent = await invoke("generated_password", { id: entry.id });
          shown = true;
        } catch (e) {
          failed(e);
          return;
        }
      }
      secret.classList.toggle("masked", !shown);
      secret.classList.toggle("selectable", shown);
      const label = t(shown ? "generated.hide" : "generated.show", { from });
      eye.title = label;
      eye.setAttribute("aria-label", label);
      eye.setAttribute("aria-pressed", String(shown));
    }, "ghost");
    eye.setAttribute("aria-pressed", "false");
    const saved = entry.saved_in;
    return h("div", { class: "frow gen-row" },
      h("div", { class: "value" },
        secret,
        h("div", { class: "faint" }, h("span", { text: from }), " \u00b7 ", h("span", { text: agoText(entry.at), title: formatDateTime(entry.at) })),
        saved ? h("button", { class: "link", type: "button", text: t("generated.saved_in", { title: saved.title || t("common.untitled") }), on: { click: () => onOpen(saved.item_id) } }) : null),
      h("div", { class: "actions" },
        saved ? null : h("button", {
          class: "btn small",
          type: "button",
          text: t("generated.save"),
          on: { click: () => invoke("generated_password", { id: entry.id }).then((password) => onSave(password, entry.site || "")).catch(failed) },
        }),
        eye,
        iconButton("copy", t("generated.copy", { from }), () => invoke("generated_copy", { id: entry.id }).then(() => copyToast(t("common.copied_clears"))).catch(failed), "ghost"),
        iconButton("trash", t("generated.delete", { from }), () => invoke("generated_delete", { id: entry.id }).then(load).catch(failed), "ghost")));
  }

  async function clearAll() {
    const go = await confirmDialog({
      title: t("generated.clear_title"),
      text: t("generated.clear_text"),
      confirm: t("generated.clear"),
      iconName: "trash",
      danger: true,
    });
    if (go) invoke("generated_clear").then(load).catch(failed);
  }

  return { el, load };
}
