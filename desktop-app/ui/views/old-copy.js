// The dialogs for a shared vault of which only an older copy was offered: what is known about it, opening it to read
// only, and, for somebody who manages it, a decision about every member before a new key is made.
import { h, icon, invalid, invoke, settingsRow, t, toast } from "../lib.js";
import { canConfirm, hasOldCopy, itemsMayBeChanged, managerUnknown, mustCompare, oldCopyFacts, oldCopyMember, oldCopyWarnings, removedOnes } from "./old-copy-model.js";
import { fingerprintBox, formDialog, selectOf } from "./teams-dialogs.js";
import { namedChange } from "./teams-model.js";

export { hasOldCopy };

const banner = (w) => h("div", { class: `banner ${w.cls}` }, icon("shieldAlert"), h("span", { class: "grow", text: w.text }));
const note = (text) => h("p", { text });

/** Resolves true once something changed: the copy is open to read, or the vault has a new key. */
export async function openOldCopyDialog(vault, nameOf = (account) => account) {
  const copy = await invoke("shared_old_copy", { key: vault.key });
  const signer = nameOf(copy.signed_by) || copy.signed_by;
  const read = "read";
  const make = "make";
  let next = read;
  const answer = await formDialog({
    title: t("oldcopy.title", { vault: vault.name }),
    iconName: "history",
    submit: t("oldcopy.open"),
    safe: true,
    cls: "",
    body: [
      note(t("oldcopy.text")),
      oldCopyWarnings(copy, signer).map(banner),
      h("p", { class: "muted" }, oldCopyFacts(copy).map((text) => h("span", { class: "block", text }))),
      signedBy(copy, signer),
      memberList(copy, nameOf),
      note(t("oldcopy.open_sub")),
      canConfirm(copy)
        ? h("div", { class: "set-card" }, settingsRow("key", t("admin.new_key"), {
          value: t("oldcopy.make_sub"),
          control: h("button", { class: "btn small", type: "submit", on: { click: () => { next = make; } } }, t("admin.new_key_make")),
        }))
        : null,
    ],
    onSubmit: async () => {
      if (next === make) return make;
      await invoke("shared_old_copy_open", { key: vault.key });
      toast(t("oldcopy.opened", { vault: vault.name }));
      return read;
    },
  });
  if (answer === make) return confirmMembers(vault, copy, signer, nameOf);
  return answer === read;
}

const signedBy = (copy, signer) => (copy.signer_fingerprint
  ? fingerprintBox(t("oldcopy.signed_by", { person: signer }), copy.signer_fingerprint)
  : h("div", { class: "banner warn", text: t("teams.trust_no_fingerprint") }));

/** Every member of the copy's list. `control(member, name)`: what the person decides about each of the others. */
function memberList(copy, nameOf, control = () => null) {
  const rows = (copy.members || []).map((m) => {
    const name = nameOf(m.account) || m.account;
    const a = oldCopyMember({ ...m, name });
    const row = settingsRow("user", [
      h("span", { class: "ellipsis selectable", text: name }),
      m.you ? h("span", { class: "chip", text: t("teams.you") }) : null,
      a.marks.map((x) => h("span", { class: `chip ${x.cls}`, text: x.text })),
    ], { value: [a.role, a.waiting].filter(Boolean).join(" · "), control: m.you ? null : control(m, name) });
    row.setAttribute("role", "listitem");
    return row;
  });
  return rows.length ? h("div", { class: "set-card handover-members", role: "list", "aria-label": t("teams.who_has_access") }, rows) : null;
}

/** Every member is decided about by the person; whoever loses access never gets the new key. */
async function confirmMembers(vault, copy, signer, nameOf) {
  const chosen = {};
  const compare = mustCompare(copy);
  const compared = h("input", { type: "checkbox" });
  const items = itemsMayBeChanged(copy);
  const agreed = h("input", { type: "checkbox" });
  const list = memberList(copy, nameOf, (m, name) => {
    const select = selectOf([["", t("oldcopy.choose")], ["keep", t("oldcopy.keep")], ["remove", t("oldcopy.remove")]], "", {
      class: "input small-select",
      "aria-label": t("oldcopy.access_of", { person: name }),
    });
    select.addEventListener("change", () => { chosen[m.account] = select.value; });
    return select;
  });
  const done = await formDialog({
    title: t("admin.new_key_title", { vault: vault.name }),
    iconName: "key",
    submit: t("admin.new_key_make"),
    safe: true,
    cls: "wide",
    body: [
      note(t("oldcopy.members_text")),
      managerUnknown(copy) ? banner({ text: t("oldcopy.manager_unknown"), cls: "warn" }) : null,
      items ? banner({ text: t("oldcopy.key_replaced"), cls: "warn" }) : null,
      list,
      (copy.changes || []).map((change) => h("p", { class: "muted", text: t("oldcopy.change", { change: namedChange(change, copy.people, nameOf) }) })),
      compare ? signedBy(copy, signer) : null,
      compare && copy.signer_fingerprint ? h("label", { class: "check" }, compared, t("teams.trust_confirm")) : null,
      items ? h("label", { class: "check" }, agreed, t("oldcopy.items_agree")) : null,
    ],
    onSubmit: async () => {
      const remove = removedOnes(copy, chosen);
      if (!remove) throw new Error(t("oldcopy.undecided"));
      if (compare && !compared.checked) throw invalid(compared, t("oldcopy.compare_first", { person: signer }));
      if (items && !agreed.checked) throw invalid(agreed, t("oldcopy.items_first"));
      await invoke("shared_old_copy_confirm", { key: vault.key, confirm: copy.confirm, itemsMayBeChanged: agreed.checked, remove });
      toast(t("admin.act_rotated", { target: vault.name }));
      return true;
    },
  });
  return !!done;
}
