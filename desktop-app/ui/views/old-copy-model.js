// A shared vault whose file is older than the one this account's devices know (`share.members_rollback`): the pure part
// of its dialogs, texts from the facts of `shared_old_copy` (Core's `OldCopyPreview`, with `own_file`: the copy is the
// file in the app's own data folder, which only this device writes). What Core can't know is said as not known, and
// nothing is answered for the person.
import { formatDateTime, t, tn } from "../i18n.js";
import { askMember } from "./handover-model.js";

/** `old_copy`: this version of the backend can show what was offered. */
export const hasOldCopy = (v) => !!(v && v.old_copy && v.error && v.error.code === "rollback");

/** What the file says about itself, one line each. */
export function oldCopyFacts(copy) {
  return [
    Number.isFinite(copy.lists_behind) && copy.lists_behind > 0 ? tn("oldcopy.behind", copy.lists_behind) : t("oldcopy.behind_unknown"),
    copy.written_at ? t("oldcopy.written", { date: formatDateTime(copy.written_at) }) : null,
  ].filter(Boolean);
}

/** Whether somebody who left could have changed items in the copy: said, and agreed to before a new key is made. */
export const itemsMayBeChanged = (copy) => copy.key_replaced_since !== false && copy.own_file !== true;

/** `[{ text, cls }]`, the worst first. `signer`: the name of who signed the members list. */
export function oldCopyWarnings(copy, signer) {
  const list = [];
  if (copy.signer_status === "changed") list.push({ text: t("contacts.changed_warning", { person: signer }), cls: "error" });
  if (copy.accepted_before !== true) list.push({ text: t("oldcopy.not_accepted", { person: signer }), cls: "error" });
  if (itemsMayBeChanged(copy)) list.push({ text: t("oldcopy.key_replaced"), cls: "warn" });
  return list;
}

/** Whether a new key can be made from this copy at all (`can_confirm`: "yes", "no", "unknown"). */
export const canConfirm = (copy) => copy.can_confirm === "yes" || copy.can_confirm === "unknown";

/** Nobody can tell whether the person still manages the vault: a released version wrote what this account remembers. */
export const managerUnknown = (copy) => copy.can_confirm === "unknown";

/** Whether the fingerprint of who signed the list has to be compared before a new key is made from it. */
export const mustCompare = (copy) => copy.accepted_before !== true || copy.signer_status !== "pinned";

/** The members to decide about: everybody but the person. Nobody is chosen beforehand. */
export const toDecide = (copy) => (copy.members || []).filter((m) => !m.you);

/** A member's marks and what they can do: `{ role, marks, waiting }`. */
export function oldCopyMember(m) {
  const a = askMember({ ...m, new: false, waiting: m.waiting && !m.unusable_key });
  if (!m.unusable_key) return a;
  return { ...a, marks: [...a.marks, { text: t("oldcopy.member_unusable"), cls: "warn" }], waiting: t("oldcopy.member_unusable_sub", { person: m.name }) };
}

/** `chosen`: account to "keep" or "remove". The accounts that lose access, or null while somebody isn't decided about. */
export function removedOnes(copy, chosen) {
  const members = toDecide(copy);
  if (!members.every((m) => ["keep", "remove"].includes(chosen[m.account]))) return null;
  return members.filter((m) => chosen[m.account] === "remove").map((m) => m.account);
}
