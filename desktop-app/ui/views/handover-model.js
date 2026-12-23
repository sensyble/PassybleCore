// What happens to the shared vaults only one member manages when that member leaves a Team (`teams_handover.rs`): the
// pure part, texts from states. Nothing here answers for the person.
import { t } from "../i18n.js";
import { roleLabel } from "./teams-model.js";

const EMPTY = { teams: [], orgs: {}, questions: [], stuck: [], events: [], early: [], unmanaged: [] };

/** `teams_overview().handover`, complete also from an older backend. */
export function handoverOf(overview) {
  return { ...EMPTY, ...((overview && overview.handover) || {}) };
}

/** Whether the service of this Team can hand vaults over. */
export const handsOver = (overview, org) => handoverOf(overview).teams.includes(org);

/** The statuses with which a vault goes to the owner, or will as soon as this device could prepare it. */
const COMING = new Set(["ready", "retry"]);

/** A vault's row on the choice's page: `{ text, cls, compare }`. */
export function vaultState(view, vault) {
  const owner = view.owner;
  if (view.state !== "allow") return { text: t("handover.vault_stays"), cls: "", compare: false };
  switch (vault.status) {
    case "ready": return { text: t("handover.vault_ready", { owner }), cls: "ok", compare: false };
    case "compare": return { text: t("handover.vault_compare", { owner }), cls: "warn", compare: true };
    case "owner_update": return { text: t("handover.vault_owner_update", { owner }), cls: "warn", compare: false };
    case "stays": return { text: t("handover.vault_stays"), cls: "", compare: false };
    default: return { text: t("handover.vault_retry"), cls: "warn", compare: false };
  }
}

/** The choice in one line, for the Teams page. */
export function choiceLine(view) {
  if (view.state === "allow") return t("handover.line_allow", { owner: view.owner });
  if (view.state === "refuse") return t("handover.line_refuse");
  return t("handover.line_not_chosen");
}

/** What the page says above the options: `{ text, cls }`, or null. */
export function choiceNote(view, team) {
  if (view.unsent) return { text: t("handover.unsent"), cls: "warn" };
  if (view.state !== "not_chosen") return null;
  return view.new_owner
    ? { text: t("handover.new_owner", { owner: view.owner, team }), cls: "warn" }
    : { text: t("handover.not_chosen"), cls: "" };
}

/** The Teams still to be asked about, where this account is the only manager of a vault: `[{ org, view }]`. */
export function toChoose(overview) {
  const { orgs } = handoverOf(overview);
  return Object.entries(orgs).filter(([, v]) => v.state === "not_chosen" && (v.vaults || []).length).map(([org, view]) => ({ org, view }));
}

/** What happens to `vaultId` if this account leaves, when it is the only manager; null when it isn't, or not known. */
export function onlyManager(view, vaultId, vault, team) {
  const row = view && (view.vaults || []).find((v) => v.vault_id === vaultId);
  if (!row) return null;
  if (view.state === "not_chosen") return t("handover.only_not_chosen", { vault, team });
  // Refused, or nothing can be prepared for the owner as things are.
  if (!COMING.has(row.status)) return t("handover.only_stays", { vault, team });
  return t("handover.only_allow", { vault, team, owner: view.owner });
}

/**
 * The vaults in the "Leave" dialog: `[{ id, label, goes, why }]`. `kept`: ids the person agreed to leave without a manager
 * because they couldn't be prepared.
 */
export function leaveRows(view, kept = []) {
  return (view.vaults || []).map((v) => ({
    id: v.vault_id,
    label: v.label,
    goes: view.state === "allow" && COMING.has(v.status) && !kept.includes(v.vault_id),
    // Allowed, but something only the person can see to is missing.
    why: view.state === "allow" && ["compare", "owner_update"].includes(v.status) ? vaultState(view, v).text : "",
  }));
}

/**
 * `kept` after `handover_leave` answered that the person didn't leave. When something changed, every vault is shown as it
 * is now and asked about again: one they agreed to leave behind may be ready for the owner meanwhile.
 */
export const keptAfter = (kept, answer) => ((answer.failed || []).length ? kept : []);

/** What `handover_leave` is told the person saw. */
export function shownOnLeave(view, rows) {
  return {
    state: view.state,
    owner_id: view.owner_id,
    to_owner: rows.filter((r) => r.goes).map((r) => r.id),
    stays: rows.filter((r) => !r.goes).map((r) => r.id),
  };
}

export const rowText = (row, owner) => (row.goes ? t("handover.row_to_owner", { vault: row.label, owner }) : t("handover.row_stays", { vault: row.label }));

/** The rows of `org_departure`'s answer. */
export function departureRows(answer) {
  const a = answer || {};
  return [...(a.to_owner || []).map((label) => ({ label, goes: true })), ...(a.unmanaged || []).map((label) => ({ label, goes: false }))];
}

/** "{owner} gets: ..." and "Without a manager: ...", as far as there is something to say. */
export function outcomeLines({ owner = "", to_owner: toOwner = [], unmanaged = [] } = {}) {
  return [
    toOwner.length ? t("handover.outcome_owner", { owner, vaults: toOwner.join(", ") }) : null,
    unmanaged.length ? t("handover.outcome_unmanaged", { vaults: unmanaged.join(", ") }) : null,
  ].filter(Boolean);
}

/**
 * One question before a vault becomes this account's. For a list without a handover it says nothing more about the
 * person than that they signed it and are no longer in it.
 */
export function questionTexts(q, team = "") {
  const left = q.kind === "handover";
  const p = { vault: q.label, person: q.person };
  const warnings = [];
  if (q.person_pin === "changed") warnings.push({ text: t(left ? "handover.ask_person_changed" : "handover.list_person_changed", p), cls: "error" });
  else if (q.person_pin !== "pinned") warnings.push({ text: t(left ? "handover.ask_person_unverified" : "handover.list_person_unverified", p), cls: "warn" });
  if (q.anchored !== true) warnings.push({ text: t("handover.ask_not_anchored"), cls: "warn" });
  if (!q.had_copy) warnings.push({ text: t("handover.ask_no_copy"), cls: "warn" });
  return {
    row: t(left ? "handover.ask_row" : "handover.list_row", p),
    title: t(left ? "handover.ask_title" : "handover.list_title", p),
    text: t(left ? "handover.ask_text" : "handover.list_text", p),
    submit: t(left ? "handover.ask_submit" : "handover.list_submit"),
    warnings,
    note: team ? t("handover.ask_note", { person: q.person, team }) : t("handover.ask_note_no_team", { person: q.person }),
  };
}

/** A member in a question: `{ role, marks: [{ text, cls }] }`. */
export function askMember(m) {
  const marks = [];
  if (m.new && !m.you) marks.push({ text: t("handover.member_new"), cls: "warn" });
  if (!m.you && m.pin === "changed") marks.push({ text: t("handover.member_changed"), cls: "danger" });
  else if (!m.you && m.pin !== "pinned") marks.push({ text: t("handover.member_unverified"), cls: "warn" });
  if (m.unsigned_key) marks.push({ text: t("teams.pq_member_unsigned"), cls: "warn" });
  return { role: roleLabel(m.shown_role || m.role), marks, waiting: m.waiting ? t("handover.member_waiting", { person: m.name }) : "" };
}

export function stuckText(s) {
  if (s.unreadable) return t("handover.stuck_unreadable", { person: s.person, vault: s.label });
  return t(s.give_up ? "handover.stuck_other_list" : "handover.stuck_later", { person: s.person });
}

export function eventText(e) {
  return t(e.kind === "ended" ? "handover.event_ended" : "handover.event_installed", { vault: e.label, person: e.person });
}

/** How many of these need the person, for the badge. */
export function handoverAttention(overview) {
  const h = handoverOf(overview);
  return h.questions.length + h.events.length + h.early.length + h.stuck.filter((s) => s.give_up).length + toChoose(overview).length;
}
