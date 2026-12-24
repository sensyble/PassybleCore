// The pure part of the admin and family manager screens (teams-admin.js). No DOM and no Tauri.
//
// `Grant`: `{ account, role }` | `{ department, role }` | `{ everyone: true, role }`, role "manage" |
// "edit" | "view" | "fill".

import { formatNumber, t, tn } from "../i18n.js";
import { ROLES } from "./teams-model.js";

const PAGE_FULL = 25;

/** A member's key state as the service sends it (`"confirmed"` | `"pending"` | `"none"` and a `fingerprint`), or as an object. */
function memberKeys(m) {
  if (m.keys && typeof m.keys === "object") return m.keys;
  return { confirmed: m.keys === "confirmed", published: m.keys === "confirmed" || m.keys === "pending", fingerprint: m.fingerprint || null };
}

/** `org_members`: who is in, and who was invited (rows of the same list with the status "invited"). */
export function orgPeople(answer) {
  const members = [];
  const invites = [...((answer && answer.invites) || [])];
  for (const m of (answer && answer.members) || []) {
    if (m.status === "invited") {
      invites.push({ invite_id: m.member_id, email: m.email, role: m.role, sent_at: m.sent_at || null, expires_at: m.invite_expires_at || null });
    } else {
      members.push({ ...m, keys: memberKeys(m) });
    }
  }
  return { members, invites };
}

/** `org_departments`: the service answers `{ departments: [...] }`. */
export function orgDepartments(answer) {
  return Array.isArray(answer) ? answer : (answer && answer.departments) || [];
}

/** The overview's shared vaults, with who has access under `access` (the service's `grants`; null when it didn't say). */
export function orgVaults(overview) {
  return ((overview && overview.vaults) || []).map((v) => ({ ...v, access: v.access || v.grants || null }));
}

/** Account ids to e-mail addresses (or names), for lists that carry only the id. */
export function peopleNames(answer) {
  const names = {};
  for (const m of (answer && answer.members) || []) if (m.account_id) names[m.account_id] = m.name || m.email || m.account_id;
  return names;
}

export function seatsText(seats) {
  if (!seats) return "";
  const used = Number(seats.used) || 0;
  if (seats.total === null || seats.total === undefined) return tn("admin.seats_used", used);
  return t("admin.seats_of", { used: formatNumber(used), total: formatNumber(Number(seats.total) || 0) });
}

export function seatsFull(seats) {
  return !!seats && seats.total !== null && seats.total !== undefined && Number(seats.used) >= Number(seats.total);
}

/** The organisation roles `myRole` may give: an owner gives admin or member, an admin member or admin. */
export function orgRoleChoices(myRole) {
  if (myRole === "owner" || myRole === "admin") return ["admin", "member"];
  return [];
}

/**
 * A member's key state: "confirmed", "to_confirm" (an admin compares the fingerprint), "to_compare"
 * (confirmed by the service, not yet compared on this device), "changed" (other keys than the ones
 * compared: a loud warning) or "no_keys".
 */
export function keyState(member) {
  const k = (member && member.keys) || {};
  const pin = member && member.pin;
  if (pin === "changed") return "changed";
  if (k.confirmed) return pin === "not_verified" ? "to_compare" : "confirmed";
  if (k.published || k.fingerprint) return "to_confirm";
  return "no_keys";
}

export const COMPARE_STATES = ["to_confirm", "to_compare", "changed"];

/**
 * What the signed-in manager can do with `member`. Nobody removes or demotes themselves here, and an
 * admin can't change or remove the owner. A family has no departments or password rules.
 */
export function memberActions(member, { me, myRole, kind = "team" } = {}) {
  if (!member || (myRole !== "owner" && myRole !== "admin")) return [];
  const actions = [];
  const self = me && member.account_id === me;
  if (COMPARE_STATES.includes(keyState(member))) actions.push("confirm");
  const protectedOwner = member.role === "owner" && myRole !== "owner";
  if (!self && !protectedOwner && member.role !== "owner") actions.push("role");
  if (kind !== "family") actions.push("departments");
  if (kind !== "family" && !protectedOwner && (member.status || "active") === "active") actions.push("passwords");
  if (myRole === "owner" && !self && member.role === "admin" && (member.status || "active") === "active") actions.push("make_owner");
  if (!self && !protectedOwner) actions.push("remove");
  return actions;
}

export function validEmail(text) {
  return /^[^\s@,;<>"]+@[^\s@,;<>"]+\.[^\s@,;<>"]+$/.test(String(text || "").trim());
}

/** Splits CSV text into rows of cells: quotes, "" inside quotes, commas or semicolons, CRLF. */
export function parseCsv(text) {
  const src = String(text || "").replace(/^﻿/, "");
  // The separator: a semicolon when the first line has more of them than commas (European Excel).
  const firstLine = src.split(/\r?\n/, 1)[0] || "";
  const sep = (firstLine.match(/;/g) || []).length > (firstLine.match(/,/g) || []).length ? ";" : ",";
  const rows = [];
  let row = [];
  let cell = "";
  let quoted = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (quoted) {
      if (c === '"' && src[i + 1] === '"') {
        cell += '"';
        i++;
      } else if (c === '"') {
        quoted = false;
      } else {
        cell += c;
      }
    } else if (c === '"' && cell === "") {
      quoted = true;
    } else if (c === sep) {
      row.push(cell.trim());
      cell = "";
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && src[i + 1] === "\n") i++;
      row.push(cell.trim());
      rows.push(row);
      row = [];
      cell = "";
    } else {
      cell += c;
    }
  }
  if (cell !== "" || row.length) {
    row.push(cell.trim());
    rows.push(row);
  }
  return rows.filter((r) => r.some((c) => c !== ""));
}

const HEADERS = {
  email: /^(e-?mail( address)?|mail|address)$/i,
  name: /^(name|full ?name|display ?name)$/i,
  role: /^(role|org ?role)$/i,
  departments: /^(departments?|groups?|teams?)$/i,
};

/** Reads invite rows from CSV text: a header row names the columns, else the first column holding an address is the e-mail. */
export function csvInviteRows(text) {
  const rows = parseCsv(text);
  if (!rows.length) return [];
  const header = rows[0].map((c) => c.trim());
  const cols = {};
  header.forEach((c, i) => {
    for (const [key, re] of Object.entries(HEADERS)) if (cols[key] === undefined && re.test(c)) cols[key] = i;
  });
  const hasHeader = cols.email !== undefined;
  const body = hasHeader ? rows.slice(1) : rows;
  if (!hasHeader) {
    const idx = rows[0].findIndex((c) => validEmail(c));
    cols.email = idx >= 0 ? idx : 0;
  }
  const seen = new Set();
  return body.map((r, i) => {
    const email = (r[cols.email] || "").trim();
    const roleRaw = cols.role !== undefined ? (r[cols.role] || "").trim().toLowerCase() : "";
    const departments = cols.departments !== undefined
      ? (r[cols.departments] || "").split(/[|,;]/).map((d) => d.trim()).filter(Boolean)
      : [];
    const key = email.toLowerCase();
    let problem = "";
    if (!validEmail(email)) problem = "invalid_email";
    else if (seen.has(key)) problem = "duplicate";
    else if (!["", "member", "admin"].includes(roleRaw)) problem = "bad_role";
    seen.add(key);
    return {
      line: i + 1 + (hasHeader ? 1 : 0),
      email,
      name: cols.name !== undefined ? (r[cols.name] || "").trim() : "",
      role: roleRaw === "admin" ? "admin" : "member",
      // What the file says, for a role Passyble doesn't know.
      roleText: problem === "bad_role" ? roleRaw : "",
      departments,
      problem,
    };
  });
}

/** The good rows as the service reads them: e-mail, role, departments in this order, whatever the file's columns were. */
export function csvForService(rows) {
  const cell = (s) => (/[",;|\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);
  const lines = rows.filter((r) => !r.problem).map((r) => [r.email, r.role, r.departments.join("|")].map(cell).join(","));
  return lines.length ? ["email,role,departments", ...lines].join("\n") : "";
}

const CSV_PROBLEMS = { bad_email: "invalid_email", already_member: "exists", already_invited: "invited" };

/** A row of the service's dry run: `{ line, input, invite, problem }`. */
function csvServiceRow(r) {
  const email = r.email || (r.invite && r.invite.email) || ((parseCsv(r.input)[0] || [])[0] || "");
  return { email, state: r.state || (r.problem ? CSV_PROBLEMS[r.problem] || r.problem : "invite"), message: r.message || "" };
}

/** The preview: the rows read here merged with the service's dry run (`org_invite_csv`). `short`: seats missing for them all. */
export function csvPreview(localRows, service = null) {
  const byEmail = new Map();
  for (const r of ((service && service.rows) || []).map(csvServiceRow)) {
    const key = String(r.email || "").toLowerCase();
    if (!byEmail.has(key)) byEmail.set(key, r);
  }
  const rows = localRows.map((r) => {
    const s = byEmail.get(r.email.toLowerCase());
    const state = r.problem || (s && s.state) || "invite";
    return { ...r, state, text: (s && s.message) || csvStateText(state) };
  });
  return { rows, invite: rows.filter((r) => r.state === "invite").length, short: Math.max(0, Number(service && service.seats_short) || 0) };
}

export function csvStateText(state) {
  switch (state) {
    case "invite":
      return t("admin.csv_state_invite");
    case "exists":
      return t("admin.csv_state_exists");
    case "invited":
      return t("admin.csv_state_invited");
    case "invalid_email":
    case "invalid":
      return t("admin.csv_state_invalid");
    case "duplicate":
      return t("admin.csv_state_duplicate");
    case "over_seats":
      return t("admin.csv_state_over_seats");
    case "bad_role":
      return t("admin.csv_state_bad_role");
    case "unknown_department":
      return t("admin.csv_state_no_department");
    default:
      return String(state || "");
  }
}

/** A Grant's subject as a key: "account:<id>", "department:<id>", "everyone". */
export function grantKey(grant) {
  if (!grant) return "";
  if (grant.everyone) return "everyone";
  if (grant.department !== undefined && grant.department !== null) return `department:${grant.department}`;
  return `account:${grant.account}`;
}

/** The subject of a key, as a Grant without its role. */
export function subjectOf(key) {
  if (key === "everyone") return { everyone: true };
  const at = key.indexOf(":");
  const kind = key.slice(0, at);
  const id = key.slice(at + 1);
  return kind === "department" ? { department: id } : { account: id };
}

/** The role `key` has in `grants`, or null. */
export function grantRole(grants, key) {
  const g = (grants || []).find((x) => grantKey(x) === key);
  return g && ROLES.includes(g.role) ? g.role : null;
}

/** `grants` with `key` set to `role` (null removes it); the order of the others is kept. */
export function setGrant(grants, key, role) {
  const rest = (grants || []).filter((g) => grantKey(g) !== key);
  if (!role) return rest;
  const at = (grants || []).findIndex((g) => grantKey(g) === key);
  const next = { ...subjectOf(key), role };
  if (at < 0) return [...rest, next];
  const out = [...rest];
  out.splice(at, 0, next);
  return out;
}

export function matrixSubjects({ members = [], departments = [], kind = "team" } = {}) {
  const rows = [{ key: "everyone", label: kind === "family" ? t("admin.everyone_family") : t("admin.everyone_team"), sub: "" }];
  if (kind !== "family") {
    for (const d of departments) rows.push({ key: `department:${d.id}`, label: d.name, sub: t("admin.department") });
  }
  for (const m of members) rows.push({ key: `account:${m.account_id}`, label: m.name || m.email || m.account_id, sub: m.name ? m.email || "" : "" });
  return rows;
}

export function changedAccess(before, after) {
  const norm = (grants) => JSON.stringify([...(grants || [])].map((g) => `${grantKey(g)}=${g.role}`).sort());
  const out = [];
  for (const [vaultId, access] of Object.entries(after || {})) {
    if (norm((before || {})[vaultId]) !== norm(access)) out.push({ vaultId, access });
  }
  return out;
}

/**
 * Somebody else changed an access list (`base` to `now`) while `chosen` was picked from `base`. What was picked here
 * stays; the rest follows `now`, so saving never gives back access that was taken away meanwhile. `notes`: per grant
 * key what differs, `{ saved }` (the role stored now, where the pick differs) or `{ was }` (the role before the
 * other change); null is no access.
 */
export function mergeAccess(base, chosen, now) {
  let access = [...(now || [])];
  const notes = {};
  for (const key of new Set([...(base || []), ...(chosen || []), ...(now || [])].map(grantKey))) {
    const was = grantRole(base, key);
    const picked = grantRole(chosen, key);
    const saved = grantRole(now, key);
    if (picked !== was) {
      access = setGrant(access, key, picked);
      if (picked !== saved) notes[key] = { saved };
    } else if (saved !== was) {
      notes[key] = { was };
    }
  }
  return { access, notes };
}

/**
 * Saves the picked lists (`chosen`, by vault id). `state`: `{ base, version, sent }` by vault id, the lists the dialog
 * was opened with, their versions, and the lists it sent without hearing whether they were saved. `sendAll(steps)`,
 * `load()` (the lists saved now, `{ [id]: { access, version } }`) and `isStale(e)` come from the page. Resolves
 * `{ count, left }`, or `{ now }` when somebody else changed a list: that one was not saved.
 */
export async function saveAccess(state, chosen, { sendAll, load, isStale }) {
  let count = 0;
  let last = null;
  for (let again = false; ; again = true) {
    const steps = changedAccess(state.base, chosen).map(({ vaultId, access }) => ({
      cmd: "org_vault_access",
      args: { vaultId, access, accessVersion: state.version[vaultId] },
      start: () => { last = { vaultId, access }; },
      done: () => {
        state.base[vaultId] = access;
        count += 1;
      },
    }));
    try {
      const left = await sendAll(steps);
      return { count, left };
    } catch (e) {
      if (!isStale(e)) {
        if (last) (state.sent[last.vaultId] = state.sent[last.vaultId] || []).push(last.access);
        throw e;
      }
      const now = await load();
      const same = (a, b) => !changedAccess({ v: a }, { v: b }).length;
      // The list may be newer only because of a save from here whose answer or follow-up failed.
      const ours = Object.keys(state.base).every((id) => now[id] && [state.base[id], ...(state.sent[id] || [])].some((list) => same(list, now[id].access)));
      if (!ours || again) return { now };
      for (const id of Object.keys(state.base)) {
        state.base[id] = now[id].access;
        state.version[id] = now[id].version;
      }
    }
  }
}

export function accessSummary(grants, kind = "team") {
  const list = grants || [];
  const everyone = list.find((g) => g.everyone);
  const people = list.filter((g) => !g.everyone && g.account !== undefined && g.department === undefined).length;
  const depts = list.filter((g) => g.department !== undefined && g.department !== null).length;
  const parts = [];
  if (everyone) parts.push(kind === "family" ? t("admin.access_everyone_family") : t("admin.access_everyone_team"));
  if (depts) parts.push(tn("admin.access_departments", depts));
  if (people) parts.push(tn("admin.access_members", people));
  return parts.length ? parts.join(", ") : t("admin.access_none");
}

/** The policy rules an organisation edits, under their `PUT .../policies` names: a Family has two, a Team all of them. */
export function policyFields(kind) {
  return kind === "family"
    ? ["strong_master_password", "share_outside"]
    : [
        "min_password_score",
        "sign_in",
        "max_auto_lock_minutes",
        "export_allowed",
        "share_outside",
        "sso_required",
        "device_approval",
        "send_allowed",
        "emergency_allowed",
        "admin_recovery",
        "password_mode",
      ];
}

export const PASSWORD_MODES = ["choice", "second_password", "one_password"];

/** The choices for one member's password mode: the team's rule (`null`) first, then the three modes. */
export function memberPasswordChoices(teamMode, label) {
  const team = PASSWORD_MODES.includes(teamMode) ? teamMode : "choice";
  return [[null, t("admin.password_mode_team", { mode: label(team) })], ...PASSWORD_MODES.map((m) => [m, label(m)])];
}

/** Whether the Team's single sign-on works; the first source that carries `sso` decides. */
export function ssoReady(...sources) {
  for (const src of sources) {
    if (src && typeof src === "object" && src.sso && typeof src.sso === "object") return src.sso.ready === true;
  }
  return false;
}

export const SIGN_IN_RULES = ["any", "strong", "passkey"];

const ON_BY_DEFAULT = new Set(["export_allowed", "send_allowed"]);

/** The form's values from the service's `policy_settings`; a Family's strong master password is a score of 3 or more. */
export function policyForm(settings, kind) {
  const s = settings || {};
  const form = {};
  for (const key of policyFields(kind)) {
    if (key === "strong_master_password") form[key] = (Number(s.min_password_score) || 0) >= 3;
    else if (key === "min_password_score") form[key] = Number(s[key]) || 0;
    else if (key === "sign_in") form[key] = SIGN_IN_RULES.includes(s[key]) ? s[key] : "any";
    else if (key === "max_auto_lock_minutes") form[key] = Number(s[key]) > 0 ? Number(s[key]) : null;
    else if (key === "password_mode") form[key] = PASSWORD_MODES.includes(s[key]) ? s[key] : "choice";
    else form[key] = key in s ? !!s[key] : ON_BY_DEFAULT.has(key);
  }
  return form;
}

/** What changed between the stored policy and the form, as `org_policies_set`'s `change` (a cleared auto-lock limit is 0). */
export function policyChange(settings, form, kind) {
  const before = policyForm(settings, kind);
  const change = {};
  for (const key of policyFields(kind)) {
    if (!(key in (form || {}))) continue;
    const after = form[key] ?? null;
    if ((before[key] ?? null) === after) continue;
    change[key] = key === "max_auto_lock_minutes" && after === null ? 0 : after;
  }
  return change;
}

export const MAX_AUTO_LOCK = [null, 5, 15, 30, 60, 240];

/** After removing someone: the "change the passwords they could see" items grouped by vault. */
export function offboardSummary(result) {
  const r = result || {};
  const groups = new Map();
  for (const item of r.change_passwords || []) {
    const vault = item.vault || "";
    if (!groups.has(vault)) groups.set(vault, []);
    groups.get(vault).push(item);
  }
  return {
    rotated: r.rotated || [],
    change: [...groups.entries()].map(([vault, items]) => ({ vault, items })),
    // In a Team with handovers the vaults only they managed are named by who has them now.
    transfers: (r.to_owner || []).length || (r.unmanaged || []).length ? [] : r.transfers || [],
    toOwner: r.to_owner || [],
    unmanaged: r.unmanaged || [],
    // What this device couldn't finish: vaults without their new key, vaults another manager has to do, and people
    // whose keys are compared first.
    failed: r.failed || [],
    waiting: r.waiting || [],
    compare: r.needs_compare || [],
    total: (r.change_passwords || []).length,
  };
}

/** The service's event names: the sentence's action when there is one, else a title. */
const EVENTS = {
  group_invite: "member.invited",
  group_invite_sent: "member.invited",
  group_joined: "member.joined",
  org_key_confirmed: "member.confirmed",
  group_member_removed: "member.removed",
  org_offboarded: "member.removed",
  group_left: "member.left",
  group_role_changed: "member.role_changed",
  org_vault_created: "vault.created",
  org_vault_deleted: "vault.deleted",
  org_access_changed: "vault.access_changed",
  org_vault_rotated: "vault.rotated",
  org_handover_released: "vault.handed_over",
  org_vault_unmanaged: "vault.unmanaged",
  org_policy_changed: "policy.changed",
  org_department_created: "department.created",
  org_department_deleted: "department.deleted",
  org_recovery_approved: "recovery.approved",
};

/** What a sentence can't do without: an event missing it shows its title instead. */
const NEEDS_TARGET = /^(member\.(invited|confirmed|removed|role_changed)|vault\.|department\.|recovery\.)/;

function eventTitle(event) {
  switch (event) {
    case "group_invite": case "group_invite_sent": return t("admin.event_invited");
    case "group_invite_resent": return t("admin.event_invite_resent");
    case "group_invite_revoked": return t("admin.event_invite_withdrawn");
    case "group_joined": case "group_created": return t("admin.event_joined");
    case "group_left": return t("admin.event_left");
    case "group_member_removed": case "group_removed_you": case "org_offboarded": case "org_removed": return t("admin.event_removed");
    case "group_role_changed": case "org_owner_transferred": return t("admin.event_role_changed");
    case "group_seats_changed": return t("admin.event_seats");
    case "org_member_bulk_invited": return t("admin.event_bulk_invited");
    case "org_auto_joined": case "org_sso_joined": return t("admin.event_auto_joined");
    case "org_keys_uploaded": return t("admin.event_keys_uploaded");
    case "org_keys_replaced": case "org_keys_upgraded": return t("admin.event_keys_replaced");
    case "org_key_confirmed": return t("admin.event_keys_confirmed");
    case "org_access_changed": return t("admin.event_access_changed");
    case "org_transfer_created": return t("admin.event_transfer_created");
    case "org_transfer_done": return t("admin.event_transfer_done");
    case "org_vault_created": return t("admin.event_vault_created");
    case "org_vault_renamed": return t("admin.event_vault_renamed");
    case "org_vault_deleted": return t("admin.event_vault_deleted");
    case "org_vault_rotated": return t("admin.event_vault_rotated");
    case "org_handover_released": return t("admin.event_handed_over");
    case "org_vault_unmanaged": return t("admin.event_vault_unmanaged");
    case "org_share_created": return t("admin.event_share_created");
    case "org_department_created": return t("admin.event_department_created");
    case "org_department_renamed": return t("admin.event_department_renamed");
    case "org_department_deleted": return t("admin.event_department_deleted");
    case "org_department_member_added": return t("admin.event_department_member_added");
    case "org_department_member_removed": return t("admin.event_department_member_removed");
    case "org_policy_changed": case "org_policy_access_held": case "org_policy_sso_off": case "org_policy_member_password_mode": return t("admin.event_policy_changed");
    case "org_renamed": return t("admin.event_renamed");
    case "org_emergency_added": return t("admin.event_emergency_added");
    case "org_emergency_removed": return t("admin.event_emergency_removed");
    case "sign_in": case "app_signed_in": return t("admin.event_signed_in");
    default: return String(event || "").startsWith("org_domain") ? t("admin.event_domain") : t("admin.event_other");
  }
}

/**
 * `org_activity` for the screen: `events` as `{ at, action, title, actor, target }`, `next` the `before` of an older
 * page (null when this one looks like the last). Names of vaults and departments come from `vaults` and `departments`.
 * An event is the service's, also as the app passes it on: `at`, `action` and `data` (its `detail`) added, `target` the
 * vault's or department's name where `action` is about one.
 */
export function orgActivity(answer, { vaults = [], departments = [] } = {}) {
  const raw = (answer && answer.events) || [];
  const events = raw.map((e) => {
    if (!e.event) return e;
    const d = [e.data, e.detail].find((x) => x && typeof x === "object") || {};
    const named = /^(vault|department)\./.test(e.action || "");
    const person = named ? "" : e.target || "";
    const vault = vaults.find((v) => v.id === (e.vault || d.vault));
    const dep = departments.find((x) => x.id === d.department);
    const thing = d.label || d.name || (named && e.target) || (vault && (vault.label || vault.name)) || (dep && dep.name) || "";
    const action = EVENTS[e.event] || "";
    const target = /^(vault|department)\./.test(action) ? thing : person || thing;
    return { at: e.at || e.ts, action: action && (target || !NEEDS_TARGET.test(action)) ? action : "", title: eventTitle(e.event), actor: e.actor || "", target, more: person && target !== person ? person : "" };
  });
  const last = raw[raw.length - 1];
  const next = answer && answer.next !== undefined ? answer.next : raw.length >= PAGE_FULL && last ? last.ts : null;
  return { events, next: next || null };
}

/** An activity event as a sentence; one without a sentence of its own shows its title and what it was about. */
export function activityText(e) {
  const actor = e.actor || t("admin.activity_someone");
  const target = e.target || "";
  switch (e.action) {
    case "member.invited":
      return t("admin.act_invited", { actor, target });
    case "member.joined":
      return t("admin.act_joined", { actor });
    case "member.confirmed":
      return t("admin.act_confirmed", { actor, target });
    case "member.removed":
      return t("admin.act_removed", { actor, target });
    case "member.left":
      return t("admin.act_left", { actor });
    case "member.role_changed":
      return t("admin.act_role_changed", { actor, target });
    case "vault.created":
      return t("admin.act_vault_created", { actor, target });
    case "vault.deleted":
      return t("admin.act_vault_deleted", { actor, target });
    case "vault.access_changed":
      return t("admin.act_access_changed", { actor, target });
    case "vault.rotated":
      return t("admin.act_rotated", { target });
    case "vault.handed_over":
      return t("admin.act_handed_over", { target });
    case "vault.unmanaged":
      return t("admin.act_vault_unmanaged", { target });
    case "policy.changed":
      return t("admin.act_policy_changed", { actor });
    case "department.created":
      return t("admin.act_department_created", { actor, target });
    case "department.deleted":
      return t("admin.act_department_deleted", { actor, target });
    case "recovery.approved":
      return t("admin.act_recovery_approved", { actor, target });
    default:
      return [e.title || t("admin.event_other"), [target, e.more].filter(Boolean).join(", ")].filter(Boolean).join(": ");
  }
}

/** The line under an activity event: who did it, when the text above doesn't say so. */
export function activityActor(e) {
  return !e.action && e.actor && e.actor !== e.target ? e.actor : "";
}
