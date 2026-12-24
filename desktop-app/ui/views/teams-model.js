// Pure member-side logic for Teams and Family (views/teams.js, shared vaults in the vault view, Settings' policy
// rules): roles, an item's vault, sync states, notifications, fingerprints, policy checks, secure send and emergency
// access texts. No DOM and no Tauri (unit-tested in test/teams-model.test.mjs).
//
// Data shapes are the Tauri commands': `VaultRef` `{ id, name, home, kind: "personal" | "org" |
// "direct", role: "manage" | "edit" | "view" | "fill" | null, can_edit, can_reveal }`, items with `vault_id` and `vault`.

import { formatDate, t, tn } from "../i18n.js";
import { handoverAttention } from "./handover-model.js";
import { hasOldCopy } from "./old-copy-model.js";
import { noAccessText } from "./teams-pq-model.js";

export const ROLES = ["manage", "edit", "view", "fill"];

export function roleLabel(role) {
  switch (role) {
    case "manage":
      return t("teams.role_manage");
    case "edit":
      return t("teams.role_edit");
    case "view":
      return t("teams.role_view");
    case "fill":
      return t("teams.role_fill");
    default:
      return "";
  }
}

/**
 * The role shown as this account's own, from the signed one and its overview `row`: where the server takes no members
 * list from the account, a manager reads as what it can still do (`shown_role`). For showing only.
 */
export function shownRole(signed, row) {
  return signed === "manage" && row && row.shown_role ? row.shown_role : signed;
}

/** The own role in open vault `v` (`vault_items_vaults`), as the lists of vaults to choose from show it. */
export function vaultRoleLabel(v) {
  return roleLabel(shownRole(v.role, v));
}

export function roleHint(role) {
  switch (role) {
    case "manage":
      return t("teams.role_manage_hint");
    case "edit":
      return t("teams.role_edit_hint");
    case "view":
      return t("teams.role_view_hint");
    case "fill":
      return t("teams.role_fill_hint");
    default:
      return "";
  }
}

export function orgRoleLabel(role, kind = "team") {
  switch (role) {
    case "owner":
      return t("teams.org_role_owner");
    case "admin":
      return kind === "family" ? t("teams.org_role_manager") : t("teams.org_role_admin");
    case "member":
      return t("teams.org_role_member");
    default:
      return "";
  }
}

export function isOrgManager(role) {
  return role === "owner" || role === "admin";
}

export function orgKindLabel(kind) {
  return kind === "family" ? t("teams.kind_family") : t("teams.kind_team");
}

export function vaultKindLabel(kind, orgKind = null) {
  if (kind === "direct") return t("teams.vault_kind_direct");
  if (kind === "personal") return t("teams.vault_kind_personal");
  if (kind === "emergency") return t("teams.vault_kind_emergency");
  return orgKind === "family" ? t("teams.vault_kind_family") : t("teams.vault_kind_team");
}

export function itemVaultId(item) {
  if (!item) return null;
  if (item.vault_id) return item.vault_id;
  return item.vault && item.vault.id ? item.vault.id : null;
}

/**
 * What the user may do with an item: `edit`, `reveal` (show and copy secrets, history, copy to another vault),
 * `readOnly` (view and fill), `fillOnly` (filled, never shown). An item without a vault allows everything.
 */
export function itemCaps(item) {
  const vault = item && item.vault;
  const fillOnly = !!(item && item.password_hidden) || !!(vault && vault.can_reveal === false);
  const readOnly = fillOnly || !!(vault && vault.can_edit === false) || !!(item && item.read_only);
  return { edit: !readOnly, reveal: !fillOnly, readOnly, fillOnly, role: (vault && vault.role) || null };
}

export function itemRoleNote(item) {
  const caps = itemCaps(item);
  if (caps.fillOnly) return t("teams.item_fill_only");
  if (caps.readOnly) return t("teams.item_view_only");
  return "";
}

export function vaultRoleNote(vault) {
  const caps = itemCaps({ vault });
  if (caps.fillOnly) return t("teams.item_fill_only");
  return caps.readOnly ? t("teams.vault_view_only") : "";
}

export function showVaultNames(vaults) {
  return Array.isArray(vaults) && vaults.length > 1;
}

export function filterByVault(items, vaultId) {
  if (!vaultId) return items;
  return items.filter((i) => itemVaultId(i) === vaultId);
}

export function validVaultFilter(vaultId, vaults) {
  if (!vaultId) return null;
  return (vaults || []).some((v) => v.id === vaultId) ? vaultId : null;
}

export function saveVaultChoices(vaults) {
  const editable = (vaults || []).filter((v) => v && v.can_edit !== false);
  return [...editable.filter((v) => v.home), ...editable.filter((v) => !v.home)];
}

/** The "Save in" vault for a new item: the list's filter vault if editable, else the backend's default, else home, else the first editable. */
export function defaultSaveVault(vaults, filterId = null) {
  const choices = saveVaultChoices(vaults);
  if (!choices.length) return null;
  const filtered = filterId && choices.find((v) => v.id === filterId);
  if (filtered) return filtered.id;
  const marked = choices.find((v) => v.default);
  if (marked) return marked.id;
  return (choices.find((v) => v.home) || choices[0]).id;
}

/**
 * Where "Move to vault" / "Copy to vault" can put `item`: other editable vaults, except a Team's vaults while its password
 * rules turn sharing off (`blocked`). Moving needs the item's own vault editable, copying needs its secrets visible.
 * `[]`: the action isn't offered.
 */
export function shareTargets(item, vaults, mode = "move", blocked = []) {
  const caps = itemCaps(item);
  if (mode === "move" && !caps.edit) return [];
  if (!caps.reveal) return [];
  const from = itemVaultId(item);
  const off = new Set(blocked || []);
  return saveVaultChoices(vaults).filter((v) => v.id !== from && !off.has(v.id));
}

/** [`shareTargets`] of several items: every vault at least one of them can go to, the one for most of them first. */
export function shareTargetsOfAll(items, vaults, mode = "move", blocked = []) {
  const count = new Map();
  for (const item of items) for (const v of shareTargets(item, vaults, mode, blocked)) count.set(v.id, (count.get(v.id) || 0) + 1);
  return saveVaultChoices(vaults).filter((v) => count.has(v.id)).sort((a, b) => count.get(b.id) - count.get(a.id));
}

/** A message for a shared vault's status code (`teams_errors`), or the server's text. */
export function linkedErrorText(error) {
  if (!error) return "";
  switch (error.code) {
    case "no_keyset":
      return t("teams.error_no_keyset");
    case "not_a_member":
      return t("teams.error_not_a_member");
    case "keys_mismatch":
      return t("teams.error_keys_mismatch");
    case "untrusted":
      return t("teams.error_untrusted");
    case "not_confirmed":
      return t("teams.error_not_confirmed");
    case "rollback":
      return t("teams.error_rollback");
    case "read_only_member":
      return t("teams.error_read_only_member");
    case "members_manager_only":
      return t("teams.error_members_manager_only");
    case "subscription_inactive":
      return t("teams.error_subscription_inactive");
    case "account_suspended":
      return t("teams.error_account_suspended");
    case "network":
      return t("teams.error_network");
    default:
      return error.message || t("teams.error_internal");
  }
}

/** Codes that are a state the user can live with (the vault still opens), not a failure. */
const QUIET_ERRORS = new Set(["read_only_member", "subscription_inactive", "members_manager_only"]);

/** A shared vault's state: `{ text, cls }` with `cls` "warn" for a problem. `ago(ms)` words a time. */
export function linkedState(v, ago = (ms) => formatDate(ms)) {
  // With changes made here that didn't go up, both are said: the reason, and that the others don't have them.
  if (v && v.error && !QUIET_ERRORS.has(v.error.code)) return { text: [linkedErrorText(v.error), v.pending && t("settings.changes_pending")].filter(Boolean).join(" · "), cls: "warn" };
  if (v && v.error) return { text: linkedErrorText(v.error), cls: "" };
  if (!v || !v.open) return { text: t("teams.not_opened"), cls: "" };
  if (v.pending) return { text: t("settings.changes_pending"), cls: "" };
  if (v.last_sync_ms) return { text: t("teams.synced_ago", { ago: ago(v.last_sync_ms) }), cls: "" };
  return { text: t("teams.not_synced_yet"), cls: "" };
}

export function sharedVaultLine(v, ago) {
  const parts = [];
  const role = roleLabel(shownRole(v.my_role || (v.vault && v.vault.role), v));
  if (role) parts.push(role);
  if (Number.isFinite(v.members_count)) parts.push(tn("teams.members_count", v.members_count));
  const state = linkedState(v, ago);
  // Somebody lost access and may still have the key. An error of the vault goes first.
  const due = !!v.key_needed && !state.cls;
  if (due) parts.push(t("admin.new_key_needed"));
  else if (state.text) parts.push(state.text);
  return { text: parts.join(" · "), cls: due ? "warn" : state.cls };
}

export function needsTrust(v) {
  return !!(v && v.error && v.error.code === "untrusted");
}

/**
 * What the user's pinned contact keys say about the manager who signed a shared vault's members list:
 * `{ state, text, cls }`, `state` "verified", "not_verified", "changed" (loud warning) or null.
 */
export function signerState(v) {
  switch (v && v.signer_status) {
    case "pinned":
      return { state: "verified", text: t("contacts.verified"), cls: "ok" };
    case "not_verified":
      return { state: "not_verified", text: t("contacts.not_verified"), cls: "warn" };
    case "changed":
      return { state: "changed", text: t("contacts.changed_short"), cls: "warn danger" };
    default:
      return { state: null, text: "", cls: "" };
  }
}

/** The people a command left out until compared (`needs_compare`), changed keys first. */
export function compareList(needs) {
  const list = (Array.isArray(needs) ? needs : needs ? [needs] : []).filter((c) => c && c.account && c.fingerprint);
  return [...list].sort((a, b) => (b.status === "changed") - (a.status === "changed"));
}

/** The notifications in the order they need the user: `[{ kind, title, items }]`, empty groups left out. */
export function notificationGroups(n) {
  const src = n || {};
  const groups = [
    { kind: "confirm", title: t("teams.notif_confirm"), items: src.confirm || [] },
    { kind: "shared", title: t("teams.notif_shared"), items: src.shared_with_you || [] },
    { kind: "waiting", title: t("teams.notif_waiting"), items: src.waiting_for_confirmation || [] },
    { kind: "removed", title: t("teams.notif_removed"), items: src.removed || [] },
  ];
  return groups.filter((g) => g.items.length > 0);
}

export function notificationText(kind, entry, when = (ms) => formatDate(ms), nameOf = (account) => account) {
  const at = (ms) => (ms ? when(ms) : "");
  switch (kind) {
    case "confirm":
      return { title: t("teams.notif_confirm_line", { account: nameOf(entry.account), vault: entry.vault_name }), sub: at(entry.since) };
    case "shared":
      return {
        title: t("teams.notif_shared_line", { name: entry.name, by: nameOf(entry.by) }),
        sub: [roleLabel(entry.role), at(entry.at)].filter(Boolean).join(" · "),
      };
    case "waiting":
      return { title: t("teams.notif_waiting_line", { name: entry.name }), sub: at(entry.since) };
    case "removed":
      return { title: t("teams.notif_removed_line", { name: entry.name, by: nameOf(entry.by) }), sub: at(entry.at) };
    default:
      return { title: "", sub: "" };
  }
}

export function attentionCount(overview) {
  if (!overview || !overview.visible) return 0;
  const n = overview.notifications || {};
  return (overview.invites || []).length
    + passwordNotices(overview.password_policy).length
    + (n.confirm || []).length
    + (n.shared_with_you || []).length
    + (n.removed || []).length
    + (overview.notices || []).length
    + handoverAttention(overview)
    + (overview.vaults || []).filter((v) => needsTrust(v) || hasOldCopy(v)).length
    + (overview.vaults || []).filter((v) => !needsTrust(v) && signerState(v).state === "changed").length
    // Vaults that wait for a stronger sign-in, and open ones that stopped syncing. Offline passes by itself.
    + (overview.held || []).length
    + (overview.vaults || []).filter((v) => v.open && !needsTrust(v) && !hasOldCopy(v) && v.error && v.error.code !== "network" && !QUIET_ERRORS.has(v.error.code)).length
    + ((overview.policy && overview.policy.violations) || []).length
    + (overview.keys && overview.keys.published === false ? 1 : 0);
}

/** A change in the backend's words, which name accounts by their id (`people`), with the names known here. */
export function namedChange(text, people, nameOf) {
  const ids = [...(people || [])].sort((a, b) => b.length - a.length);
  if (!ids.length) return text;
  const any = new RegExp(ids.map((id) => id.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|"), "g");
  return text.replace(any, (id) => nameOf(id) || id);
}

export function noticeLines(notice, nameOf) {
  const lines = [];
  const named = (text) => namedChange(text, notice.people, nameOf);
  if (notice.kept_file) lines.push({ kind: "kept_file", text: t("teams.notice_kept_file", { vault: notice.name }) });
  if (notice.own_key_change_undone) lines.push({ kind: "own_key_undone", text: t("teams.notice_own_key_undone", { vault: notice.name }) });
  if (notice.key_change_failed) {
    // Who left, when this device knows a name for them.
    const listed = notice.left_account ? nameOf(notice.left_account) : "";
    const person = notice.left || (listed !== notice.left_account ? listed : "");
    lines.push({ kind: "key_failed", text: person ? t("teams.notice_key_failed", { person, vault: notice.name }) : t("teams.notice_key_failed_unnamed", { vault: notice.name }) });
  }
  for (const text of notice.reapplied || []) lines.push({ kind: "reapplied", text: t("teams.notice_reapplied", { change: named(text) }) });
  for (const text of notice.dropped || []) lines.push({ kind: "dropped", text: t("teams.notice_dropped", { change: named(text) }) });
  for (const a of notice.not_removed || []) lines.push({ kind: "not_removed", text: t("teams.notice_not_removed", { person: nameOf(a) || a, vault: notice.name }) });
  if (notice.rotated_after_leave) lines.push({ kind: "rotated", text: t("teams.notice_rotated") });
  if ((notice.no_access || []).length) lines.push({ kind: "no_access", text: noAccessText(notice.name, notice.no_access, nameOf) });
  return lines;
}

export function normalizeFingerprint(fp) {
  return String(fp || "").trim().replace(/^sha256:/i, "").replace(/[\s:-]+/g, "").toUpperCase();
}

/** A fingerprint in groups of five characters ("7K3QD M2XPA ..."), as every Passyble app shows it, for reading aloud. */
export function fingerprintGroups(fp) {
  return normalizeFingerprint(fp).match(/.{1,5}/g) || [];
}

export function fingerprintText(fp, perLine = 0) {
  const groups = fingerprintGroups(fp);
  if (!perLine) return groups.join(" ");
  const lines = [];
  for (let i = 0; i < groups.length; i += perLine) lines.push(groups.slice(i, i + perLine).join(" "));
  return lines.join("\n");
}

export function fingerprintsMatch(a, b) {
  const x = normalizeFingerprint(a);
  return x.length > 0 && x === normalizeFingerprint(b);
}

/** Side by side, group by group: `{ groups: [{ expected, typed, match }], complete, match }` (`match`: complete and all equal). */
export function compareFingerprints(expected, typed) {
  const want = fingerprintGroups(expected);
  const got = fingerprintGroups(typed);
  const groups = want.map((g, i) => ({ expected: g, typed: got[i] || "", match: got[i] === g }));
  const complete = got.length >= want.length && want.length > 0;
  return { groups, complete, match: complete && got.length === want.length && groups.every((g) => g.match) };
}

export function strengthName(score) {
  switch (Number(score)) {
    case 0:
      return t("strength.very_weak");
    case 1:
      return t("strength.weak");
    case 2:
      return t("strength.fair");
    case 3:
      return t("strength.good");
    default:
      return t("strength.strong");
  }
}

export function minStrength(policy) {
  const n = Number(policy && policy.master_password_min_strength);
  return Number.isFinite(n) ? Math.max(0, Math.min(4, n)) : 0;
}

/** A new master password against the policy: `{ ok, text }`. `score` null (not known yet) is fine. */
export function strengthCheck(score, policy) {
  const min = minStrength(policy);
  if (score === null || score === undefined || !Number.isFinite(Number(score))) return { ok: true, text: "" };
  const have = strengthName(score);
  if (Number(score) >= min) return { ok: true, text: t("policy.strength_is", { strength: have }) };
  return { ok: false, text: t("policy.strength_too_weak", { strength: have, needed: strengthName(min) }) };
}

export function exportAllowed(status) {
  if (!status) return true;
  if (typeof status.export_allowed === "boolean") return status.export_allowed;
  const eff = status.effective;
  return !(eff && eff.export_allowed === false);
}

export function sharingOutsideAllowed(policy) {
  return !(policy && policy.sharing_outside_allowed === false);
}

export function violationText(v) {
  if (v && v.message) return v.message;
  switch (v && v.rule) {
    case "master_password_strength":
      return t("policy.violation_strength");
    case "auto_lock":
      return t("policy.violation_auto_lock");
    case "two_step":
      return t("policy.violation_two_step");
    default:
      return t("policy.violation_other");
  }
}

/** The rules of a policy as lines for the "Policies" notice: only rules that ask for something. */
export function policyLines(policy, kind = "team") {
  if (!policy) return [];
  const lines = [];
  const min = minStrength(policy);
  if (min > 0) lines.push(t("policy.line_strength", { strength: strengthName(min) }));
  if (kind !== "family") {
    if (policy.max_auto_lock_minutes) lines.push(t("policy.line_auto_lock", { time: durationText(policy.max_auto_lock_minutes) }));
    if (policy.export_allowed === false) lines.push(t("policy.line_no_export"));
    if (policy.require_two_step) lines.push(t("policy.line_two_step"));
    if (policy.sso_required) lines.push(t("policy.line_sso"));
    if (policy.device_approval_required) lines.push(t("policy.line_device_approval"));
  }
  if (policy.sharing_outside_allowed === false) {
    lines.push(kind === "family" ? t("policy.line_no_sharing_outside_family") : t("policy.line_no_sharing_outside"));
  }
  if (kind !== "family" && policy.password_mode === "second_password") lines.push(t("policy.line_second_password"));
  if (kind !== "family" && policy.password_mode === "one_password") lines.push(t("policy.line_one_password"));
  return lines;
}

export function passwordModeLabel(mode) {
  switch (mode) {
    case "second_password":
      return t("admin.password_mode_second");
    case "one_password":
      return t("admin.password_mode_one");
    default:
      return t("admin.password_mode_choice");
  }
}

/** The notices a Team's password rule asks for on this PC: `[{ kind, title, text, vault }]`. */
export function passwordNotices(policy) {
  const p = policy || {};
  if (!p.action_needed) return [];
  if (p.mode === "second_password") {
    return [{ kind: "second", title: p.title || t("password_mode.second_title"), text: p.message || "", vault: p.home || null }];
  }
  if (p.mode !== "one_password") return [];
  return (p.own_password || [])
    .map((v) => ({ kind: "one", title: t("password_mode.one_title"), text: t("password_mode.one_body", { vault: v.name }), vault: v }));
}

export function directShareAllowed(policy) {
  return !(policy && policy.direct_share === false);
}

export function durationText(minutes) {
  const m = Number(minutes) || 0;
  return m >= 60 && m % 60 === 0 ? tn("settings.hours", m / 60) : tn("settings.minutes", m);
}

/** How long a send stays available, in days. */
export const SEND_EXPIRY_DAYS = [1, 3, 7, 30];
export const SEND_VIEWS = [1, 2, 5, 10];

export function sendState(send, now = Date.now()) {
  const expires = Number(send.expires_at) || 0;
  if (expires && expires <= now) return { text: t("send.expired"), cls: "warn", live: false };
  if (send.views_left !== null && send.views_left !== undefined && Number(send.views_left) <= 0) {
    return { text: t("send.no_views_left"), cls: "warn", live: false };
  }
  const parts = [];
  if (expires) {
    const days = Math.ceil((expires - now) / 86400000);
    parts.push(days <= 1 ? t("send.expires_today") : tn("send.expires_in_days", days));
  }
  if (send.views_left !== null && send.views_left !== undefined) parts.push(tn("send.views_left", Number(send.views_left)));
  if (send.has_password) parts.push(t("send.has_password"));
  return { text: parts.join(" · "), cls: "", live: true };
}

/** Wait periods for emergency access, in hours. */
export const EMERGENCY_WAIT_HOURS = [24, 48, 72, 168, 336, 720];

export function waitText(hours) {
  const h = Number(hours) || 0;
  return h >= 24 && h % 24 === 0 ? tn("emergency.wait_days", h / 24) : tn("emergency.wait_hours", h);
}

export function emergencyAccessLabel(access) {
  return access === "full" ? t("emergency.access_full") : t("emergency.access_view");
}

/**
 * An emergency grant's state and what can be done now: `{ text, cls, actions }`, actions among "setup", "approve",
 * "refuse", "accept", "request", "open", "remove". `side`: "owner" (my trusted contacts) or "contact" (people who trust me).
 */
export function emergencyState(grant, side, now = Date.now()) {
  const state = grant.state;
  const actions = [];
  let text;
  let cls = "";
  switch (state) {
    case "invited":
      text = side === "owner" ? t("emergency.state_invited") : t("emergency.state_invited_you");
      if (side === "contact") actions.push("accept");
      break;
    case "accepted":
      text = side === "owner" ? t("emergency.state_accepted_owner") : t("emergency.state_accepted");
      if (side === "owner") {
        cls = "warn";
        actions.push("setup");
      }
      break;
    case "confirmed":
    case "ready":
      text = side === "owner" ? t("emergency.state_ready") : t("emergency.state_ready_contact");
      if (side === "contact") actions.push("request");
      break;
    case "requested": {
      const at = Number(grant.release_at) || 0;
      if (side === "owner") {
        text = at ? t("emergency.state_requested_until", { date: formatDate(at) }) : t("emergency.state_requested");
        cls = "warn";
        actions.push("approve", "refuse");
      } else if (at && at <= now) {
        text = t("emergency.state_available");
        actions.push("open");
      } else {
        text = at ? t("emergency.state_waiting_until", { date: formatDate(at) }) : t("emergency.state_waiting");
      }
      break;
    }
    case "approved":
    case "available":
      text = side === "owner" ? t("emergency.state_approved") : t("emergency.state_available");
      if (side === "contact") actions.push("open");
      break;
    case "refused":
    case "rejected":
      text = t("emergency.state_refused");
      if (side === "contact") actions.push("request");
      break;
    default:
      text = state ? String(state) : "";
  }
  if (side === "owner") actions.push("remove");
  return { text, cls, actions };
}

/**
 * The quantum-resistant line of an emergency access record (`side`: "owner" or "contact"): every granted vault
 * sealed with X-Wing ("Quantum-resistant"); for the owner, a contact still on an older Passyble (waiting) or a grant
 * made again at the next unlock (pending). Null with nothing granted, or from a service that doesn't say.
 */
export function emergencyQuantum(grant, side) {
  const ids = Array.isArray(grant.vault_ids) ? grant.vault_ids : [];
  const quantum = Array.isArray(grant.quantum_vault_ids) ? grant.quantum_vault_ids : null;
  if (!quantum || !ids.length) return null;
  if (ids.every((v) => quantum.includes(v))) return { text: t("quantum.resistant"), cls: "ok" };
  if (side !== "owner") return null;
  if (grant.contact_kem === false) return { text: t("emergency.quantum_waiting", { contact: grant.contact || "" }), cls: "" };
  return { text: t("emergency.quantum_pending"), cls: "" };
}

/**
 * What an admin sees about the organisation's recovery key (`org_admin_recovery_quantum`): `{ text, cls, action }`,
 * `action` "upgrade" (make the quantum-resistant key now) or "compare" (an admin's keys to compare first), or null.
 */
export function recoveryQuantum(s) {
  if (!s) return null;
  if (s.needs_compare && s.needs_compare.length) {
    return { text: t("admin.recovery_quantum_compare"), cls: "warn", action: "compare" };
  }
  switch (s.state) {
    case "quantum": {
      const u = s.upgrade;
      const left = u ? (Number(u.waiting) || 0) + (Number(u.locked_waiting) || 0) : 0;
      if (u && left > 0) {
        const done = Number(u.re_enrolled) || 0;
        return { text: t("admin.recovery_quantum_progress", { done, total: done + left }), cls: "", action: null };
      }
      return { text: t("admin.recovery_quantum"), cls: "ok", action: null };
    }
    case "waiting": {
      const admins = (s.admins || []).filter(Boolean);
      return { text: t("admin.recovery_quantum_waiting", { admins: admins.join(", ") }), cls: "", action: null };
    }
    case "ready":
      if (s.holder === false) return { text: t("admin.recovery_quantum_ready_other"), cls: "", action: null };
      return { text: t("admin.recovery_quantum_ready"), cls: "warn", action: "upgrade" };
    default:
      return null;
  }
}

/** A member's admin recovery row: "Quantum-resistant", or moving to the new key at the next unlock. */
export function recoveryMemberQuantum(r) {
  if (!r || !r.enrolled || !r.quantum) return "";
  return r.upgrade_pending ? t("recoveryadmin.quantum_pending") : t("quantum.resistant");
}

const REQUEST_DAYS = 30;
const requestKey = (kind, who) => `pass.recovery-request.${kind}.${who}`;

/** The admin recovery request `who` sent and still waits for, also after a restart; null when there is none. */
export function savedRequest(kind, who, storage = globalThis.localStorage, now = Date.now()) {
  try {
    const r = JSON.parse(storage.getItem(requestKey(kind, who)) || "null");
    return r && r.requestId && now - r.at < REQUEST_DAYS * 86400000 ? r : null;
  } catch {
    return null;
  }
}

/** Keeps `request` (ids and the comparison code, nothing secret) until it is done; null forgets it. */
export function saveRequest(kind, who, request, storage = globalThis.localStorage, now = Date.now()) {
  try {
    if (request) storage.setItem(requestKey(kind, who), JSON.stringify({ ...request, at: now }));
    else storage.removeItem(requestKey(kind, who));
  } catch {
    // No storage: the request lives as long as the window.
  }
}
