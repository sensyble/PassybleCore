// Pure logic of a shared vault's quantum-resistance line (views/teams.js, the shared vault page): what the line
// says, which members it names and whether "Upgrade now" is offered. No DOM and no Tauri (unit-tested in
// test/teams-pq-model.test.mjs).
//
// `pq` is `shared_vault_info().pq`: `{ quantum_resistant, behind: [account], unsigned: [account], can_upgrade, can_grant,
// known }` (`known`: whether `behind` was checked against the account service; only for managers). In a quantum-resistant
// vault `behind` can't open it, and `unsigned` may still be able to but lose access at the next change of the members.

import { t, tn } from "../i18n.js";

/** At most this many names are spelled out; the rest is "and N more". */
export const NAMES_SHOWN = 3;

/** "Bob, Carol and 2 more": the first `NAMES_SHOWN` accounts and a count of the rest. */
export function namesText(accounts) {
  const list = (accounts || []).filter(Boolean);
  const shown = list.slice(0, NAMES_SHOWN).join(", ");
  const rest = list.length - NAMES_SHOWN;
  return rest > 0 ? tn("teams.pq_names_more", rest, { names: shown }) : shown;
}

/** Who can't open a vault since a change to its members list or key; `nameOf` words an account. */
export function noAccessText(vault, accounts, nameOf = (a) => a) {
  const names = (accounts || []).filter(Boolean).map((a) => nameOf(a) || a);
  return tn("teams.no_access", names.length, { names: namesText(names), vault });
}

/**
 * Before a change to vaults: a sentence for each one whose members may lose access by it. `risks`:
 * `org_overview().at_risk`, `[{ vault_id, vault, members, unsigned }]`; `touches(risk)`: whether the change concerns that
 * vault; `leaving`: the account being removed, whose access is meant to go.
 */
export function riskTexts(risks, nameOf = (a) => a, { touches = () => true, leaving = "" } = {}) {
  return (risks || []).filter(touches).map((r) => {
    const names = (r.unsigned || []).filter((a) => a && a !== leaving).map((a) => nameOf(a) || a);
    return names.length ? tn("teams.may_lose_access", names.length, { names: names.join(", "), vault: r.vault }) : "";
  }).filter(Boolean);
}

/**
 * The status line: `{ state, label, value, cls, icon, upgrade }`. `state`: "resistant" (every member has an
 * X-Wing wrap), "waiting" (quantum-resistant, some members wait for access until they update), "unsigned"
 * (quantum-resistant, some members lose access at the next change unless they open Passyble once), "behind" (not yet,
 * and these members use an older Passyble), "soon" (not yet, but everyone has updated: the next sync upgrades it),
 * "classic" (not yet; a member who doesn't manage the vault doesn't see who holds it back). `upgrade`: offer
 * "Upgrade now". `null` without a status.
 */
export function quantumLine(pq) {
  if (!pq) return null;
  const behind = (pq.behind || []).filter(Boolean);
  if (pq.quantum_resistant) {
    const unsigned = (pq.unsigned || []).filter(Boolean);
    if (!behind.length && !unsigned.length) {
      return { state: "resistant", label: t("teams.pq_resistant"), value: t("teams.pq_resistant_sub"), cls: "ok-text", icon: "shield", upgrade: false };
    }
    return {
      state: behind.length ? "waiting" : "unsigned",
      label: t("teams.pq_resistant"),
      value: [
        behind.length ? tn("teams.pq_waiting", behind.length, { names: namesText(behind) }) : "",
        unsigned.length ? tn("teams.pq_unsigned", unsigned.length, { names: namesText(unsigned) }) : "",
      ].filter(Boolean).join(" "),
      cls: "warn",
      icon: "shield",
      upgrade: false,
    };
  }
  if (!pq.known) {
    return { state: "classic", label: t("teams.pq_not_yet"), value: t("teams.pq_not_yet_sub"), cls: "", icon: "shieldAlert", upgrade: false };
  }
  if (!behind.length) {
    return { state: "soon", label: t("teams.pq_not_yet"), value: t("teams.pq_soon"), cls: "", icon: "shieldAlert", upgrade: !!pq.can_upgrade };
  }
  return {
    state: "behind",
    label: t("teams.pq_not_yet"),
    value: tn("teams.pq_behind", behind.length, { names: namesText(behind) }),
    cls: "warn",
    icon: "shieldAlert",
    upgrade: !!pq.can_upgrade,
  };
}

/**
 * The "New key" confirmation of a shared vault's page: `{ title, text }`, `text` its paragraphs. `gone`: the people it
 * takes out of the members list, every one of them named.
 */
export function newKeyConfirm(vault, gone) {
  const names = (gone || []).filter(Boolean);
  return {
    title: t("admin.new_key_title", { vault }),
    text: [
      names.length ? tn("admin.new_key_takes_out", names.length, { names: names.join(", ") }) : "",
      t("admin.access_rotation_note"),
    ].filter(Boolean),
  };
}

/** The "Upgrade now" confirmation: `{ title, text }`, naming who loses access. */
export function upgradeConfirm(vaultName, pq) {
  const behind = ((pq && pq.behind) || []).filter(Boolean);
  return {
    title: t("teams.pq_upgrade_title", { vault: vaultName }),
    text: behind.length
      ? tn("teams.pq_upgrade_text", behind.length, { names: behind.join(", ") })
      : t("teams.pq_upgrade_text_all"),
  };
}
