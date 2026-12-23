// Vaults only this account manages, when it leaves a Team: the choice's page, "Leave", and taking over what somebody
// left. The backend (`teams_handover.rs`) acts only on what the person answered here for exactly what they were shown.
import { confirmDialog, errorText, h, holdDialog, icon, invoke, modal, mount, once, settingsGroup, settingsRow, t, toast } from "../lib.js";
import { withFreshSignIn } from "./account-keys.js";
import { askMember, choiceNote, keptAfter, leaveRows, onlyManager, outcomeLines, questionTexts, rowText, shownOnLeave, vaultState } from "./handover-model.js";
import { leaveOrg, openConfirmKeysDialog } from "./teams-dialogs.js";

const button = (label, onClick, cls = "") => h("button", { class: `btn small ${cls}`.trim(), type: "button", on: { click: once(onClick) } }, label);

/** The rows of vaults and who gets them, and what a vault without a manager means. */
export function handoverRows(rows, owner, staysNote) {
  return [
    h("div", { class: "set-card" }, rows.map((r) => settingsRow(r.goes ? "share" : "alert", rowText(r, owner), r.why ? { value: r.why, valueClass: "warn" } : {}))),
    rows.some((r) => !r.goes) && staysNote ? h("p", { class: "muted", text: staysNote }) : null,
  ];
}

/** Compares the Team owner's fingerprint, if it isn't yet. Resolves the new state, or null when nothing changed. */
export async function compareOwner(org, owner) {
  const c = await invoke("handover_owner_keys", { org });
  if (!c) return null;
  return openConfirmKeysDialog({ account: c.account, name: owner, fingerprint: c.fingerprint, changed: c.status === "changed", intro: t("handover.compare_intro", { owner }) },
    async (fingerprint) => {
      const view = await invoke("handover_owner_pin", { org, fingerprint });
      toast(t("contacts.signer_verified_toast", { person: owner }));
      return view || true;
    });
}

/**
 * The page "If you leave {team}". `view`: what the backend answered last; `hooks`: `failed(e)`, `onView(view)` after a
 * change. Nothing is picked before the person picked it.
 */
export function choicePage(org, view, hooks) {
  const body = h("div", { class: "col handover-page" });
  let busy = false;
  const paint = (now, extra = null) => {
    const group = `handover-${Math.random().toString(36).slice(2)}`;
    const { owner } = now;
    let picked = now.state === "not_chosen" ? null : now.state;
    const save = h("button", { class: "btn primary", type: "submit", disabled: true }, t("common.save"));
    const option = (value, title, hint) => {
      const id = `${group}-${value}`;
      return h("label", { class: "setup-choice" },
        h("input", {
          type: "radio",
          name: group,
          value,
          checked: picked === value,
          "aria-describedby": id,
          on: { change: () => { picked = value; save.disabled = busy || picked === now.state; } },
        }),
        h("div", { class: "grow" }, h("div", { class: "t", text: title }), h("div", { class: "hint", id, text: hint })));
    };
    const note = choiceNote(now, org.name);
    const error = h("div", { class: "error-text", role: "alert" });
    const form = h("form", {
      class: "col",
      on: {
        submit: async (e) => {
          e.preventDefault();
          if (!picked || busy || picked === now.state) return;
          busy = true;
          save.disabled = true;
          error.textContent = "";
          try {
            const choice = picked;
            const r = await withFreshSignIn(() => invoke("handover_choose", { org: org.id, choice, ownerId: now.owner_id, revision: now.revision }));
            busy = false;
            const next = r.view || now;
            if (!r.saved) {
              paint(next, t("handover.changed_elsewhere"));
              hooks.onView(next);
              return;
            }
            toast(t(choice === "allow" ? "handover.saved_allow" : "handover.saved_refuse", { owner }));
            paint(next);
            hooks.onView(next);
            if (choice === "allow") await compare(next);
          } catch (err) {
            busy = false;
            save.disabled = false;
            error.textContent = errorText(err);
            hooks.failed(err, { quiet: true });
          }
        },
      },
    },
    h("div", { class: "col setup-choices", role: "radiogroup", "aria-label": t("handover.page_title", { team: org.name }) },
      option("allow", t("handover.allow_title", { owner }), t("handover.allow_text", { owner, team: org.name })),
      option("refuse", t("handover.refuse_title"), t("handover.refuse_text"))),
    error,
    h("div", { class: "row" }, h("span", { class: "spacer" }), save));
    const rows = (now.vaults || []).map((v) => {
      const s = vaultState(now, v);
      return settingsRow("folder", v.label, { value: s.text, valueClass: s.cls, control: s.compare ? button(t("teams.compare"), () => compare(now), "tonal") : null });
    });
    mount(body,
      h("p", { text: t("handover.intro") }),
      extra ? h("div", { class: "banner warn", role: "alert" }, icon("alert"), h("span", { class: "grow", text: extra })) : null,
      note ? h("div", { class: `banner ${note.cls}`.trim(), role: "status" }, icon("info"), h("span", { class: "grow", text: note.text })) : null,
      form,
      now.account_recovery ? h("div", { class: "banner" }, icon("info"), h("span", { class: "grow", text: t("handover.account_recovery", { team: org.name }) })) : null,
      settingsGroup(t("handover.vaults_heading"), rows.length ? rows : [settingsRow("folder", t("handover.no_vaults"), {})]),
      h("p", { class: "muted", text: t("handover.footer") }));
  };
  const compare = async (now) => {
    try {
      const next = await compareOwner(org.id, now.owner);
      if (next && next !== true) {
        paint(next);
        hooks.onView(next);
      }
    } catch (e) {
      hooks.failed(e);
    }
  };
  paint(view);
  return body;
}

/**
 * "Leave {team}?" with what happens to every vault only this account manages. Resolves true once left, "choose" for
 * "Change my choice", else false. `first`: the state just loaded.
 */
export function openLeaveDialog(org, first) {
  return new Promise((resolve) => {
    const title = t("teams.leave_team_title", { name: org.name });
    let result = false;
    const m = modal({ label: title, onClose: () => resolve(result) });
    let view = first;
    let kept = [];
    const close = (value) => { result = value; m.close(); };
    const paint = ({ failed = [], changed = false, message = "" } = {}) => {
      const rows = leaveRows(view, kept);
      const cancel = h("button", { class: "btn", type: "button", text: t("common.cancel"), on: { click: () => close(false) } });
      const leave = async (shownRows) => {
        holdDialog(m.box, true);
        try {
          const r = await withFreshSignIn(() => invoke("handover_leave", { org: org.id, shown: shownOnLeave(view, shownRows) }));
          if (r.left) {
            toast([t("teams.left_org", { name: org.name }), ...outcomeLines(r)].join("\n"), "", outcomeLines(r).length ? 9000 : 0);
            close(true);
            return;
          }
          view = r.view;
          kept = keptAfter(kept, r);
          holdDialog(m.box, false);
          paint({ failed: r.failed || [], changed: !(r.failed || []).length });
        } catch (e) {
          holdDialog(m.box, false);
          paint({ message: errorText(e) });
        }
      };
      const head = h("div", { class: "row" }, h("span", { class: "modal-icon danger" }, icon("logOut")), h("h2", { class: "grow", text: title }));
      if (failed.length) {
        const { owner } = view;
        const missing = view.vaults.filter((v) => v.status !== "ready").map((v) => v.vault_id);
        mount(m.box, head,
          h("div", { class: "banner warn", role: "alert" }, icon("alert"), h("div", { class: "col grow" },
            failed.map((vault) => h("span", { text: t("handover.prepare_failed", { vault, owner, team: org.name }) })))),
          h("p", { class: "muted" }, failed.map((vault) => h("span", { class: "block", text: t("handover.leave_anyway_text", { vault }) }))),
          h("div", { class: "row wrap modal-actions" }, h("span", { class: "spacer" }), cancel,
            h("button", { class: "btn", type: "button", text: t("handover.leave_anyway"), on: { click: () => { kept = missing; leave(leaveRows(view, kept)); } } }),
            h("button", { class: "btn primary", type: "button", text: t("common.try_again"), on: { click: () => leave(rows) } })));
        cancel.focus();
        return;
      }
      mount(m.box, head,
        changed ? h("div", { class: "banner warn", role: "alert" }, icon("alert"), h("span", { class: "grow", text: t("handover.leave_changed") })) : null,
        h("p", { text: t("handover.leave_text") }),
        rows.length ? h("div", { class: "section-title", text: t("handover.vaults_heading") }) : null,
        rows.length ? handoverRows(rows, view.owner, t("handover.stays_note")) : null,
        message ? h("div", { class: "error-text", role: "alert", text: message }) : null,
        h("div", { class: "row wrap modal-actions" }, h("span", { class: "spacer" }), cancel,
          rows.length ? h("button", { class: "btn", type: "button", text: t("handover.change_choice"), on: { click: () => close("choose") } }) : null,
          h("button", { class: "btn primary danger-fill", type: "button", on: { click: () => leave(rows) } }, t("teams.leave_org"))));
      cancel.focus();
    };
    paint();
  });
}

/**
 * Who will have access, before the person takes a vault over (`q`: a question of the overview). Resolves true once it
 * is theirs. "Not now" tells nobody anything. A list that changed meanwhile is shown again, and needs its own answer.
 */
export function openTakeOverDialog(q, { team = "", nameOfTeam = () => team } = {}) {
  return new Promise((resolve) => {
    let done = false;
    const m = modal({ label: questionTexts(q, team).title, cls: "wide", onClose: () => resolve(done) });
    const paint = (now, { changed = false, message = "" } = {}) => {
      const texts = questionTexts(now, now.org ? nameOfTeam(now.org) : "");
      const later = h("button", { class: "btn", type: "button", text: t("common.not_now"), on: { click: () => m.close() } });
      const take = h("button", {
        class: "btn primary",
        type: "button",
        on: {
          click: async () => {
            holdDialog(m.box, true);
            try {
              const r = await invoke("handover_accept", { key: now.key, org: now.id ? now.org : null, id: now.id, confirm: now.confirm });
              holdDialog(m.box, false);
              if (r.question) {
                paint(r.question, { changed: true });
                return;
              }
              done = true;
              toast(now.kind === "handover" ? eventToast(now) : t("handover.list_done", { vault: now.label }), "", 6000);
              m.close();
            } catch (e) {
              holdDialog(m.box, false);
              paint(now, { message: errorText(e) });
            }
          },
        },
      }, texts.submit);
      const banner = (w) => h("div", { class: `banner ${w.cls}` }, icon("shieldAlert"), h("span", { class: "grow", text: w.text }));
      mount(m.box,
        h("div", { class: "row" }, h("span", { class: "modal-icon" }, icon("users")), h("h2", { class: "grow", text: texts.title })),
        changed ? h("div", { class: "banner warn", role: "alert" }, icon("alert"), h("span", { class: "grow", text: t("handover.ask_changed") })) : null,
        h("p", { text: texts.text }),
        texts.warnings.map(banner),
        // Above the list: with many members it would be out of sight while the button isn't.
        h("p", { text: texts.note }),
        h("div", { class: "set-card handover-members", role: "list", "aria-label": t("teams.who_has_access") }, now.members.map((member) => {
          const a = askMember(member);
          const row = settingsRow("user", [
            h("span", { class: "ellipsis selectable", text: member.name }),
            member.you ? h("span", { class: "chip", text: t("teams.you") }) : null,
            a.marks.map((x) => h("span", { class: `chip ${x.cls}`, text: x.text })),
          ], { value: [a.role, a.waiting].filter(Boolean).join(" · ") });
          row.setAttribute("role", "listitem");
          return row;
        })),
        message ? h("div", { class: "error-text", role: "alert", text: message }) : null,
        h("div", { class: "row wrap modal-actions" }, h("span", { class: "spacer" }), later, take));
      later.focus();
    };
    paint(q);
  });
}

const eventToast = (q) => t("handover.event_installed", { vault: q.label, person: q.person });

/** The person gives a handover up. Resolves whether they did. */
export async function giveUpHandover(s) {
  const ok = await confirmDialog({
    title: t("handover.give_up_title", { vault: s.label }),
    text: t("handover.give_up_text", { person: s.person }),
    confirm: t("handover.give_up"),
    iconName: "close",
    danger: true,
  });
  if (!ok) return false;
  await withFreshSignIn(() => invoke("handover_dismiss", { org: s.org, id: s.id }));
  toast(t("handover.given_up", { vault: s.label }));
  return true;
}

/** "Leave" for a Team or a Family. A Team whose service hands vaults over shows first what happens to them. */
export async function leaveWithVaults(org, { done, onChoose }) {
  const view = org.kind === "team" ? await invoke("handover_state", { org: org.id }) : null;
  if (!view) {
    await leaveOrg(org, done);
    return;
  }
  const answer = await openLeaveDialog(org, view);
  if (answer === "choose") onChoose();
  else if (answer && done) done();
}

/** After a vault or a direct share was made: one line about what happens to it when its only manager leaves. */
export async function sayOnlyManager(org, vaultId, name, onChoose) {
  if (!org || org.kind !== "team" || org.role === "owner") return;
  const view = await invoke("handover_state", { org: org.id }).catch(() => null);
  const text = onlyManager(view, vaultId, name, org.name);
  if (text) toast(text, "", 12000, { action: { label: t(view.state === "not_chosen" ? "handover.choose" : "common.open"), icon: "logOut", onClick: onChoose } });
}
