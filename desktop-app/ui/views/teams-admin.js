// The admin screen of a Team and the family manager screen of a Family: seats and billing (on the website, no prices in
// the app), members (roles, key confirmation by comparing fingerprints, departments, offboarding), invitations (one,
// or a CSV with a preview), departments (Teams), shared vaults and the access matrix, policies, admin recovery
// approvals (Teams) and the activity log. One section at a time, listed in the sidebar as in Settings; the first one has
// who waits for a manager. Logic in admin-model.js.

import { agoText, confirmDialog, errorText, formatDate, formatDateTime, h, icon, invalid, invoke, loadingRow, modal, mount, once, settingsGroup, settingsRow, t, tn, toast } from "../lib.js";
import {
  accessSummary,
  activityActor,
  activityText,
  csvForService,
  csvInviteRows,
  csvPreview,
  grantRole,
  keyState,
  matrixSubjects,
  MAX_AUTO_LOCK,
  memberActions,
  memberPasswordChoices,
  mergeAccess,
  offboardSummary,
  orgActivity,
  orgDepartments,
  orgPeople,
  orgRoleChoices,
  orgVaults,
  PASSWORD_MODES,
  peopleNames,
  policyChange,
  policyFields,
  policyForm,
  saveAccess,
  seatsFull,
  seatsText,
  setGrant,
  SIGN_IN_RULES,
  ssoReady,
  validEmail,
} from "./admin-model.js";
import { withFreshSignIn } from "./account-keys.js";
import { departureRows, outcomeLines } from "./handover-model.js";
import { handoverRows, leaveWithVaults, sayOnlyManager } from "./teams-handover.js";
import { compareFirst, formDialog, labelled, openConfirmKeysDialog, openNeedsCompareDialog, riskBanners, selectOf } from "./teams-dialogs.js";
import { noAccessText, riskTexts } from "./teams-pq-model.js";
import { compareList, durationText, fingerprintText, orgKindLabel, orgRoleLabel, passwordModeLabel, recoveryQuantum, roleLabel, ROLES, strengthName } from "./teams-model.js";

function rowButton(label, onClick, cls = "") {
  return h("button", { class: `btn small ${cls}`.trim(), type: "button", on: { click: once(onClick) } }, label);
}

function retryRow(text, retry) {
  return settingsRow("alert", text, { valueClass: "warn", control: rowButton(t("common.try_again"), retry) });
}

const toggle = (checked) => h("input", { type: "checkbox", checked: !!checked });

const vaultId = (v) => v.vault_id || v.id;
const vaultName = (v) => v.label || v.name || vaultId(v);

export class OrgAdminView {
  /**
   * `org`: `account_status().orgs[]`. `hooks`: `me` (the user's account id), `onChanged()`, `onLeft()`, `onOpenItem(id)`,
   * `onSections(sections, current)` (`[{ key, label }]`, for the sidebar), `onError(e, retry)`. `options.confirm`: an
   * account to open the confirmation for once loaded; `options.section`: the section shown first. `options.dialogOnly`:
   * no page, only its dialogs over another one (`changeAccess`).
   */
  constructor(el, org, hooks, options = {}) {
    this.el = el;
    this.org = org;
    this.hooks = hooks;
    this.pendingConfirm = options.confirm || null;
    this.sectionKey = options.section || null;
    this.destroyed = false;
    this.events = [];
    this.next = null;
    this.running = new Set();
    if (options.dialogOnly) return;
    mount(el, loadingRow());
    this.reload();
  }

  /** Who has access to shared vault `id`, over the page that is open: the same table as under Shared vaults. */
  async changeAccess(id) {
    this.data = await this.load();
    const v = this.data.vaults.find((x) => vaultId(x) === id && x.access);
    if (!v) throw new Error(t("errors.teams_access_changed"));
    await this.accessMatrix([v]);
  }

  /** Whether the policies were changed and not saved. */
  unsaved() {
    return !!this.policyEdit && Object.keys(this.policyEdit()).length > 0;
  }

  /** A change on the service; it may ask for a fresh sign-in in the browser first. */
  async send(cmd, args = {}) {
    const r = await withFreshSignIn(() => invoke(cmd, { org: this.org.id, ...args }));
    // A removal says it in its result.
    if (cmd !== "org_offboard") this.sayNoAccess(r);
    return r;
  }

  /** Members a change here left without access, said at once; the Teams page keeps it as a notice. */
  sayNoAccess(r) {
    for (const text of this.noAccessLines(r)) toast(text, "", 20000);
  }

  noAccessLines(r) {
    const names = peopleNames(this.data);
    return ((r && r.no_access) || []).map((n) => noAccessText(n.vault, n.accounts, (a) => names[a]));
  }

  /** Members who may lose access by a change to the vaults `touches` picks, for its confirmation (`riskTexts`). */
  risks(touches, leaving = "") {
    const names = peopleNames(this.data);
    return riskTexts((this.data.overview || {}).at_risk, (a) => names[a], { touches, leaving });
  }

  /** The vaults one of `keys` (`department:...`, `account:...`, `everyone`) is given access to. */
  risksOf(keys) {
    const given = new Set(this.data.vaults.filter((v) => keys.some((k) => grantRole(v.access, k))).map(vaultId));
    return this.risks((r) => given.has(r.vault_id));
  }

  destroy() {
    this.destroyed = true;
  }

  get family() {
    return this.org.kind === "family";
  }

  failed(e, retry) {
    if (this.hooks.onError) this.hooks.onError(e, retry);
    else toast(errorText(e), "error");
  }

  /** Everything the page shows, as the service has it now. */
  async load() {
    const org = this.org.id;
    const [overview, members, policies, departments] = await Promise.all([
      invoke("org_overview", { org }),
      invoke("org_members", { org }),
      invoke("org_policies", { org }).catch((e) => ({ failed: errorText(e) })),
      this.family ? [] : invoke("org_departments", { org }).catch(() => null),
    ]);
    const { members: people, invites } = orgPeople(members);
    return { overview, members: people, invites, departments: orgDepartments(departments || overview), vaults: orgVaults(overview), policies };
  }

  async reload({ quiet = false } = {}) {
    const seq = this.reloadSeq = (this.reloadSeq || 0) + 1;
    const old = () => this.destroyed || seq !== this.reloadSeq;
    try {
      const data = await this.load();
      if (old()) return;
      this.data = data;
      // The role may have changed meanwhile (the ownership was handed over).
      if (data.overview && data.overview.role) this.org = { ...this.org, role: data.overview.role };
    } catch (e) {
      if (old()) return;
      if (!quiet || !this.data) mount(this.el, retryRow(errorText(e), () => this.reload()));
      return;
    }
    this.render();
    if (!this.events.length) this.loadActivity();
    if (this.pendingConfirm) {
      const who = this.pendingConfirm;
      this.pendingConfirm = null;
      const m = this.data.members.find((x) => x.account_id === who || x.email === who);
      if (m) this.confirm(m);
    }
  }

  changed() {
    this.reloading = this.reload({ quiet: true });
    this.loadActivity();
    if (this.hooks.onChanged) this.hooks.onChanged();
  }

  async run(cmd, args, done) {
    // A second click while the first one runs changes nothing.
    const key = JSON.stringify([cmd, args]);
    if (this.running.has(key)) return null;
    this.running.add(key);
    try {
      const r = await this.send(cmd, args);
      if (done) done(r);
      this.changed();
      this.needsCompare(r && r.needs_compare);
      return r;
    } catch (e) {
      this.failed(e);
      return null;
    } finally {
      this.running.delete(key);
    }
  }

  /**
   * Several changes one after the other, `[{ cmd, args, done, start? }]`. When one fails, the ones before it stay done
   * (`done()` ran, the page reloads) and the error goes to the dialog. Resolves the people left out of access.
   */
  async sendAll(steps) {
    const left = [];
    let sent = 0;
    try {
      for (const s of steps) {
        if (s.start) s.start();
        const r = await this.send(s.cmd, s.args);
        s.done();
        sent += 1;
        left.push(...((r && r.needs_compare) || []));
      }
    } finally {
      if (sent) this.changed();
    }
    return left;
  }

  render() {
    const d = this.data;
    const features = (d.overview && d.overview.features) || {};
    // A Family's members may opt in their account key; a Team needs its policy.
    const recovery = this.family || features.admin_recovery !== false;
    this.recoveryWaits = h("div", { class: "set-card", hidden: true });
    this.sections = [
      ["overview", this.family ? t("admin.family_title") : t("admin.team_title"), [this.waitingGroup(d), this.recoveryWaits, this.orgGroup(d.overview)]],
      ["members", this.family ? t("admin.family_members") : t("admin.members"), [this.membersGroup(d), this.invitesGroup(d.invites), this.transfersGroup(d.overview)]],
      this.family ? null : ["departments", t("admin.departments"), [this.departmentsGroup(d)]],
      ["vaults", t("admin.shared_vaults"), [this.vaultsGroup(d)]],
      ["policies", t("admin.policies"), [this.policiesGroup(d.policies)]],
      recovery ? ["recovery", t("admin.recovery"), [this.recoveryGroup()]] : null,
      ["activity", t("admin.activity"), [this.activityGroup()]],
    ].filter(Boolean).map(([key, label, groups]) => ({ key, label, el: h("div", { class: "settings", dataset: { section: key } }, groups) }));
    mount(this.el, this.sections.map((s) => s.el), this.policyBar());
    this.showSection(this.sectionKey, { quiet: true });
  }

  /** Shows one section (the first when `key` names none). All stay in the page: what was picked in Policies is kept. */
  showSection(key, { quiet = false } = {}) {
    const list = this.sections;
    if (!list) return;
    const current = list.some((s) => s.key === key) ? key : list[0].key;
    const same = current === this.sectionKey;
    this.sectionKey = current;
    for (const s of list) s.el.hidden = s.key !== current;
    // Drawn again after a change: the page stays where it was scrolled to.
    if (this.hooks.onSections) this.hooks.onSections(list.map(({ key: k, label }) => ({ key: k, label })), current, { stay: quiet && same });
    this.paintPolicyBar();
  }

  /**
   * The policies' Save bar, always in sight: nothing applies before Save. Quiet on their page until something changed;
   * with unsaved changes it comes along to the Team's other pages and says where they are.
   */
  policyBar() {
    this.policyNote = h("span", { class: "policy-note", role: "status" });
    this.policyDiscard = h("button", { class: "btn", type: "button", text: t("editor.discard_confirm"), on: { click: () => {
      this.policyEdit = null;
      this.render();
    } } });
    this.policySave = h("button", { class: "btn primary", type: "button", text: t("admin.policy_save"), on: { click: () => this.savePolicies() } });
    return this.policyFoot = h("div", { class: "row sticky-actions policy-bar", hidden: true }, this.policyNote, h("span", { class: "spacer" }), this.policyDiscard, this.policySave);
  }

  paintPolicyBar() {
    if (!this.policyFoot) return;
    const here = this.sectionKey === "policies";
    const unsaved = this.unsaved();
    this.policyFoot.hidden = !unsaved && !(here && this.policyEdit);
    this.policyNote.textContent = unsaved ? t(here ? "admin.policy_unsaved" : "admin.policy_unsaved_there") : "";
    this.policyDiscard.hidden = !unsaved;
    this.policySave.disabled = !unsaved || !!this.policySaving;
    this.policySave.title = unsaved ? "" : t("settings.no_changes");
  }

  async savePolicies() {
    const change = this.policyEdit ? this.policyEdit() : {};
    if (!Object.keys(change).length || this.policySaving) return;
    this.policySaving = true;
    this.paintPolicyBar();
    await this.run("org_policies_set", { change }, () => {
      this.policyEdit = null;
      toast(t("admin.policy_saved"));
    });
    this.policySaving = false;
    this.paintPolicyBar();
  }

  /** The members whose keys a manager compares first: nothing is shared with them until then. */
  waitingGroup(d) {
    const list = d.members.filter((m) => memberActions(m, { me: this.hooks.me, myRole: this.org.role, kind: this.org.kind }).includes("confirm"));
    if (!list.length) return null;
    return settingsGroup(t("teams.pending_confirmation"), list.map((m) => settingsRow("clock", m.name || m.email || m.account_id, {
      value: keyState(m) === "changed" ? t("contacts.changed_row") : m.name && m.email ? m.email : null,
      valueClass: keyState(m) === "changed" ? "warn danger" : "",
      control: rowButton(t("admin.confirm"), () => this.confirm(m), "tonal"),
    })), { sub: t("admin.waiting_sub") });
  }

  /** Open recovery requests, said in the first section too. */
  paintRecoveryWaits(count) {
    if (!this.recoveryWaits) return;
    this.recoveryWaits.hidden = !count;
    mount(this.recoveryWaits, count
      ? settingsRow("lifeBuoy", tn("admin.recovery_waiting", count), { control: rowButton(t("common.open"), () => this.showSection("recovery"), "tonal") })
      : null);
  }

  orgGroup(o) {
    const seats = (o && o.seats) || null;
    return settingsGroup(this.family ? t("admin.family_title") : t("admin.team_title"), [
      settingsRow(this.family ? "heart" : "building", this.org.name, {
        value: [orgKindLabel(this.org.kind), orgRoleLabel(this.org.role, this.org.kind)].join(" · "),
      }),
      seats ? settingsRow("users", t("admin.seats"), { value: seatsText(seats), valueClass: seatsFull(seats) ? "warn" : "" }) : null,
      this.org.role === "owner"
        ? settingsRow("external", t("admin.billing"), {
            value: t("admin.billing_sub"),
            control: rowButton(t("admin.billing_open"), () => invoke("org_billing_open", { org: this.org.id }).catch((e) => this.failed(e))),
          })
        : settingsRow("logOut", this.family ? t("teams.leave_family") : t("teams.leave_team"), {
            value: t("teams.leave_org_sub"),
            control: rowButton(t("teams.leave_org"), () => leaveWithVaults(this.org, {
              done: () => { if (this.hooks.onLeft) this.hooks.onLeft(); },
              onChoose: () => { if (this.hooks.onChoose) this.hooks.onChoose(); },
            }).catch((e) => this.failed(e))),
          }),
    ], { sub: this.family ? t("admin.family_sub") : t("admin.team_sub") });
  }

  membersGroup(d) {
    const deptName = (id) => (d.departments.find((x) => x.id === id) || {}).name || "";
    const rows = d.members.map((m) => {
      const actions = memberActions(m, { me: this.hooks.me, myRole: this.org.role, kind: this.org.kind });
      const ks = keyState(m);
      const controls = [];
      if (actions.includes("confirm")) controls.push(rowButton(t("admin.confirm"), () => this.confirm(m), "tonal"));
      const more = actions.filter((a) => a !== "confirm");
      if (more.length) {
        const btn = h("button", { class: "btn icon ghost small", type: "button", title: t("admin.member_options", { person: m.name || m.email }), "aria-label": t("admin.member_options", { person: m.name || m.email }), "aria-haspopup": "menu" }, icon("more"));
        btn.addEventListener("click", () => this.memberMenu(m, more, btn));
        controls.push(btn);
      }
      const value = [
        orgRoleLabel(m.role, this.org.kind),
        (m.departments || []).map(deptName).filter(Boolean).join(", "),
        ks === "to_confirm" ? t("admin.key_to_confirm")
          : ks === "to_compare" ? t("contacts.compare_row")
          : ks === "changed" ? t("contacts.changed_row")
          : ks === "no_keys" ? t("admin.key_none") : "",
        m.password_mode ? passwordModeLabel(m.password_mode) : "",
        m.second_password ? t("admin.member_second_password") : "",
      ].filter(Boolean).join(" · ");
      return settingsRow(m.role === "owner" || m.role === "admin" ? "shield" : "user", [
        h("span", { class: "ellipsis", text: m.name || m.email || m.account_id }),
        m.account_id === this.hooks.me ? h("span", { class: "chip", text: t("teams.you") }) : null,
      ], {
        value,
        valueClass: ks === "changed" ? "warn danger" : ks === "to_confirm" || ks === "to_compare" ? "warn" : "",
        valueTitle: m.email || null,
        info: m.keys && m.keys.fingerprint ? t("teams.member_fingerprint", { fingerprint: fingerprintText(m.keys.fingerprint) }) : null,
        control: controls,
      });
    });
    const seats = d.overview && d.overview.seats;
    const buttons = h("div", { class: "row wrap" }, h("span", { class: "spacer" }),
      // The service takes a file for a Team only.
      this.family ? null : rowButton(t("admin.invite_csv"), () => this.inviteCsv()),
      rowButton(t("admin.invite"), () => this.invite(), "tonal"));
    return h("div", { class: "col" },
      settingsGroup(this.family ? t("admin.family_members") : t("admin.members"), rows.length ? rows : [settingsRow("users", t("admin.no_members"), {})], {
        sub: seats && seatsFull(seats) ? t("admin.seats_full_sub") : null,
      }),
      buttons);
  }

  memberMenu(m, actions, anchor) {
    const entries = [];
    if (actions.includes("role")) entries.push(["shield", t("admin.change_role"), () => this.changeRole(m)]);
    if (actions.includes("departments")) entries.push(["users", t("admin.member_departments"), () => this.memberDepartments(m)]);
    if (actions.includes("passwords")) entries.push(["lock", t("admin.member_passwords"), () => this.memberPasswords(m)]);
    if (actions.includes("make_owner")) entries.push(["swap", t("admin.make_owner"), () => this.makeOwner(m)]);
    if (actions.includes("remove")) entries.push(["logOut", this.family ? t("admin.remove_family") : t("admin.remove"), () => this.offboard(m), "danger"]);
    popupMenu(entries, anchor, t("admin.member_options", { person: m.name || m.email }));
  }

  async makeOwner(m) {
    const person = m.name || m.email;
    const ok = await confirmDialog({
      title: t("admin.make_owner_title", { person }),
      text: this.family ? t("admin.make_owner_text_family", { person }) : t("admin.make_owner_text", { person }),
      confirm: t("admin.make_owner"),
      iconName: "swap",
      safe: true,
    });
    if (!ok) return;
    await this.run("org_transfer_owner", { accountId: m.account_id }, () => toast(t("admin.owner_transferred", { person })));
  }

  confirm(m) {
    openConfirmKeysDialog({ account: m.account_id, name: m.name || m.email, fingerprint: m.keys && m.keys.fingerprint, changed: keyState(m) === "changed", effect: t("admin.confirm_effect", { person: m.name || m.email }),
      risks: this.risksOf(["everyone", `account:${m.account_id}`, ...(m.departments || []).map((id) => `department:${id}`)]) },
      (fingerprint) => this.confirmKeys(m.account_id, m.name || m.email, fingerprint));
  }

  async confirmKeys(account, person, fingerprint) {
    const r = await invoke("org_confirm", { org: this.org.id, accountId: account, fingerprint });
    toast(tn("admin.confirmed", (r && r.vaults_updated) || 0, { person: person || account }));
    this.sayNoAccess(r);
    this.changed();
    return r;
  }

  /**
   * The people an access change left out (`needs_compare`): comparing each one confirms and pins them (`org_confirm`),
   * which gives them their access.
   */
  needsCompare(list, onCompared = null) {
    if (!list || !list.length) return;
    const names = peopleNames(this.data);
    openNeedsCompareDialog(list, {
      names,
      onCompare: async (c, fingerprint) => {
        const r = await this.confirmKeys(c.account, names[c.account], fingerprint);
        if (onCompared) onCompared(c.account);
        return r;
      },
    });
  }

  /** `applyAgain` for the vault `id`, after naming who may lose access by it. Resolves false when the person cancels. */
  async newKey(id, vault) {
    const risks = this.risks((r) => r.vault_id === id);
    const ok = !risks.length || (await confirmDialog({ title: t("admin.new_key_title", { vault }), text: riskBanners(risks), confirm: t("admin.new_key_make"), iconName: "key", safe: true }));
    return ok && this.applyAgain(id);
  }

  /**
   * Gives the open vaults their people again as the service has them now (`vault`: only that one): who lost access is
   * taken out, which makes a new key, and who is missing is added. Resolves whether anything changed.
   */
  async applyAgain(vault = "") {
    const vaults = orgVaults(await invoke("org_overview", { org: this.org.id })).filter((v) => v.access && (!vault || vaultId(v) === vault));
    let updated = 0;
    const left = [];
    let error = null;
    // One vault that fails doesn't stop the others.
    for (const v of vaults) {
      try {
        const r = await this.send("org_vault_access", { vaultId: vaultId(v), access: v.access, accessVersion: v.access_version });
        updated += (r && r.vaults_updated) || 0;
        left.push(...((r && r.needs_compare) || []));
      } catch (e) {
        error = error || e;
      }
    }
    this.changed();
    if (error) throw error;
    if (!updated && !left.length) toast(t("admin.new_key_nothing"), "", 9000);
    this.needsCompare(left);
    return updated > 0;
  }

  /** What a change to shared vaults couldn't finish (`[{ vault, vault_id, error }]`), each with Try again. */
  failedRows(failed) {
    return failed.map((f) => {
      const row = settingsRow("alert", f.vault, {
        value: f.error,
        valueClass: "warn",
        control: rowButton(t("common.try_again"), async () => {
          try {
            if (await (f.vault_id ? this.newKey(f.vault_id, f.vault) : this.applyAgain())) row.replaceWith(settingsRow("check", f.vault, { value: t("common.saved"), valueClass: "ok" }));
          } catch (e) {
            this.failed(e);
          }
        }),
      });
      return row;
    });
  }

  /** What an offboarding left: vaults without their new key, vaults for another manager, a successor to compare. */
  leftToDo(name, s, to = "") {
    if (!s.failed.length && !s.waiting.length && !s.compare.length) return null;
    const vaults = s.failed.filter((f) => f.vault_id);
    // Without a vault: giving the successor their access failed.
    const successor = s.failed.filter((f) => !f.vault_id).map((f) => ({ ...f, vault: [t("admin.successor"), to].filter(Boolean).join(": ") }));
    const names = peopleNames(this.data);
    const people = compareList(s.compare).map((c) => names[c.account] || c.person || c.account);
    const compared = new Set();
    const compare = people.length
      ? settingsRow("shield", t("admin.left_compare", { people: people.join(", ") }), {
          control: rowButton(t("teams.compare"), () => this.needsCompare(s.compare, (account) => {
            compared.add(account);
            if (compared.size >= people.length) compare.replaceWith(settingsRow("check", people.join(", "), { value: t("contacts.verified"), valueClass: "ok" }));
          }), "tonal"),
        })
      : null;
    return h("div", { class: "col" },
      h("div", { class: "section-title", text: t("admin.left_title") }),
      vaults.length ? [h("p", { class: "muted", text: t("admin.left_failed", { person: name }) }), h("div", { class: "set-card" }, this.failedRows(vaults))] : null,
      successor.length ? h("div", { class: "set-card" }, this.failedRows(successor)) : null,
      s.waiting.length
        ? [h("p", { class: "muted", text: t("admin.left_waiting") }), h("div", { class: "set-card" }, s.waiting.map((v) => settingsRow("clock", v, { value: t("admin.new_key_needed") })))]
        : null,
      compare ? h("div", { class: "set-card" }, compare) : null);
  }

  /** A new shared vault exists, but its people couldn't be added. */
  showVaultLeft(name, failed) {
    const m = modal({ label: t("admin.vault_created_left", { vault: name }) });
    const close = h("button", { class: "btn primary", type: "button", text: t("common.done"), on: { click: () => m.close() } });
    mount(m.box,
      h("div", { class: "row" }, h("span", { class: "modal-icon" }, icon("alert")), h("h2", { class: "grow", text: t("admin.vault_created_left", { vault: name }) })),
      h("p", { text: t("admin.vault_created_left_text") }),
      h("div", { class: "set-card" }, this.failedRows(failed)),
      h("div", { class: "row modal-actions" }, h("span", { class: "spacer" }), close));
    close.focus();
  }

  /** A shared vault was made: said in a toast, or with what is left to do. */
  vaultCreated(name, r) {
    const failed = (r && r.failed) || [];
    if (failed.length) this.showVaultLeft(name, failed);
    else toast(t("admin.vault_created", { vault: name }));
    if (r && r.vault) sayOnlyManager(this.org, r.vault.id, name, () => { if (this.hooks.onChoose) this.hooks.onChoose(); });
  }

  changeRole(m) {
    const choices = orgRoleChoices(this.org.role);
    const role = selectOf(choices.map((r) => [r, orgRoleLabel(r, this.org.kind)]), m.role === "owner" ? "admin" : m.role);
    formDialog({
      title: t("admin.change_role_title", { person: m.name || m.email }),
      iconName: "shield",
      body: [labelled(t("admin.role"), role, this.family ? t("admin.role_hint_family") : t("admin.role_hint_team"))],
      onSubmit: async () => {
        await this.send("org_set_role", { member: m.member_id, role: role.value });
        toast(t("admin.role_changed", { person: m.name || m.email, role: orgRoleLabel(role.value, this.org.kind) }));
        this.changed();
      },
    });
  }

  memberDepartments(m) {
    const depts = this.data.departments;
    if (!depts.length) {
      toast(t("admin.no_departments_yet"));
      return;
    }
    const boxes = depts.map((d) => {
      const was = (m.departments || []).includes(d.id);
      return { d, was, box: h("input", { type: "checkbox", checked: was }) };
    });
    formDialog({
      title: t("admin.member_departments_title", { person: m.name || m.email }),
      iconName: "users",
      body: [
        h("div", { class: "col" }, boxes.map(({ d, box }) => h("label", { class: "check" }, box, d.name))),
        riskBanners(this.risksOf(depts.map((d) => `department:${d.id}`))),
      ],
      onSubmit: async () => {
        const steps = boxes.filter((b) => b.box.checked !== b.was).map((b) => ({
          cmd: "org_department_member", args: { id: b.d.id, accountId: m.account_id, add: b.box.checked }, done: () => { b.was = b.box.checked; },
        }));
        const left = await this.sendAll(steps);
        toast(steps.length ? t("common.saved") : t("settings.no_changes"));
        this.needsCompare(left);
      },
    });
  }

  memberPasswords(m) {
    const settings = (this.data.policies && (this.data.policies.policy_settings || this.data.policies.settings)) || {};
    const person = m.name || m.email;
    const mode = selectOf(memberPasswordChoices(settings.password_mode, passwordModeLabel), m.password_mode || null);
    formDialog({
      title: t("admin.member_passwords_title", { person }),
      iconName: "lock",
      body: [labelled(t("admin.policy_password_mode"), mode, t("admin.member_passwords_hint"))],
      onSubmit: async () => {
        await this.send("org_member_password_mode", { member: m.member_id, mode: mode.value || null });
        toast(t("admin.member_passwords_saved", { person }));
        this.changed();
      },
    });
  }

  /** In a Team that hands vaults over: what happens to the vaults only this person manages is shown, not chosen. */
  async offboardTeam(m, departure, changed = false) {
    const name = m.name || m.email;
    const owner = this.data.members.find((x) => x.role === "owner") || {};
    const ownerName = owner.name || owner.email || t("admin.the_owner");
    const rows = departureRows(departure);
    let stale = false;
    const result = await formDialog({
      title: t("admin.remove_title", { person: name }),
      iconName: "logOut",
      danger: true,
      submit: t("common.remove"),
      cls: rows.length ? "" : "narrow",
      body: [
        changed ? h("div", { class: "banner warn", role: "alert" }, icon("alert"), h("span", { class: "grow", text: t("handover.leave_changed") })) : null,
        h("p", { text: t(rows.some((r) => !r.goes) ? "handover.remove_text" : "admin.remove_text") }),
        rows.length ? h("div", { class: "section-title", text: t("handover.vaults_of", { person: name }) }) : null,
        rows.length ? handoverRows(rows, ownerName, t("handover.stays_note_admin", { person: name })) : null,
        riskBanners(this.risks((r) => r.members.includes(m.account_id), m.account_id)),
      ],
      onSubmit: async () => {
        try {
          return await this.send("org_offboard", { member: m.member_id, accountId: m.account_id, transferTo: null, acceptUnmanaged: rows.some((r) => !r.goes) });
        } catch (e) {
          // Something would stay without a manager that wasn't shown: look again and ask again.
          if (errorText(e) !== t("errors.teams_transfer_required")) throw e;
          stale = true;
          return null;
        }
      },
    });
    if (stale) return this.offboardTeam(m, await this.send("org_departure", { member: m.member_id }), true);
    if (!result) return undefined;
    this.changed();
    return this.showOffboardResult(name, result, "", ownerName);
  }

  async offboard(m) {
    if (!this.family) {
      let departure;
      try {
        departure = await this.send("org_departure", { member: m.member_id });
      } catch (e) {
        this.failed(e);
        return;
      }
      if (this.destroyed) return;
      if (departure) {
        await this.offboardTeam(m, departure).catch((e) => this.failed(e));
        return;
      }
    }
    const others = this.data.members.filter((x) => x.account_id !== m.account_id);
    const successor = selectOf([[null, t("admin.no_successor")], ...others.map((x) => [x.account_id, x.name || x.email])], null);
    const name = m.name || m.email;
    const result = await formDialog({
      title: this.family ? t("admin.remove_family_title", { person: name }) : t("admin.remove_title", { person: name }),
      iconName: "logOut",
      danger: true,
      submit: t("common.remove"),
      body: [
        h("p", { text: t("admin.remove_text") }),
        labelled(t("admin.successor"), successor, t("admin.successor_hint")),
        riskBanners(this.risks((r) => r.members.includes(m.account_id), m.account_id)),
      ],
      onSubmit: () => this.send("org_offboard", { member: m.member_id, accountId: m.account_id, transferTo: successor.value || null }),
    });
    if (!result) return;
    this.changed();
    const to = others.find((x) => x.account_id === successor.value);
    this.showOffboardResult(name, result, to ? to.name || to.email : "");
  }

  showOffboardResult(name, result, to = "", owner = "") {
    const s = offboardSummary(result);
    const outcome = outcomeLines({ owner, to_owner: s.toOwner, unmanaged: s.unmanaged });
    if (s.toOwner.length) outcome.splice(1, 0, t("handover.outcome_asks", { owner }));
    const m = modal({ label: t("admin.removed_title", { person: name }) });
    const close = h("button", { class: "btn primary", type: "button", text: t("common.done"), on: { click: () => m.close() } });
    mount(m.box,
      h("div", { class: "row" }, h("span", { class: "modal-icon" }, icon("check")), h("h2", { class: "grow", text: t("admin.removed_title", { person: name }) })),
      s.rotated.length
        ? h("div", { class: "banner ok-banner" }, icon("key"), h("span", { class: "grow", text: tn("admin.rotated", s.rotated.length, { vaults: s.rotated.join(", ") }) }))
        : null,
      outcome.map((text) => h("p", { text })),
      this.noAccessLines(result).map((text) => h("div", { class: "banner warn" }, icon("alert"), h("span", { class: "grow", text }))),
      this.leftToDo(name, s, to),
      s.total
        ? h("div", { class: "col" },
            h("div", { class: "section-title", text: tn("admin.change_passwords", s.total) }),
            h("p", { class: "muted", text: t("admin.change_passwords_text", { person: name }) }),
            s.change.map((g) => h("div", { class: "col" },
              h("div", { class: "label", text: g.vault }),
              h("div", { class: "fields" }, g.items.map((it) => h("div", { class: "frow" },
                icon("key"),
                h("div", { class: "value" }, h("div", { text: it.title || t("common.untitled") }), it.username ? h("div", { class: "faint", text: it.username }) : null),
                it.item_id && this.hooks.onOpenItem
                  ? h("div", { class: "actions" }, rowButton(t("common.open"), () => { m.close(); this.hooks.onOpenItem(it.item_id); }))
                  : null))))))
        : h("p", { class: "muted", text: t("admin.change_passwords_none") }),
      s.transfers.length
        ? h("p", { class: "muted", text: tn("admin.transferred", s.transfers.length) })
        : null,
      h("div", { class: "row modal-actions" }, h("span", { class: "spacer" }), close));
    close.focus();
  }

  invite() {
    const email = h("input", { class: "input", type: "email", spellcheck: "false", autocomplete: "off", placeholder: t("admin.email_placeholder") });
    const role = selectOf(orgRoleChoices(this.org.role).map((r) => [r, orgRoleLabel(r, this.org.kind)]), "member");
    const boxes = this.data.departments.map((d) => ({ d, box: h("input", { type: "checkbox" }) }));
    const seats = this.data.overview && this.data.overview.seats;
    formDialog({
      title: this.family ? t("admin.invite_family_title") : t("admin.invite_title"),
      iconName: "userPlus",
      submit: t("admin.send_invite"),
      body: [
        h("p", { class: "muted", text: this.family ? t("admin.invite_family_text") : t("admin.invite_text") }),
        seats && seatsFull(seats) ? h("div", { class: "banner warn" }, icon("alert"), h("span", { class: "grow", text: t("admin.seats_full") })) : null,
        labelled(t("admin.email"), email),
        // A Family's invitation carries no role: everyone joins as a member.
        this.family ? null : labelled(t("admin.role"), role),
        boxes.length ? h("div", { class: "field" }, h("span", { class: "label", text: t("admin.departments") }), h("div", { class: "col" }, boxes.map(({ d, box }) => h("label", { class: "check" }, box, d.name)))) : null,
      ],
      onSubmit: async () => {
        const to = email.value.trim();
        if (!validEmail(to)) {
          throw invalid(email, t("admin.email_invalid"));
        }
        await this.send("org_invite", { email: to, role: this.family ? "member" : role.value, departments: boxes.filter((b) => b.box.checked).map((b) => b.d.id) });
        toast(t("admin.invited", { email: to }));
        this.changed();
      },
    });
  }

  inviteCsv() {
    let csv = "";
    let preview = null;
    const file = h("input", { type: "file", accept: ".csv,text/csv,text/plain", class: "visually-hidden", tabindex: "-1" });
    const name = h("span", { class: "grow ellipsis muted", text: t("send.no_file") });
    const pick = rowButton(t("send.choose_file"), () => file.click());
    const table = h("div", { class: "col" });
    const summary = h("p", { class: "muted", role: "status", "aria-live": "polite" });
    let seq = 0;
    file.addEventListener("change", async () => {
      const f = file.files && file.files[0];
      if (!f) return;
      // Another file picked while this one is checked wins; picking the same one again reads it again.
      const mine = ++seq;
      preview = null;
      name.textContent = f.name;
      mount(table);
      summary.textContent = t("common.loading");
      let text;
      try {
        text = await f.text();
      } catch (e) {
        if (mine === seq) summary.textContent = errorText(e);
        return;
      } finally {
        file.value = "";
      }
      const rows = csvInviteRows(text);
      const clean = csvForService(rows);
      let service = null;
      let failure = "";
      if (clean) {
        try {
          service = await this.send("org_invite_csv", { csv: clean, dryRun: true });
        } catch (e) {
          failure = errorText(e);
        }
      }
      if (mine !== seq) return;
      csv = clean;
      const checked = csvPreview(rows, service);
      preview = failure ? null : checked;
      summary.className = failure || checked.short ? "error-text" : "muted";
      summary.textContent = failure
        || (checked.short ? tn("admin.csv_seats_short", checked.short) : rows.length ? tn("admin.csv_will_invite", checked.invite, { total: String(rows.length) }) : t("admin.csv_empty"));
      if (failure) return;
      mount(table, rows.length
        ? h("div", { class: "teams-table-wrap" }, h("table", { class: "teams-table" },
            h("thead", {}, h("tr", {},
              h("th", { scope: "col", text: t("admin.csv_line") }),
              h("th", { scope: "col", text: t("admin.email") }),
              h("th", { scope: "col", text: t("admin.role") }),
              this.family ? null : h("th", { scope: "col", text: t("admin.departments") }),
              h("th", { scope: "col", text: t("admin.csv_state") }))),
            h("tbody", {}, preview.rows.map((r) => h("tr", { class: r.state === "invite" ? "" : "muted" },
              h("td", { text: String(r.line) }),
              h("td", { class: "selectable", text: r.email }),
              h("td", { text: r.roleText || orgRoleLabel(r.role, this.org.kind) }),
              this.family ? null : h("td", { text: r.departments.join(", ") }),
              h("td", { class: r.state === "invite" ? "" : "warn", text: r.text }))))))
        : null);
    });
    formDialog({
      title: t("admin.csv_title"),
      iconName: "fileText",
      cls: "wide",
      submit: t("admin.csv_submit"),
      body: [
        h("p", { class: "muted", text: this.family ? t("admin.csv_text_family") : t("admin.csv_text") }),
        h("div", { class: "field" }, h("span", { class: "label", text: t("admin.csv_file") }), h("div", { class: "row" }, name, pick, file)),
        summary,
        table,
      ],
      onSubmit: async () => {
        if (!preview || !preview.invite) throw new Error(t("admin.csv_nothing"));
        if (preview.short) throw new Error(tn("admin.csv_seats_short", preview.short));
        const r = await this.send("org_invite_csv", { csv, dryRun: false });
        const n = r && Number.isFinite(r.invited) ? r.invited : preview.invite;
        toast(tn("admin.csv_invited", n));
        this.changed();
      },
    });
  }

  invitesGroup(invites) {
    if (!invites.length) return null;
    return settingsGroup(t("admin.invites_sent"), invites.map((inv) => settingsRow("mail", inv.email, {
      value: [orgRoleLabel(inv.role, this.org.kind), inv.sent_at ? t("admin.sent_ago", { ago: agoText(inv.sent_at) }) : "",
        !inv.expires_at ? "" : inv.expires_at > Date.now() ? t("admin.invite_until", { date: formatDate(inv.expires_at) }) : t("admin.invite_expired")].filter(Boolean).join(" · "),
      valueClass: inv.expires_at && inv.expires_at <= Date.now() ? "warn" : "",
      control: [
        rowButton(t("admin.cancel_invite"), () => this.run("org_invite_cancel", { inviteId: inv.invite_id }, () => toast(t("admin.invite_cancelled", { email: inv.email })))),
        rowButton(t("admin.resend"), () => this.run("org_invite_resend", { inviteId: inv.invite_id }, () => toast(t("admin.invite_resent", { email: inv.email })))),
      ],
    })));
  }

  departmentsGroup(d) {
    const rows = d.departments.map((dep) => {
      const count = d.members.filter((m) => (m.departments || []).includes(dep.id)).length;
      return settingsRow("users", dep.name, {
        value: tn("teams.members_count", count),
        control: [
          rowButton(t("admin.dept_members"), () => this.departmentMembers(dep)),
          rowButton(t("admin.rename"), () => this.renameDepartment(dep)),
          rowButton(t("common.remove"), async () => {
            const ok = await confirmDialog({ title: t("admin.dept_delete_title", { name: dep.name }), text: [h("p", { text: t("admin.dept_delete_text") }), riskBanners(this.risksOf([`department:${dep.id}`]))], confirm: t("common.remove"), danger: true });
            if (ok) this.run("org_department_delete", { id: dep.id }, () => toast(t("admin.dept_deleted", { name: dep.name })));
          }),
        ],
      });
    });
    return h("div", { class: "col" },
      settingsGroup(t("admin.departments"), rows.length ? rows : [settingsRow("users", t("admin.no_departments"), { value: t("admin.no_departments_sub") })], { sub: t("admin.departments_sub") }),
      h("div", { class: "row" }, h("span", { class: "spacer" }), rowButton(t("admin.dept_new"), () => this.newDepartment(), "tonal")));
  }

  newDepartment() {
    const name = h("input", { class: "input", maxlength: "80", autocomplete: "off" });
    formDialog({
      title: t("admin.dept_new_title"),
      iconName: "users",
      submit: t("admin.create"),
      body: [labelled(t("admin.dept_name"), name)],
      onSubmit: async () => {
        if (!name.value.trim()) throw invalid(name, t("admin.name_needed"));
        await this.send("org_department_create", { name: name.value.trim() });
        this.changed();
      },
    });
  }

  renameDepartment(dep) {
    const name = h("input", { class: "input", maxlength: "80", autocomplete: "off", value: dep.name });
    formDialog({
      title: t("admin.dept_rename_title", { name: dep.name }),
      iconName: "edit",
      body: [labelled(t("admin.dept_name"), name)],
      onSubmit: async () => {
        if (!name.value.trim()) throw invalid(name, t("admin.name_needed"));
        await this.send("org_department_rename", { id: dep.id, name: name.value.trim() });
        this.changed();
      },
    });
  }

  departmentMembers(dep) {
    const boxes = this.data.members.map((m) => {
      const was = (m.departments || []).includes(dep.id);
      return { m, was, box: h("input", { type: "checkbox", checked: was }) };
    });
    formDialog({
      title: t("admin.dept_members_title", { name: dep.name }),
      iconName: "users",
      body: [
        h("div", { class: "col teams-checks" }, boxes.map(({ m, box }) => h("label", { class: "check" }, box, m.name || m.email))),
        riskBanners(this.risksOf([`department:${dep.id}`])),
      ],
      onSubmit: async () => {
        const steps = boxes.filter((b) => b.box.checked !== b.was).map((b) => ({
          cmd: "org_department_member", args: { id: dep.id, accountId: b.m.account_id, add: b.box.checked }, done: () => { b.was = b.box.checked; },
        }));
        const left = await this.sendAll(steps);
        toast(steps.length ? t("common.saved") : t("settings.no_changes"));
        this.needsCompare(left);
      },
    });
  }

  vaultsGroup(d) {
    const vaults = d.vaults;
    // Without the list of who has access there is nothing safe to edit: saving would replace it.
    const known = vaults.filter((v) => v.access);
    const rows = vaults.map((v) => settingsRow(v.kind === "direct" ? "user" : "folder", vaultName(v), {
      value: v.needs_rotation ? t("admin.new_key_needed") : v.access ? accessSummary(v.access, this.org.kind) : null,
      valueClass: v.needs_rotation ? "warn" : "",
      control: [
        v.needs_rotation && v.access ? rowButton(t("admin.new_key"), () => this.newKey(vaultId(v), vaultName(v))
          .then((done) => { if (done) toast(t("admin.act_rotated", { target: vaultName(v) })); }, (e) => this.failed(e)), "tonal") : null,
        v.access ? rowButton(t("admin.access"), () => this.accessMatrix([v])) : null,
        rowButton(t("common.remove"), async () => {
          const ok = await confirmDialog({ title: t("admin.vault_delete_title", { vault: vaultName(v) }), text: t("admin.vault_delete_text"), confirm: t("common.remove"), danger: true });
          if (ok) this.run("org_vault_delete", { vaultId: vaultId(v) }, () => toast(t("admin.vault_deleted", { vault: vaultName(v) })));
        }),
      ],
    }));
    const suggested = ((d.overview && d.overview.suggested_vaults) || []).filter((s) => !vaults.some((v) => vaultName(v) === (s.label || s.name || s)));
    for (const s of suggested) {
      const label = s.label || s.name || String(s);
      rows.push(settingsRow("plus", t("admin.suggested_vault", { vault: label }), {
        value: this.family ? t("admin.suggested_family_sub") : t("admin.suggested_sub"),
        control: rowButton(t("admin.create"), () => this.run("org_vault_create", { label, access: s.access || s.grants || [{ everyone: true, role: "edit" }] }, (r) => this.vaultCreated(label, r)), "tonal"),
      }));
    }
    if (known.length > 1) {
      rows.push(settingsRow("users", t("admin.access_matrix"), {
        value: t("admin.access_matrix_sub"),
        control: rowButton(t("common.open"), () => this.accessMatrix(known)),
      }));
    }
    return h("div", { class: "col" },
      settingsGroup(t("admin.shared_vaults"), rows.length ? rows : [settingsRow("folder", t("admin.no_vaults"), {})], { sub: this.family ? t("admin.shared_vaults_family_sub") : t("admin.shared_vaults_sub") }),
      h("div", { class: "row wrap" }, h("span", { class: "spacer" }),
        rowButton(t("admin.vault_new"), () => this.newVault(), "tonal")));
  }

  /** `notes`: per vault, what somebody else's change made differ (`mergeAccess`); those rows come first. */
  matrixTable(columns, grants, notes = {}) {
    const noteOf = (column, key) => (notes[column] || {})[key];
    const marked = (s) => columns.some((c) => noteOf(c.id, s.key));
    const all = matrixSubjects({ members: this.data.members, departments: this.data.departments, kind: this.org.kind });
    const subjects = [...all.filter(marked), ...all.filter((s) => !marked(s))];
    const roleText = (role) => (role ? roleLabel(role) : t("admin.no_access"));
    const selects = [];
    const table = h("table", { class: "teams-table matrix" },
      h("thead", {}, h("tr", {},
        h("th", { scope: "col", text: t("admin.matrix_who") }),
        columns.map((c) => h("th", { scope: "col", text: c.name })))),
      h("tbody", {}, subjects.map((s) => h("tr", {},
        h("th", { scope: "row" }, h("div", { text: s.label }), s.sub ? h("div", { class: "faint", text: s.sub }) : null),
        columns.map((c) => {
          const sel = h("select", { class: "input small-select", "aria-label": t("admin.matrix_cell", { who: s.label, vault: c.name }) },
            h("option", { value: "", text: t("admin.no_access") }),
            ROLES.map((r) => h("option", { value: r, text: roleLabel(r) })));
          sel.value = grantRole(grants[c.id], s.key) || "";
          // A share between people has no departments and no "everyone".
          sel.disabled = c.direct && !s.key.startsWith("account:");
          selects.push({ sel, key: s.key, column: c.id });
          const note = noteOf(c.id, s.key);
          if (!note) return h("td", {}, sel);
          const id = `access-note-${selects.length}`;
          sel.setAttribute("aria-describedby", id);
          return h("td", {}, sel, h("div", { class: "access-note", id, text: "saved" in note ? t("admin.access_saved_now", { role: roleText(note.saved) }) : t("admin.access_was", { role: roleText(note.was) }) }));
        })))));
    const read = () => {
      const out = {};
      for (const c of columns) out[c.id] = grants[c.id] || [];
      for (const { sel, key, column } of selects) out[column] = setGrant(out[column], key, sel.value || null);
      return out;
    };
    return { el: h("div", { class: "teams-table-wrap" }, table), read };
  }

  /** `earlier`: `{ base, chosen }` of this dialog when somebody else changed the access before it was saved. */
  async accessMatrix(vaults, earlier = null) {
    const columns = vaults.map((v) => ({ id: vaultId(v), name: vaultName(v), direct: v.kind === "direct" }));
    const state = { base: {}, version: {}, sent: {} };
    const shown = {};
    const notes = {};
    for (const v of vaults) {
      const id = vaultId(v);
      state.base[id] = shown[id] = v.access || [];
      state.version[id] = v.access_version;
      if (earlier) ({ access: shown[id], notes: notes[id] } = mergeAccess(earlier.base[id], earlier.chosen[id], v.access));
    }
    const matrix = this.matrixTable(columns, shown, notes);
    let again = null;
    await formDialog({
      title: vaults.length === 1 ? t("admin.access_title", { vault: vaultName(vaults[0]) }) : t("admin.access_matrix"),
      iconName: "users",
      cls: "wide",
      body: [
        earlier
          ? h("div", { class: "banner warn", role: "alert" }, icon("alert"), h("span", { class: "grow", text: t("admin.access_changed") }))
          : h("p", { class: "muted", text: t("admin.access_text") }),
        matrix.el,
        h("p", { class: "faint", text: t("admin.access_rotation_note") }),
        riskBanners(this.risks((r) => columns.some((c) => c.id === r.vault_id))),
      ],
      onSubmit: async () => {
        const chosen = matrix.read();
        let fresh = null;
        const r = await saveAccess(state, chosen, {
          sendAll: (steps) => this.sendAll(steps),
          load: async () => {
            fresh = await this.load();
            return Object.fromEntries(fresh.vaults.filter((v) => v.access).map((v) => [vaultId(v), { access: v.access, version: v.access_version }]));
          },
          isStale: (e) => errorText(e) === t("errors.teams_access_changed"),
        });
        if (r.now) {
          // A vault that is gone, or no longer managed here, can't be shown again.
          const rest = columns.map((c) => fresh.vaults.find((v) => v.access && vaultId(v) === c.id)).filter(Boolean);
          this.data = fresh;
          this.render();
          if (!rest.length) throw new Error(t("errors.teams_access_changed"));
          again = [rest, { base: state.base, chosen }];
          return;
        }
        // The next dialog starts from the list, and its version, as they are now.
        if (r.count) await this.reloading;
        toast(r.count ? tn("admin.access_saved", r.count) : t("settings.no_changes"));
        this.needsCompare(r.left);
      },
    });
    if (again) await this.accessMatrix(...again);
  }

  newVault() {
    const label = h("input", { class: "input", maxlength: "80", autocomplete: "off" });
    const matrix = this.matrixTable([{ id: "new", name: t("admin.vault_new_column") }], { new: [] });
    formDialog({
      title: t("admin.vault_new_title"),
      iconName: "folder",
      cls: "wide",
      submit: t("admin.create"),
      body: [labelled(t("admin.vault_label"), label), h("div", { class: "label", text: t("admin.vault_new_access") }), matrix.el],
      onSubmit: async () => {
        const name = label.value.trim();
        if (!name) {
          throw invalid(label, t("admin.name_needed"));
        }
        const r = await this.send("org_vault_create", { label: name, access: matrix.read().new });
        this.vaultCreated(name, r);
        this.changed();
        this.needsCompare(r && r.needs_compare);
      },
    });
  }

  policiesGroup(p) {
    const edited = this.policyEdit ? this.policyEdit() : {};
    this.policyEdit = null;
    // Not loaded: no form. Its defaults would look like the Team's rules, and saving would set them.
    if (!p || p.failed) {
      return settingsGroup(t("admin.policies"), [retryRow((p && p.failed) || t("common.try_again"), () => this.reload({ quiet: true }))]);
    }
    // Edited under the service's stored names (`policy_settings`); `policy` is the core's view.
    const settings = (p && (p.policy_settings || p.settings)) || {};
    const kind = this.org.kind;
    const values = { ...policyForm(settings, kind) };
    // What was picked and not saved stays when the page is drawn again after another change.
    for (const [key, value] of Object.entries(edited)) values[key] = key === "max_auto_lock_minutes" && !value ? null : value;
    const controls = {};
    const rows = [];
    const later = [];
    const editable = this.org.role === "owner" || this.org.role === "admin";
    const switches = {
      strong_master_password: ["lock", t("admin.policy_strong_master"), t("admin.policy_strong_master_info")],
      export_allowed: ["upload", t("admin.policy_export"), t("admin.policy_export_info")],
      share_outside: this.family
        ? ["share", t("admin.policy_outside_family"), t("admin.policy_outside_family_info")]
        : ["share", t("admin.policy_outside"), t("admin.policy_outside_info")],
      sso_required: ["key", t("admin.policy_sso"), t("admin.policy_sso_info")],
      device_approval: ["monitor", t("admin.policy_device_approval"), t("admin.policy_device_approval_info")],
      send_allowed: ["send", t("admin.policy_send"), t("admin.policy_send_info")],
      emergency_allowed: ["lifeBuoy", t("admin.policy_emergency"), t("admin.policy_emergency_info")],
      admin_recovery: ["lifeBuoy", t("admin.policy_admin_recovery"), t("admin.policy_admin_recovery_info")],
    };
    const ssoOn = ssoReady(p, this.data && this.data.overview, this.org);
    for (const key of policyFields(kind)) {
      if (key === "sso_required" && !ssoOn) {
        // No working connection yet: no switch (it is left out of the saved change too), and nothing to do here: last.
        later.push(settingsRow("key", t("admin.policy_sso_not_ready"), {}));
        continue;
      }
      if (key === "min_password_score") {
        const sel = selectOf([[0, t("admin.policy_strength_any")], [2, strengthName(2)], [3, strengthName(3)], [4, strengthName(4)]], values[key], { id: "pol-strength", disabled: !editable });
        controls[key] = () => Number(sel.value);
        rows.push(settingsRow("lock", t("admin.policy_strength"), { id: "pol-strength", control: sel, info: t("admin.policy_strength_info") }));
      } else if (key === "sign_in") {
        const names = { any: t("admin.policy_sign_in_any"), strong: t("admin.policy_sign_in_strong"), passkey: t("admin.policy_sign_in_passkey") };
        const sel = selectOf(SIGN_IN_RULES.map((r) => [r, names[r]]), values[key], { id: "pol-sign-in", disabled: !editable });
        controls[key] = () => sel.value;
        rows.push(settingsRow("shield", t("admin.policy_sign_in"), { id: "pol-sign-in", control: sel, info: t("admin.policy_sign_in_info") }));
      } else if (key === "max_auto_lock_minutes") {
        const sel = selectOf(MAX_AUTO_LOCK.map((m) => [m, m === null ? t("admin.policy_no_limit") : durationText(m)]), values[key], { id: "pol-lock", disabled: !editable });
        controls[key] = () => (sel.value ? Number(sel.value) : null);
        rows.push(settingsRow("timer", t("admin.policy_auto_lock"), { id: "pol-lock", control: sel, info: t("admin.policy_auto_lock_info") }));
      } else if (key === "password_mode") {
        const sel = selectOf(PASSWORD_MODES.map((m) => [m, passwordModeLabel(m)]), values[key], { id: "pol-passwords", disabled: !editable });
        controls[key] = () => sel.value;
        rows.push(settingsRow("key", t("admin.policy_password_mode"), { id: "pol-passwords", control: sel, info: t("admin.policy_password_mode_info") }));
      } else {
        const sw = toggle(!!values[key]);
        sw.disabled = !editable;
        controls[key] = () => sw.checked;
        const [iconName, title, info] = switches[key];
        rows.push(settingsRow(iconName, title, { control: sw, info }));
      }
    }
    const changes = () => {
      const form = {};
      for (const [key, read] of Object.entries(controls)) form[key] = read();
      return policyChange(settings, form, kind);
    };
    if (editable) this.policyEdit = changes;
    const group = settingsGroup(t("admin.policies"), [...rows, ...later], { sub: this.family ? t("admin.policies_family_sub") : t("admin.policies_sub") });
    group.addEventListener("change", () => this.paintPolicyBar());
    return group;
  }

  recoveryGroup() {
    const card = h("div", { class: "set-rows" });
    const load = () => {
      mount(card, loadingRow());
      invoke("org_admin_recovery_requests", { org: this.org.id }).then((list) => {
        if (this.destroyed) return;
        const reqs = Array.isArray(list) ? list : (list && list.requests) || [];
        this.paintRecoveryWaits(reqs.length);
        mount(card, reqs.length
          ? reqs.map((r) => settingsRow("lifeBuoy", r.name || r.email || r.account, {
              value: [r.at || r.created_at ? t("admin.recovery_asked", { ago: agoText(r.at || r.created_at) }) : "", r.fingerprint ? fingerprintText(r.fingerprint) : "",
                String((r.request && r.request.vault_id) || r.vault_id || "").startsWith("ak:") ? t("account_admin.request_account_key") : ""].filter(Boolean).join(" · "),
              control: [
                rowButton(t("emergency.refuse"), () => this.refuseRecovery(r)),
                rowButton(t("emergency.approve"), async () => {
                  if (await this.approveRecovery(r)) this.changed();
                }, "tonal"),
              ],
            }))
          : settingsRow("lifeBuoy", t("admin.recovery_none"), {}));
      }).catch((e) => mount(card, retryRow(errorText(e), load)));
    };
    load();
    const quantum = h("div", { class: "set-rows" });
    this.paintRecoveryQuantum(quantum, {});
    return settingsGroup(t("admin.recovery"), h("div", { class: "col" }, quantum, card), { info: t("admin.recovery_info") });
  }

  /**
   * The recovery key's quantum-resistant status for admins, from `org_admin_recovery_quantum` (which makes the new key
   * itself once every admin updated, when it can). "Upgrade now" signs in again if needed; an admin's keys not
   * compared yet are compared first.
   */
  paintRecoveryQuantum(box, args) {
    const run = (more) => invoke("org_admin_recovery_quantum", { org: this.org.id, ...more });
    run(args)
      .then((s) => {
        if (this.destroyed) return;
        const view = recoveryQuantum(s);
        if (!view) return mount(box);
        const upgrade = async (fingerprint) => {
          try {
            const r = await withFreshSignIn(() => run({ upgrade: true, fingerprint }));
            if (r && r.needs_compare && r.needs_compare.length) {
              await compareFirst(r.needs_compare, (fp) => upgrade(fp));
              return r;
            }
            if (r && r.upgraded) toast(t("admin.recovery_quantum_done"));
            this.paintRecoveryQuantum(box, {});
            return r;
          } catch (e) {
            toast(errorText(e), "error");
            return null;
          }
        };
        const control = view.action === "upgrade" || view.action === "compare"
          ? rowButton(view.action === "compare" ? t("teams.compare") : t("admin.recovery_quantum_upgrade"), () => upgrade(null), "tonal")
          : null;
        mount(box, settingsRow("shield", view.text, { valueClass: view.cls, control }));
      })
      .catch(() => mount(box));
  }

  async refuseRecovery(r) {
    const person = r.name || r.email || r.account;
    const ok = await confirmDialog({
      title: t("admin.recovery_refuse_title", { person }),
      text: t("admin.recovery_refuse_text"),
      confirm: t("emergency.refuse"),
      danger: true,
    });
    if (ok) await this.run("org_admin_recovery_approve", { requestId: r.request_id || r.id, approve: false }, () => toast(t("admin.recovery_refused")));
  }

  /**
   * Approve a member's recovery request with the code they read out: the admin calls them and types it here. The code
   * is never worked out or filled in on this side: a service that swapped the request's key shows an admin a request
   * the member's code doesn't match, and nothing is approved. Resolves true once approved.
   */
  approveRecovery(r) {
    const person = r.name || r.email || r.account;
    const code = h("input", { class: "input mono", spellcheck: "false", autocomplete: "off", placeholder: t("teams.confirm_typed_placeholder") });
    return formDialog({
      title: t("admin.recovery_approve_title", { person }),
      iconName: "lifeBuoy",
      submit: t("emergency.approve"),
      body: [
        h("p", { text: t("admin.recovery_code_text", { person }) }),
        labelled(t("admin.recovery_code_label", { person }), code),
        h("p", { class: "muted", text: t("admin.recovery_approve_text") }),
      ],
      onSubmit: async () => {
        if (!code.value.trim()) {
          throw invalid(code, t("errors.admin_recovery_code_needed"));
        }
        await this.send("org_admin_recovery_approve", { requestId: r.request_id || r.id, code: code.value });
        toast(t("admin.recovery_approved"));
        return true;
      },
    });
  }

  transfersGroup(o) {
    const list = (o && o.transfers) || [];
    if (!list.length) return null;
    return settingsGroup(t("admin.transfers"), list.map((x) => settingsRow("swap", x.title || x.label || x.name || x.vault || "", {
      value: [x.from || x.from_email ? t("admin.transfer_from", { person: x.from || x.from_email }) : "", x.to ? t("admin.transfer_to", { person: x.to }) : "", x.state || ""].filter(Boolean).join(" · "),
    })));
  }

  activityGroup() {
    this.activityCard = h("div", { class: "set-rows" });
    this.moreBtn = rowButton(t("admin.activity_more"), () => this.loadActivity(this.next));
    this.paintActivity();
    return h("div", { class: "col" },
      settingsGroup(t("admin.activity"), this.activityCard, { sub: t("admin.activity_sub") }),
      h("div", { class: "row" }, h("span", { class: "spacer" }), this.moreBtn));
  }

  paintActivity() {
    if (!this.activityCard) return;
    mount(this.activityCard, this.events.length
      ? this.events.map((e) => settingsRow("history", activityText(e), { value: [activityActor(e), e.at ? formatDateTime(e.at) : ""].filter(Boolean).join(" · ") || null }))
      : this.activityError
        ? retryRow(this.activityError, () => this.loadActivity())
        : settingsRow("history", this.activityLoaded ? t("admin.activity_none") : t("common.loading"), {}));
    this.moreBtn.hidden = !this.next;
  }

  async loadActivity(before = null) {
    // Only the newest request counts: "Show more" twice would list the same page twice.
    const seq = this.activitySeq = (this.activitySeq || 0) + 1;
    const old = () => this.destroyed || seq !== this.activitySeq;
    if (this.moreBtn) this.moreBtn.disabled = true;
    try {
      const r = orgActivity(await invoke("org_activity", { org: this.org.id, before }), this.data || {});
      if (old()) return;
      this.events = before ? [...this.events, ...r.events] : r.events;
      this.next = r.next;
      this.activityError = "";
    } catch (e) {
      if (old()) return;
      if (before) this.failed(e);
      else this.activityError = errorText(e);
    }
    this.moreBtn.disabled = false;
    this.activityLoaded = true;
    this.paintActivity();
  }
}

export function popupMenu(entries, anchor, label) {
  const menu = h("div", { class: "menu", role: "menu", "aria-label": label });
  const close = () => {
    document.removeEventListener("mousedown", outside, true);
    menu.remove();
    if (anchor && anchor.isConnected) anchor.focus({ preventScroll: true });
  };
  const outside = (e) => { if (!menu.contains(e.target)) close(); };
  for (const [iconName, text, fn, cls] of entries) {
    menu.append(h("button", { class: `menu-item ${cls || ""}`.trim(), type: "button", role: "menuitem", on: { click: () => { close(); fn(); } } }, icon(iconName), text));
  }
  menu.addEventListener("keydown", (e) => {
    const items = [...menu.querySelectorAll(".menu-item")];
    const i = items.indexOf(document.activeElement);
    if (e.key === "ArrowDown") { e.preventDefault(); items[(i + 1) % items.length].focus(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); items[(i - 1 + items.length) % items.length].focus(); }
    else if (e.key === "Escape" || e.key === "Tab") { e.preventDefault(); e.stopPropagation(); close(); }
  });
  document.body.append(menu);
  const r = anchor.getBoundingClientRect();
  const m = menu.getBoundingClientRect();
  menu.style.left = `${Math.max(8, Math.min(r.right - m.width, window.innerWidth - m.width - 8))}px`;
  menu.style.top = `${r.bottom + m.height + 8 > window.innerHeight ? Math.max(8, r.top - m.height - 4) : r.bottom + 4}px`;
  document.addEventListener("mousedown", outside, true);
  const first = menu.querySelector(".menu-item");
  if (first) first.focus();
}
