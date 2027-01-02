// Password health (health.rs): the passwords to change, one row per login with all its reasons, worst first, and one
// button that leads to the website where it is changed; Edit opens the form at the password. Under the list one line of
// numbers, the breach check, then the tips and what is checked, both folded. The window gets titles, usernames,
// domains, addresses and scores, never a password. Which rows and in what order: health-model.js.
//
// "Check for breaches" runs only when clicked, after a short notice of what is sent: Rust asks Have I Been
// Pwned once per distinct 5-character SHA-1 prefix (k-anonymity). The check belongs to the app, not this
// pane: closing the pane doesn't stop it, and the pane asks for its state when it opens
// (`health_breach_status`) and follows `health-breach` events. Only Cancel, a lock or quitting stop it.
//
// The master password tip: a note at the top while the master password typed at the last unlock on this PC
// is below the master password rule. "Dismiss" hides it for this vault on this PC (`master_password_tip_dismiss`).
//
// Automatic breach checks (breach_watch.rs, off by default): a switch under the breach check (`breach_watch_set`). What
// they found (`password_health` → `breach_watch`) is a reason like a find of "Check for breaches".

import { confirmDialog, emptyNote, errorBanner, errorText, formatDate, formatNumber, h, icon, iconButton, invoke, listen, mount, settingsRow, t, tn, toast, withShortcut } from "../lib.js";
import { itemAvatar, watchIcons } from "../siteicons.js";
import { allBreaches, breachCard, breachNoticeNeeded, breachWatch, fineCount, healthChecks, httpsChanges, masterTipDialog, methodTexts, passwordRows, showMasterTip, tipRows, websiteIndex } from "./health-model.js";
import { ageText, breachText, strengthText } from "./items-model.js";
import { openChangeDialog } from "./account-keys.js";
import { openChangeMasterPasswordDialog, openChangePasswordDialog } from "./signin.js";

const TEXT = {
  breached: { title: t("health.breached_section"), info: t("health.breached_info"), none: t("health.breached_none") },
  weak: { title: t("health.weak"), info: t("health.weak_info"), none: t("health.weak_none") },
  reused: { title: t("health.reused"), info: t("health.reused_info"), none: t("health.reused_none") },
  insecure: { title: t("health.insecure"), info: t("health.insecure_info"), none: t("health.insecure_none") },
  contains_name: { title: t("health.contains_name"), info: t("health.contains_name_info"), none: t("health.contains_name_none") },
  old: { title: t("health.old"), info: t("health.old_info"), none: t("health.old_none") },
  no_two_factor: { title: t("health.two_factor"), info: t("health.two_factor_info"), none: t("health.two_factor_none") },
  no_password: { title: t("health.no_password"), info: t("health.no_password_info"), none: t("health.no_password_none") },
  duplicates: { title: t("health.duplicates"), info: t("health.duplicates_info"), none: t("health.duplicates_none") },
  passkeys: { title: t("health.passkeys"), info: t("health.passkeys_info"), none: t("health.passkeys_none") },
};

/** A website's name for a login the report has no entry of. */
function siteOf(url) {
  try {
    return new URL(/^https?:/i.test(url || "") ? url : "").hostname.replace(/^www\./, "");
  } catch {
    return "";
  }
}

export class HealthView {
  /** `hooks`: `onClose()`, `onEdit(id)` (the form at its password), `onFindDuplicates()`, `onRead()`, `onError(e, retry)`. */
  constructor(pane, hooks) {
    this.pane = pane;
    this.hooks = hooks;
    this.report = null;
    // item id → breach count, after a check.
    this.breaches = null;
    this.card = { mode: "idle" };
    // The automatic checks: on or off, and what they found.
    this.watch = breachWatch(null);
    this.destroyed = false;
    // "Dismiss" on the master password tip in this view (Rust keeps it too).
    this.masterTipDismissed = false;
    // Which folded parts are open: kept when the page is drawn again.
    this.unfolded = new Set();
    // Logins in a breach that the report doesn't list: item id → its row in the list.
    this.extra = new Map();
    this.body = h("div", { class: "col health-body" }, h("div", { class: "faint", text: t("health.checking") }));
    this.unlisten = listen("health-breach", (s) => this.onBreach(s));
    // An automatic check found something while this pane is open: its list again.
    this.unlistenAlert = listen("breach-alert", () => this.refreshWatch());
    this.onFocus = () => this.markRead();
    window.addEventListener("focus", this.onFocus);
    const inner = h("div", { class: "pane-inner health" },
      h("div", { class: "pane-header" },
        iconButton("back", withShortcut(t("common.back"), t("keys.esc")), () => this.hooks.onClose()),
        h("h2", { class: "grow", text: t("health.title") })),
      this.body);
    inner.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !e.defaultPrevented && !document.querySelector(".modal-backdrop")) {
        e.preventDefault();
        this.hooks.onClose();
      }
    });
    mount(pane, inner);
    this.load();
  }

  destroy() {
    if (this.destroyed) return;
    this.destroyed = true;
    window.removeEventListener("focus", this.onFocus);
    Promise.resolve(this.unlisten).then((off) => off && off()).catch(() => {});
    Promise.resolve(this.unlistenAlert).then((off) => off && off()).catch(() => {});
  }

  async load() {
    try {
      this.report = await invoke("password_health");
      this.watch = breachWatch(this.report && this.report.breach_watch);
    } catch (e) {
      if (!this.destroyed) mount(this.body, errorBanner(e));
      return;
    }
    const status = await invoke("health_breach_status").catch(() => null);
    if (this.destroyed) return;
    await this.loadExtra(this.watch.found.map((f) => f.id));
    await this.onBreach(status, { quiet: true });
    if (this.destroyed) return;
    this.render();
    this.markRead();
  }

  /** The finds are on screen with somebody in front of them: the rail's dot goes. */
  async markRead() {
    if (this.destroyed || !this.report || !this.watch.unread || !document.hasFocus()) return;
    this.watch.unread = 0;
    await invoke("breach_watch_read").catch(() => {});
    if (this.hooks.onRead) this.hooks.onRead();
  }

  /** The titles and websites of logins that only a breach check found. */
  async loadExtra(ids) {
    const listed = new Set(["weak", "contains_name", "insecure", "old", "no_two_factor", "passkeys"].flatMap((k) => (this.report[k] || []).map((i) => i.id)));
    const missing = ids.filter((id) => !this.extra.has(id) && !listed.has(id));
    if (!missing.length) return;
    const all = await invoke("list_items", { quiet: true }).catch(() => []);
    for (const it of all) if (missing.includes(it.id)) this.extra.set(it.id, { id: it.id, kind: it.kind, title: it.title, username: it.username, domain: it.site || siteOf(it.url), site: it.site });
  }

  /** A login as a row knows it, for one the report has no entry of. */
  known(id) {
    const find = this.watch.found.find((f) => f.id === id);
    return this.extra.get(id) || (find ? { id, kind: "login", title: find.title, username: "", domain: "" } : null);
  }

  render() {
    const r = this.report;
    const focused = this.body.contains(document.activeElement) ? document.activeElement.dataset.keep : null;
    // No passwords yet: nothing is "all good", there is nothing to check.
    if (!r.checked) {
      mount(this.body,
        this.masterTip(),
        h("div", { class: "empty-state health-empty" },
          h("span", { class: "empty-icon" }, icon("health")),
          h("p", { class: "t", text: t("health.no_logins") }),
          h("p", { text: t("health.no_logins_text") })),
        r.breach_check === false ? null : h("div", { class: "card set-card" }, this.watchSwitch()));
      return;
    }
    // What "Check for breaches" and the automatic checks found, together.
    const known = allBreaches(this.breaches, this.watch);
    const rows = passwordRows(r, known, (id) => this.known(id));
    mount(this.body,
      this.masterTip(),
      this.passwords(rows, fineCount(r, rows)),
      this.breachCheck(rows.length === 0),
      this.tips(tipRows(r, rows), r.duplicates || []),
      this.checks(healthChecks(r)));
    const again = focused && [...this.body.querySelectorAll("[data-keep]")].find((el) => el.dataset.keep === focused);
    if (again) again.focus({ preventScroll: true });
    watchIcons(this.body);
  }

  /** The list, or that there is nothing on it, and the numbers in one line. */
  passwords(rows, fine) {
    const summary = h("p", { class: "faint health-summary", text: t("health.summary", { checked: formatNumber(this.report.checked), fine: formatNumber(fine) }) });
    if (!rows.length) return h("div", { class: "card health-fine" }, emptyNote("check", t("health.nothing_to_change"), summary.textContent));
    return h("section", { class: "col health-section", "data-check": "passwords" },
      h("h3", { class: "section-title", text: tn("health.to_change", rows.length) }),
      h("div", { class: "fields" }, rows.map((row, i) => this.passwordRow(row, i === 0))),
      summary);
  }

  /** `first`: the worst one has the page's filled button. */
  passwordRow(row, first) {
    const { item, reasons } = row;
    const title = item.title || t("common.untitled");
    const main = item.domain
      ? h("button", {
          class: `btn small${first ? " primary" : ""} health-main`, type: "button", title: t("vault.open_in_browser"), dataset: { keep: `main-${item.id}` },
          on: { click: () => this.openSite(item) },
        }, icon("external"), h("span", { class: "ellipsis", text: t("health.change_on", { site: item.domain }) }))
      : null;
    // Without a website the form is the way to go on.
    const edit = h("button", {
      class: `btn small${first && !main ? " primary" : ""}`, type: "button", title: t("health.edit_title", { title }), dataset: { keep: `edit-${item.id}` },
      on: { click: () => this.hooks.onEdit(item.id) },
    }, t("common.edit"));
    return h("div", { class: "frow health-row" },
      itemAvatar(item),
      h("div", { class: "value" },
        h("div", { class: "health-name" },
          h("div", { class: "ellipsis health-title", text: title, title }),
          item.username ? h("div", { class: "faint ellipsis", text: item.username }) : null),
        h("ul", { class: "health-reasons" }, reasons.map((reason) => this.reason(reason, item)))),
      h("div", { class: "actions" }, main, edit));
  }

  /** Why this password, said with what is known about it; the tooltip explains it. */
  reason(reason, item) {
    const others = (reason.others || []).map((o) => o.title || t("common.untitled"));
    const text = {
      breached: () => breachText(reason.count),
      weak: () => strengthText(reason.score),
      reused: () => (others.length < 3 ? t("health.same_as", { titles: others.join(", ") }) : tn("health.used_in", others.length + 1)),
      contains_name: () => t("health.contains_name"),
      insecure: () => t("health.no_https"),
      old: () => t("health.changed_ago", { age: ageText(reason.changed_at) }),
    }[reason.id]();
    const https = reason.id === "insecure" && reason.can_use_https
      ? h("button", { class: "link", type: "button", title: t("health.use_https_title"), text: t("health.use_https"), on: { click: () => this.useHttps({ ...item, urls: reason.urls }) } })
      : null;
    return h("li", { class: reason.id === "breached" ? "worst" : null, title: [others.length > 2 ? others.join(", ") : null, TEXT[reason.id].info].filter(Boolean).join("\n") },
      reason.id === "breached" ? icon("alert") : null, h("span", { text }), https);
  }

  /** The login's website in the browser, where its password is changed: the first of its addresses that is one (Rust opens http and https only). */
  async openSite(item) {
    try {
      const { urls } = await invoke("get_item", { id: item.id });
      const at = websiteIndex(urls);
      await invoke("open_item_url", { id: item.id, field: `url.${Math.max(0, at)}` });
    } catch (e) {
      if (this.hooks.onError) this.hooks.onError(e, () => this.openSite(item));
      else toast(errorText(e), "error");
    }
  }

  /** A part that is folded until asked for, and stays as it was left. */
  folded(key, title, content) {
    const el = h("details", { class: "more health-fold", open: this.unfolded.has(key) }, h("summary", { dataset: { keep: key } }, title, icon("chevronDown")), content);
    el.addEventListener("toggle", () => { if (el.open) this.unfolded.add(key); else this.unfolded.delete(key); });
    return el;
  }

  /** What would make sign-ins better, though no password is wrong: one row per login. */
  tips(rows, duplicates) {
    const count = rows.length + (duplicates.length ? 1 : 0);
    if (!count) return null;
    const row = ({ item, insecure, two_factor: two, passkey, no_password: none }) => {
      const title = item.title || t("common.untitled");
      const lines = [
        insecure ? [t("health.no_https"), TEXT.insecure.info] : null,
        none ? [t("health.no_password_row"), TEXT.no_password.info] : null,
        two ? [[t("health.two_factor"), methodTexts(two.methods, 2).join(", ")].filter(Boolean).join(": "), TEXT.no_two_factor.info] : null,
        passkey ? [t("health.passkey_row"), TEXT.passkeys.info] : null,
      ].filter(Boolean);
      return h("div", { class: "frow health-row" },
        itemAvatar(item),
        h("div", { class: "value" },
          h("div", { class: "health-name" }, h("div", { class: "ellipsis health-title", text: title, title })),
          h("ul", { class: "health-reasons" }, lines.map(([text, info]) => h("li", { title: info }, h("span", { text }))))),
        h("div", { class: "actions" },
          insecure && insecure.can_use_https ? h("button", { class: "btn small", type: "button", title: t("health.use_https_title"), text: t("health.use_https"), on: { click: () => this.useHttps(insecure) } }) : null,
          two ? this.guideButton(two, "two_factor", t("health.two_factor_how")) : null,
          passkey ? this.guideButton(passkey, "passkey", t("health.passkeys_how")) : null,
          none ? h("button", { class: "btn small", type: "button", title: t("health.edit_title", { title }), on: { click: () => this.hooks.onEdit(item.id) } }, t("common.edit")) : null));
    };
    const twice = duplicates.length && this.hooks.onFindDuplicates
      ? h("div", { class: "frow health-row" },
          h("span", { class: "avatar" }, icon("merge")),
          h("div", { class: "value" },
            h("div", { class: "health-name health-title", text: tn("health.saved_twice", duplicates.length) }),
            h("p", { class: "health-reasons", text: TEXT.duplicates.info })),
          h("div", { class: "actions" }, h("button", { class: "btn small", type: "button", on: { click: () => this.hooks.onFindDuplicates() } }, t("health.duplicates_merge"))))
      : null;
    return this.folded("tips", t("health.section_count", { title: t("health.more_tips"), count: formatNumber(count) }), h("div", { class: "fields" }, twice, rows.map(row)));
  }

  /** Every check with what it looks for, and what it found. */
  checks(list) {
    return this.folded("checks", t("health.what_checked"), h("dl", { class: "health-checks" }, list.map((c) => [
      h("dt", { text: TEXT[c.id].title }),
      h("dd", {}, h("span", { text: TEXT[c.id].info }), " ", h("span", { class: "faint", text: c.count ? t("health.found_count", { count: formatNumber(c.count) }) : TEXT[c.id].none })),
    ])));
  }

  guideButton(i, kind, label) {
    if (!i.docs_url) return null;
    return h("button", {
      class: "btn small",
      type: "button",
      title: i.docs_url,
      on: { click: () => invoke("health_open_guide", { id: i.id, kind }).catch((e) => toast(errorText(e), "error")) },
    }, icon("external"), label);
  }

  async useHttps(i) {
    const changes = httpsChanges(i.urls);
    if (!changes.length) return;
    const ok = await confirmDialog({
      title: t("health.use_https_confirm_title"),
      text: h("div", { class: "col" },
        h("p", { text: t("health.use_https_confirm_text") }),
        changes.map((c) => h("div", { class: "mono ellipsis", text: c.to }))),
      confirm: t("health.use_https"),
      iconName: "lock",
    });
    if (!ok || this.destroyed) return;
    try {
      const r = await invoke("health_use_https", { id: i.id });
      toast(r.changed ? t("health.use_https_done", { title: i.title || t("common.untitled") }) : t("health.use_https_nothing"));
    } catch (e) {
      toast(errorText(e), "error");
      return;
    }
    if (this.destroyed) return;
    await this.load();
  }

  masterTip() {
    if (!showMasterTip(this.report, this.masterTipDismissed)) return null;
    const dialog = masterTipDialog(this.report);
    const account = dialog === "account";
    const change = () => {
      const onDone = () => { if (!this.destroyed) this.load(); };
      if (account) openChangeDialog({ onDone });
      else if (dialog === "server") openChangePasswordDialog({ onDone });
      else openChangeMasterPasswordDialog({ onDone });
    };
    return h("div", { class: "banner master-tip", role: "note", "data-tip": "master_password" },
      icon("info"),
      h("div", { class: "col grow" },
        h("div", { class: "t", text: t(account ? "account_keys.password" : "unlock.master_password") }),
        h("div", { text: t(account ? "health.account_password_tip" : "health.master_tip") }),
        h("div", { class: "row" },
          h("button", { class: "btn small", type: "button", text: t(account ? "account_keys.change_button" : "signin.change_master"), on: { click: change } }),
          h("button", { class: "btn ghost small", type: "button", text: t("common.dismiss"), on: { click: () => this.dismissMasterTip() } }))));
  }

  dismissMasterTip() {
    this.masterTipDismissed = true;
    if (!this.destroyed && this.report) this.render();
    // Nothing to tell the user if this fails: the tip just comes back next time.
    invoke("master_password_tip_dismiss").catch(() => {});
  }

  /**
   * "Breach check": how the last one went, the button for the next, and the switch for the automatic ones. What is sent
   * and what never is: behind "About the breach check", and in the notice before the first check. `lead`: nothing on the
   * page comes before it, so its button is the filled one.
   */
  breachCheck(lead) {
    // A copy of Passyble without the network code can't check for breaches: no card at all.
    if (this.report && this.report.breach_check === false) return null;
    const card = this.card;
    const running = card.mode === "running";
    this.progressBar = h("div", { class: "progress", role: "progressbar", "aria-valuemin": "0", "aria-valuemax": "100", hidden: !running }, h("div", { class: "progress-bar" }));
    const found = this.breaches ? [...this.breaches.values()].filter((n) => n > 0).length : 0;
    const value = {
      idle: () => t("settings.not_checked"),
      running: () => "",
      done: () => (found ? tn("health.breach_done_found", found) : t("health.breach_done_none")),
      stopped: () => `${t("health.breach_stopped")}. ${card.reason === "locked" ? t("health.breach_stopped_locked") : t("health.breach_stopped_cancelled")}`,
      failed: () => `${t("health.breach_stopped")}. ${card.error}`,
    }[card.mode]();
    const button = running
      ? h("button", { class: "btn small", type: "button", dataset: { keep: "check" }, on: { click: () => invoke("health_breach_cancel").catch(() => {}) } }, t("common.cancel"))
      : h("button", { class: `btn small${lead ? " primary" : ""}`, type: "button", dataset: { keep: "check" }, disabled: !this.report.checked, on: { click: () => this.checkBreaches() } },
        card.mode === "idle" ? t("health.check") : t("health.check_again"));
    const row = settingsRow("shield", t("health.breach_check"), { value, info: t("health.privacy_note"), valueClass: card.mode === "failed" ? "warn" : "", control: button });
    row.classList.add("breach-row");
    this.progressText = row.valueEl;
    row.querySelector(".set-text").append(this.progressBar, h("button", { class: "link", type: "button", text: t("health.notice_title"), on: { click: () => this.aboutBreachCheck() } }));
    if (running) this.showProgress();
    return h("div", { class: "card set-card" }, row, this.watchSwitch());
  }

  /** "Check saved passwords for breaches automatically" (off by default): only the 5-character prefixes leave the PC. */
  watchSwitch() {
    const box = h("input", { type: "checkbox", checked: this.watch.enabled });
    box.addEventListener("change", () => this.setWatch(box));
    return settingsRow("sync", t("breach_watch.switch"), { control: box, value: this.watchValue(), info: t("breach_watch.info") });
  }

  /** What the automatic checks do, or when they last found something. */
  watchValue() {
    const last = Math.max(0, ...this.watch.found.map((f) => f.checked_at || 0));
    return last ? t("breach_watch.found_on", { date: formatDate(last, { dateStyle: "medium" }) }) : t("breach_watch.text");
  }

  async setWatch(box) {
    const enabled = box.checked;
    box.disabled = true;
    try {
      this.watch = breachWatch(await invoke("breach_watch_set", { enabled }));
      if (this.destroyed) return;
      toast(this.watch.enabled ? t("breach_watch.turned_on") : t("breach_watch.turned_off"));
      this.render();
    } catch (e) {
      box.checked = !enabled;
      box.disabled = false;
      if (this.hooks.onError) this.hooks.onError(e, () => { box.checked = enabled; this.setWatch(box); });
      else toast(errorText(e), "error");
    }
  }

  async refreshWatch() {
    try {
      const w = breachWatch(await invoke("breach_watch_status"));
      if (this.destroyed) return;
      this.watch = w;
      if (this.report) await this.loadExtra(w.found.map((f) => f.id));
      if (this.destroyed) return;
      if (this.report) this.render();
      this.markRead();
    } catch {
      // Locked meanwhile: the pane goes with the lock.
    }
  }

  showProgress() {
    const c = this.card;
    if (c.mode !== "running" || !this.progressBar) return;
    this.progressBar.hidden = false;
    this.progressBar.firstChild.style.width = `${c.pct}%`;
    this.progressBar.setAttribute("aria-valuenow", String(c.pct));
    this.progressText.textContent = tn("health.progress", c.total, { done: formatNumber(c.done) });
  }

  /** The app's breach check moved on (`health-breach`) or the pane just opened (`quiet`: no toast for a check that ended while it was closed). */
  async onBreach(status, { quiet = false } = {}) {
    if (this.destroyed) return;
    const was = this.card.mode;
    const card = breachCard(status);
    this.card = card;
    if (card.mode === "running" && was === "running" && this.progressBar && this.progressBar.isConnected) {
      this.showProgress();
      return;
    }
    // A new check, a stop or a lock: the earlier results are gone in the app too.
    this.breaches = null;
    if (card.mode === "done") {
      this.breaches = card.breaches;
      if (this.report) await this.loadExtra([...card.breaches].filter(([, c]) => c > 0).map(([id]) => id));
      if (!quiet && was === "running" && card.failed) toast(tn("health.failed", card.failed), "error");
    }
    if (!this.destroyed && this.report) this.render();
  }

  /** The notice of what the check sends and never sends, with "Don't show this again". True for "Check passwords". */
  async breachNotice() {
    const box = h("input", { type: "checkbox", checked: !!(this.report && this.report.breach_notice_hidden) });
    const ok = await confirmDialog({
      title: t("health.notice_title"),
      text: h("div", { class: "col" },
        h("p", { text: t("health.notice_text") }),
        h("label", { class: "check" }, box, t("health.notice_dont_show"))),
      confirm: t("health.notice_check"),
      iconName: "shield",
    });
    const hidden = box.checked;
    if (this.report) this.report.breach_notice_hidden = hidden;
    invoke("health_breach_notice", { hidden }).catch(() => {});
    return ok;
  }

  async aboutBreachCheck() {
    if (await this.breachNotice() && !this.destroyed && this.card.mode !== "running") this.startBreachCheck();
  }

  async checkBreaches() {
    if (this.card.mode === "running") return;
    if (breachNoticeNeeded(this.report) && !(await this.breachNotice())) return;
    if (!this.destroyed) this.startBreachCheck();
  }

  async startBreachCheck() {
    try {
      await this.onBreach(await invoke("health_breach_check"));
    } catch (e) {
      if (!this.destroyed) toast(errorText(e), "error");
    }
  }
}
