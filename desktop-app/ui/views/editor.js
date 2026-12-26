// Item editor for every kind: login, note, card, identity, and the typed kinds (SSH key, API
// credential, bank account, passport, driver's license, Wi-Fi network, software license, crypto
// wallet; their forms are in item-types-model.js). It works on the item's full copy
// (`get_item_for_edit`, secrets included), which only lives while the editor is open. A new item
// can switch between login, note, card and identity; a typed kind is picked from New, and no kind
// changes once the item is saved.
// Up front only what the item is; the rest sits under "More details" (closed for a new item, see `detailsOpen`).
// A login's password is checked as typed (`password_check`, on this PC only); it only warns, saving is never blocked.

import { askSave, clearErrorOnEdit, confirmDialog, copyToast, dialogHead, errorText, expiryText, formatCode, formatDate, formatNumber, h, icon, iconButton, infoTip, invoke, keyLabel, markInvalid, modal, mount, pressEscape, t, toast, tx } from "../lib.js";
import { errorCode } from "./account-keys-model.js";
import { generatorControls, generatorOptions, saveGeneratorOptions, usernamePanel } from "./generator.js";
import { siteOf } from "./generator-model.js";
import { appRows, cancelStep, detailsOpen, editorKey, effectiveRule, FIELD_NAME_MAX, FIELD_VALUE_MAX, hiddenApps, isAppPin, mergeEdit, notesCounter, notesMaxLength, ofSshKey, ruleBadge, ruleOf, ruleOptions, savedUrls, siteQuery, siteUrl, takeEscape, takeTheirs, titleForSite, urlRows } from "./editor-model.js";
import { DraftKeeper } from "./drafts-model.js";
import { CLASSIC_KINDS, formValues, isTypedKind, KIND_ICONS, kindLabel, selectOptions, sshCanSign, sshFileName, TYPED_KINDS, titleFromFields, typedForm, typedHeading, typedSave, typedTitlePlaceholder } from "./item-types-model.js";
import { checkContext, passwordFeedback } from "./password-issues-model.js";
import { itemVaultId, saveVaultChoices, vaultRoleLabel } from "./teams-model.js";
import { AttachmentsSection } from "./attachments.js";
import { hidden, isMac, onWindows } from "../platform.js";
import { itemAvatar, watchIcons } from "../siteicons.js";

const CHECK_DELAY_MS = 350;
const SITE_DELAY_MS = 150;
const SITE_LIMIT = 6;

// Editor styles are shared with the item view's website badges.
if (typeof document !== "undefined" && !document.getElementById("editor-css")) {
  document.head.append(h("link", { id: "editor-css", rel: "stylesheet", href: new URL("./editor.css", import.meta.url).href }));
}

export const KINDS = [
  ["login", t("kind.login"), "key"],
  ["note", t("kind.note"), "note"],
  ["card", t("card.label"), "creditCard"],
  ["identity", t("kind.identity"), "idCard"],
  ...TYPED_KINDS.map((kind) => [kind, kindLabel(kind), KIND_ICONS[kind]]),
];

const KIND_SHORT = { login: t("kind.login"), note: t("kind.note_short"), card: t("card.label"), identity: t("kind.identity") };

// One text per kind, for languages with gendered nouns.
const HEADINGS = {
  edit: { login: t("editor.edit_login"), note: t("editor.edit_note"), card: t("editor.edit_card"), identity: t("editor.edit_identity"), item: t("editor.edit_item") },
  new: { login: t("editor.new_login"), note: t("editor.new_note"), card: t("editor.new_card"), identity: t("editor.new_identity"), item: t("editor.new_item") },
};

const FIELD_KINDS = [
  ["text", t("editor.field_text")],
  ["hidden", t("editor.field_hidden")],
  ["url", t("editor.field_url")],
];

export const IDENTITY_GROUPS = [
  [t("identity.group_name"), [
    ["honorific", t("identity.honorific"), { placeholder: t("identity.honorific_placeholder"), autocomplete: "off" }],
    ["first_name", t("identity.first_name"), {}],
    ["middle_name", t("identity.middle_name"), {}],
    ["last_name", t("identity.last_name"), {}],
  ]],
  [t("identity.group_contact"), [
    ["email", t("identity.email"), { type: "email" }],
    ["phone", t("identity.phone"), { type: "tel" }],
  ]],
  [t("identity.group_address"), [
    ["address1", t("identity.address1"), {}],
    ["address2", t("identity.address2"), {}],
    ["address3", t("identity.address3"), {}],
    ["city", t("identity.city"), {}],
    ["region", t("identity.region"), {}],
    ["postal_code", t("identity.postal_code"), {}],
    ["country", t("identity.country"), {}],
  ]],
  [t("identity.group_other"), [
    ["company", t("identity.company"), {}],
    ["birth_date", t("identity.birth_date"), { type: "date" }],
  ]],
];

function blank(kind) {
  return {
    id: "", kind, title: "", username: "", password: "", urls: [], totp: null, notes: "", favorite: false, passkeys: [],
    card: kind === "card" ? {} : null, identity: kind === "identity" ? {} : null, fields: [], tags: [],
  };
}

let uid = 0;
const nextId = (p) => `${p}-${++uid}`;

/** A multi-line secret (a private key, a recovery phrase): dots until the eye shows it. */
function secretArea(props, onInput) {
  const area = h("textarea", { class: "input mono secret-area masked", spellcheck: "false", autocomplete: "off", rows: "4", ...props });
  area.addEventListener("input", onInput);
  const eye = iconButton("eye", t("common.show"), () => {
    const show = area.classList.contains("masked");
    area.classList.toggle("masked", !show);
    eye.title = show ? t("common.hide") : t("common.show");
    eye.setAttribute("aria-label", eye.title);
    eye.setAttribute("aria-pressed", String(show));
    mount(eye, icon(show ? "eyeOff" : "eye"));
  }, "");
  eye.setAttribute("aria-pressed", "false");
  return { input: area, el: h("div", { class: "input-group secret-area-group" }, area, eye) };
}

/** Adds "Generate PIN" to `secret` (a `secretInput`): a new PIN of `length` digits, weak ones skipped, shown in the field. */
function withPinGenerator(secret, length, onSet) {
  const button = iconButton("dice", t("editor.generate_pin"), async () => {
    let pin;
    try {
      pin = await invoke("generate_password", { options: { pin: true, pin_length: length } });
    } catch (e) {
      toast(errorText(e), "error");
      return;
    }
    if (!secret.input.isConnected) return;
    secret.input.value = pin;
    if (secret.input.type === "password") secret.el.querySelector("button").click();
    onSet(pin);
  }, "");
  secret.el.append(button);
  return secret;
}

function secretInput(props, onInput) {
  const input = h("input", { class: "input mono", type: "password", spellcheck: "false", autocomplete: "off", ...props });
  input.addEventListener("input", onInput);
  const eye = iconButton("eye", t("common.show"), () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    eye.title = show ? t("common.hide") : t("common.show");
    eye.setAttribute("aria-label", eye.title);
    mount(eye, icon(show ? "eyeOff" : "eye"));
  }, "");
  return { input, el: h("div", { class: "input-group" }, input, eye) };
}

const isItemChanged = (e) => errorCode(e) === "item_changed" || errorText(e) === t("errors.item_changed");

/** The name of a part of an item (`mergeEdit`'s keys) and whether it is a secret; null for what no form shows. */
function partName(key, kind) {
  const typed = isTypedKind(kind) && typedForm(kind).find((f) => f.key === key);
  if (typed) return { label: typed.label, secret: typed.key === "password" || String(typed.type).startsWith("secret") };
  if (key.startsWith("identity.")) {
    const row = IDENTITY_GROUPS.flatMap(([, rows]) => rows).find(([k]) => `identity.${k}` === key);
    return row ? { label: row[1] } : null;
  }
  return {
    title: { label: t("field.title") },
    username: { label: t("field.username") },
    password: { label: t("field.password"), secret: true },
    urls: { label: t("editor.website") },
    totp: { label: t("editor.totp"), secret: true },
    notes: { label: t("field.notes") },
    fields: { label: t("editor.custom_fields") },
    tags: { label: t("editor.tags") },
    favorite: { label: t("editor.favorite") },
    ai_access: { label: t("editor.ai_share") },
    passkeys: { label: t("field.passkeys") },
    android_apps: { label: t("field.android_apps") },
    android_never_show: { label: t("field.android_apps") },
    "card.cardholder_name": { label: t("vault.cardholder") },
    "card.number": { label: t("card.number"), secret: true },
    "card.expiry_month": { label: t("card.expires") },
    "card.expiry_year": { label: t("card.expires") },
    "card.security_code": { label: t("vault.security_code"), secret: true },
    "card.pin": { label: t("card.pin"), secret: true },
  }[key] || null;
}

/** What the changed dialog shows of part `key` of `item`. */
function partText(key, item) {
  const [name, sub] = key.split(".");
  const value = sub ? (item[name] || {})[sub] : item[key];
  if (key.startsWith("card.expiry")) return expiryText((item.card || {}).expiry_month, (item.card || {}).expiry_year);
  if (key === "fields") return (value || []).map((f) => `${f.name}: ${f.value}`).join(", ");
  if (key === "passkeys") return (value || []).map((pk) => pk.user_name || pk.rp_id).join(", ");
  if (Array.isArray(value) && value.every((v) => typeof v === "string")) return value.join(", ");
  if (typeof value === "string") return value;
  return value === null || value === undefined || value === false ? "" : t("editor.conflict_changed");
}

/**
 * What `mergeEdit` found new in the other version `fresh`, one row per name: `[{ label, secret, text, both, mine, keys }]`.
 * `mine`: what `item` (both together) has there, for the rows both changed.
 */
export function newerRows(theirs, fresh, item) {
  const rows = new Map();
  for (const { key, both } of theirs) {
    // One SSH key is one choice: its parts never come from two versions.
    const shown = ofSshKey(key) ? "ssh_key.private_key" : key;
    const name = partName(shown, fresh.kind);
    if (!name) continue;
    const had = rows.get(name.label);
    const secret = !!name.secret || (key === "fields" && [...(fresh.fields || []), ...(item.fields || [])].some((f) => f.kind === "hidden"));
    rows.set(name.label, {
      label: name.label,
      secret,
      text: partText(shown, fresh),
      mine: partText(shown, item),
      both: both || !!(had && had.both),
      keys: [...(had ? had.keys : []), key],
    });
  }
  return [...rows.values()];
}

/** The parts to take from the newer version: the rows both changed where the user chose it. */
export const theirKeys = (rows) => rows.filter((r) => r.both && r.pick === "theirs").flatMap((r) => r.keys);

/** One value of a row of the changed dialog. */
function conflictValue(label, text, secret, id) {
  if (!text) return h("div", { class: "faint", id, text: t("editor.conflict_empty") });
  if (secret) return secretInput({ value: text, readonly: true, "aria-label": label }, () => {}).el;
  return h("div", { class: "conflict-text selectable", id, text });
}

/** A row both changed: the two values, and which one stays (`row.pick`; the user's own until they say otherwise). */
function conflictChoice(row) {
  const group = `conflict-${Math.random().toString(36).slice(2)}`;
  row.pick = "mine";
  const option = (pick, title, text) => {
    const id = `${group}-${pick}`;
    return h("div", { class: "conflict-option" },
      h("label", {},
        h("input", {
          type: "radio",
          name: group,
          value: pick,
          checked: pick === row.pick,
          "aria-describedby": text && row.secret ? null : id,
          on: { change: () => { row.pick = pick; } },
        }),
        h("span", { text: title })),
      conflictValue(`${row.label}: ${title}`, text, row.secret, id));
  };
  return h("div", { class: "value conflict-choice", role: "radiogroup", "aria-label": row.label },
    option("mine", t("editor.conflict_mine"), row.mine),
    option("theirs", t("editor.conflict_theirs"), row.text),
    h("div", { class: "hint", text: t("editor.conflict_both") }));
}

/**
 * The item changed while it was edited: what is new in the other version, and what to do with the edit. Resolves
 * "save" (both together; where both changed the same, `theirKeys` says what the user chose), "newer" (the edit is
 * dropped) or "keep" (back to the form; also Esc). `draft`: the edit is a draft that isn't in a form yet, so "save" goes
 * on editing and "keep" leaves it for later.
 */
export function openChangedDialog(rows, { draft = false } = {}) {
  return new Promise((resolve) => {
    let answer = "keep";
    const m = modal({ label: t("editor.conflict_title"), cls: "compare", onClose: () => resolve(answer) });
    const button = (label, cls, value) => h("button", { class: `btn ${cls}`.trim(), type: "button", text: label, on: { click: () => { answer = value; m.close(); } } });
    const keep = button(draft ? t("common.cancel") : t("editor.keep_editing"), "", "keep");
    mount(m.box,
      h("div", { class: "row" }, h("span", { class: "modal-icon" }, icon("history")), h("h2", { class: "grow", text: t("editor.conflict_title") })),
      h("p", { text: t("editor.conflict_text") }),
      h("div", { class: "section-title", text: t("editor.conflict_newer") }),
      h("div", { class: "fields conflict-rows" }, rows.map((r) => h("div", { class: "frow" },
        h("span", { class: "label", text: r.label }),
        r.both ? conflictChoice(r) : h("div", { class: "value" }, conflictValue(r.label, r.text, r.secret, null))))),
      rows.every((r) => r.both) ? null : h("p", { class: "muted", text: t("editor.conflict_rest") }),
      h("div", { class: "row modal-actions" },
        button(t("editor.conflict_discard"), "danger", "newer"),
        h("span", { class: "spacer" }),
        keep,
        button(draft ? t("editor.keep_editing") : t("editor.conflict_save"), "primary", "save")));
    keep.focus();
  });
}

export function ruleBadgeEl(rule) {
  const badge = h("span", { class: "rule-badge" });
  paintBadge(badge, rule);
  return badge;
}

export function itemRuleBadge(item, { url = null, app = null }) {
  if (app !== null) return ruleBadgeEl((item.android_never_show || []).includes(app) ? "never" : null);
  return ruleBadgeEl(effectiveRule(url, ruleOf(item.url_rules, url)));
}

function paintBadge(badge, rule) {
  const text = ruleBadge(rule);
  badge.textContent = text || "";
  badge.hidden = !text;
}

/** Popular sites suggested under `input` as it is typed; `query(text)` is what to look up, `onPick({ name, domain })` gets the choice. Esc closes only the list. */
function siteSuggest(input, query, onPick) {
  let shown = [];
  let active = -1;
  let seq = 0;
  let timer = null;
  const list = h("div", { class: "tag-suggest site-suggest", id: nextId("e-sites"), role: "listbox", "aria-label": t("editor.site_suggestions"), hidden: true });
  input.setAttribute("role", "combobox");
  input.setAttribute("aria-autocomplete", "list");
  input.setAttribute("aria-controls", list.id);
  input.setAttribute("aria-expanded", "false");
  const close = () => {
    seq += 1;
    clearTimeout(timer);
    shown = [];
    active = -1;
    list.hidden = true;
    input.setAttribute("aria-expanded", "false");
  };
  const pick = (site) => {
    close();
    onPick(site);
  };
  const paint = () => {
    mount(list, shown.map((site, i) => h("button", {
      class: `tag-option${i === active ? " active" : ""}`,
      type: "button",
      role: "option",
      tabindex: "-1",
      "aria-selected": String(i === active),
      on: { mousedown: (e) => { e.preventDefault(); pick(site); } },
    }, itemAvatar({ title: site.name, kind: "login", site: site.domain }), h("span", { class: "grow", text: site.name }), h("span", { class: "faint", text: site.domain }))));
    list.hidden = !shown.length;
    input.setAttribute("aria-expanded", String(!list.hidden));
    if (shown.length) watchIcons(list);
  };
  const lookup = async () => {
    const n = ++seq;
    const q = query(input.value);
    const found = q ? await invoke("site_suggestions", { query: q, limit: SITE_LIMIT }).catch(() => []) : [];
    if (n !== seq || document.activeElement !== input) return;
    shown = Array.isArray(found) ? found : [];
    active = -1;
    paint();
  };
  input.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(lookup, SITE_DELAY_MS);
  });
  input.addEventListener("blur", close);
  input.addEventListener("keydown", (e) => {
    if (list.hidden || e.isComposing || takeEscape(e, close)) return;
    if (e.key === "ArrowDown") active = (active + 1) % shown.length;
    else if (e.key === "ArrowUp") active = active <= 0 ? shown.length - 1 : active - 1;
    else if (e.key === "Enter" && active >= 0) pick(shown[active]);
    else return;
    e.preventDefault();
    e.stopPropagation();
    if (!list.hidden) paint();
  });
  return h("div", { class: "site-field" }, input, list);
}

/** Shows `el` under `anchor` until Esc, an outside click, a scroll, window blur or `close()`. `tabCloses`: Tab closes it too (menus); a dropdown closes once focus leaves it. */
function popover(anchor, el, { tabCloses = false, onClose = null } = {}) {
  let open = true;
  const close = (restoreFocus = true) => {
    if (!open) return;
    open = false;
    document.removeEventListener("mousedown", outside, true);
    document.removeEventListener("scroll", scrolled, true);
    window.removeEventListener("blur", lost);
    window.removeEventListener("resize", lost);
    el.remove();
    anchor.setAttribute("aria-expanded", "false");
    if (onClose) onClose();
    if (restoreFocus && anchor.isConnected) anchor.focus({ preventScroll: true });
  };
  // A press on the anchor is left to its click, which closes the popover.
  const outside = (e) => { if (!el.contains(e.target) && !anchor.contains(e.target)) close(false); };
  const scrolled = (e) => { if (!el.contains(e.target)) close(false); };
  const lost = () => close(false);
  el.addEventListener("keydown", (e) => {
    if (takeEscape(e, close) || !(tabCloses && e.key === "Tab")) return;
    e.preventDefault();
    e.stopPropagation();
    close();
  });
  if (!tabCloses) el.addEventListener("focusout", (e) => { if (e.relatedTarget && !el.contains(e.relatedTarget) && e.relatedTarget !== anchor) close(false); });
  document.body.append(el);
  const r = anchor.getBoundingClientRect();
  const m = el.getBoundingClientRect();
  el.style.left = `${Math.max(8, Math.min(r.right - m.width, window.innerWidth - m.width - 8))}px`;
  el.style.top = `${r.bottom + m.height + 8 > window.innerHeight ? Math.max(8, r.top - m.height - 4) : r.bottom + 4}px`;
  anchor.setAttribute("aria-expanded", "true");
  document.addEventListener("mousedown", outside, true);
  document.addEventListener("scroll", scrolled, true);
  window.addEventListener("blur", lost);
  window.addEventListener("resize", lost);
  return { anchor, close };
}

/** Tag chips with suggestions from `vault_tags`. Enter, comma or Tab adds the typed text; Backspace in the empty box removes the last chip. */
export function tagEditor(initial, onChange) {
  let tags = [...(initial || [])];
  let known = [];
  let active = -1;
  let shown = [];
  const id = nextId("e-tags");
  const input = h("input", { class: "tag-input", id, spellcheck: "false", autocomplete: "off", placeholder: t("editor.add_tag"), "aria-autocomplete": "list" });
  const chips = h("div", { class: "tag-chips" });
  const menu = h("div", { class: "tag-suggest", role: "listbox", hidden: true });
  const box = h("div", { class: "tag-editor input", on: { click: (e) => { if (e.target === box || e.target === chips) input.focus(); } } }, chips, input);
  invoke("vault_tags").then((list) => { known = (list || []).map((x) => x.tag); }).catch(() => {});

  const same = (a, b) => a.trim().toLowerCase() === b.trim().toLowerCase();
  const changed = () => { renderChips(); if (onChange) onChange(); };
  const add = (text) => {
    const tag = String(text || "").trim().replace(/^\/+|\/+$/g, "").replace(/\s*\/\s*/g, "/");
    if (tag && !tags.some((x) => same(x, tag))) tags.push(tag);
    input.value = "";
    closeMenu();
    changed();
  };
  const remove = (tag) => {
    tags = tags.filter((x) => x !== tag);
    changed();
    input.focus();
  };
  const renderChips = () => mount(chips, tags.map((tag) => h("span", { class: "chip tag-chip" },
    icon("tag"), h("span", { text: tag }),
    h("button", { class: "chip-x", type: "button", title: t("editor.remove_tag", { tag }), "aria-label": t("editor.remove_tag", { tag }), on: { click: (e) => { e.stopPropagation(); remove(tag); } } }, icon("close")))));
  const closeMenu = () => { menu.hidden = true; active = -1; shown = []; };
  const openMenu = () => {
    const q = input.value.trim().toLowerCase();
    shown = known.filter((k) => !tags.some((x) => same(x, k)) && (!q || k.toLowerCase().includes(q))).slice(0, 8);
    if (!shown.length) return closeMenu();
    active = Math.min(active, shown.length - 1);
    mount(menu, shown.map((tag, i) => h("button", {
      class: `tag-option${i === active ? " active" : ""}`,
      type: "button",
      role: "option",
      "aria-selected": String(i === active),
      tabindex: "-1",
      on: { mousedown: (e) => { e.preventDefault(); add(tag); } },
    }, icon("tag"), tag)));
    menu.hidden = false;
  };
  input.addEventListener("input", () => {
    active = -1;
    openMenu();
    // A tag being typed counts already: Save must be ready for a click on it.
    if (onChange && input.value.trim()) onChange();
  });
  input.addEventListener("focus", openMenu);
  input.addEventListener("blur", () => { if (input.value.trim()) add(input.value); else closeMenu(); });
  input.addEventListener("keydown", (e) => {
    if (!menu.hidden && takeEscape(e, closeMenu)) return;
    if (e.key === "ArrowDown" && shown.length) { e.preventDefault(); active = (active + 1) % shown.length; openMenu(); }
    else if (e.key === "ArrowUp" && shown.length) { e.preventDefault(); active = (active - 1 + shown.length) % shown.length; openMenu(); }
    else if (e.key === "Enter" || e.key === ",") {
      if (active >= 0 && shown[active]) { e.preventDefault(); add(shown[active]); }
      else if (input.value.trim()) { e.preventDefault(); add(input.value); }
    } else if (e.key === "Tab" && input.value.trim()) { add(input.value); }
    else if (e.key === "Backspace" && !input.value && tags.length) { remove(tags[tags.length - 1]); }
  });
  renderChips();
  return {
    id,
    el: h("div", { class: "tag-field" }, box, menu),
    values: () => {
      if (input.value.trim()) add(input.value);
      return [...tags];
    },
    /** The tags without ending the one being typed. */
    peek: () => (input.value.trim() ? [...tags, input.value.trim()] : [...tags]),
  };
}

export class Editor {
  /**
   * @param {object|null} item the item's full copy (`get_item_for_edit`), or null for a new one
   * @param {{kind?: string, tags?: string[], vaults?: object[], vault?: string}} options a new item's kind and tags;
   * with shared vaults open, the vaults it can be saved in and the one chosen first. `drafts`: `{ put, discard }`, to
   * keep what is typed until it is saved
   */
  constructor(pane, item, hooks, options = {}) {
    this.pane = pane;
    this.hooks = hooks;
    this.item = item ? JSON.parse(JSON.stringify(item)) : blank(options.kind || "login");
    if (!item && options.tags) this.item.tags = [...options.tags];
    this.item.card = this.item.card || {};
    this.item.identity = this.item.identity || {};
    // A typed kind's form values by field key (`wifi.ssid`, `password`...).
    this.typedValues = formValues(this.item, this.item.kind);
    this.pasteSeq = 0;
    this.fieldRows = (this.item.fields || []).map((f) => ({ name: f.name || "", value: f.value || "", kind: f.kind || "text" }));
    // "Save in": new items only, and only with more than one editable vault.
    this.saveChoices = item ? [] : saveVaultChoices(options.vaults || []);
    this.saveVault = options.vault || (this.saveChoices[0] && this.saveChoices[0].id) || null;
    this.detailsShown = detailsOpen(this.item);
    this.startAt = options.focus || null;
    this.dirty = false;
    // Files added, renamed or removed here: they are saved at once (not with Save), so Cancel shows them too.
    this.filesChanged = false;
    this.pwSeq = 0;
    this.pwTimer = null;
    this.genSeq = 0;
    this.nameSeq = 0;
    this.nameTimer = null;
    this.render();
    // To tell what the user changed from what changed elsewhere, if the item did meanwhile (`mergeEdit`).
    this.loaded = item ? JSON.parse(JSON.stringify(item)) : null;
    // A new item's too: what is preset there (tag, options) makes no draft.
    this.untouched = JSON.parse(JSON.stringify(this.collect()));
    this.vaultId = (item && itemVaultId(item)) || "";
    this.keepDrafts(options.drafts, "");
  }

  get dirty() {
    return !!this.edited;
  }

  set dirty(on) {
    this.edited = on;
    this.paintSave();
    if (on && this.keeper) this.keeper.changed();
  }

  /** An item's Save is quiet until something changed; a new one's is ready, and says what is missing. */
  paintSave() {
    if (!this.saveBtn) return;
    const nothing = !!this.item.id && !this.edited;
    this.saveBtn.disabled = nothing || !!this.saving;
    this.saveBtn.title = nothing ? t("settings.no_changes") : "";
  }

  /** Writes what is typed as a draft (drafts-model.js), so that a lock doesn't lose it. */
  keepDrafts(drafts, id) {
    if (this.keeper) this.keeper.stop();
    this.drafts = drafts || null;
    this.keeper = drafts
      ? new DraftKeeper({
          id,
          put: drafts.put,
          discard: drafts.discard,
          input: () => {
            const mine = this.collect({ peek: true });
            return {
              vault_id: this.item.id ? this.vaultId : this.saveVault || "",
              item_id: this.item.id || "",
              kind: this.item.kind,
              title: mine.title,
              base_updated_at: (this.loaded && this.loaded.updated_at) || 0,
              base: this.untouched,
              mine,
            };
          },
        })
      : null;
  }

  /**
   * Goes on with an edit that wasn't saved: `item` is the form with it, `draftId` its draft; without one it is a start
   * (a generated password) that nothing kept yet.
   */
  resume(item, draftId = "") {
    this.item = JSON.parse(JSON.stringify(item));
    this.item.card = this.item.card || {};
    this.item.identity = this.item.identity || {};
    this.typedValues = formValues(this.item, this.item.kind);
    this.fieldRows = (this.item.fields || []).map((f) => ({ name: f.name || "", value: f.value || "", kind: f.kind || "text" }));
    this.detailsShown = this.detailsShown || detailsOpen(this.item);
    this.keepDrafts(this.drafts, draftId);
    this.render();
    if (draftId) {
      mount(this.back, icon("history"), h("span", { class: "grow", text: t("editor.draft_back") }),
        h("button", { class: "btn small", type: "button", text: t("editor.discard_confirm"), on: { click: () => this.cancel() } }));
      this.back.hidden = false;
    }
    if (draftId) {
      this.edited = true;
      this.paintSave();
    } else this.dirty = true;
  }

  /** The form was left without saving, by the user's choice. */
  dropDraft() {
    if (this.keeper) this.keeper.end();
  }

  render() {
    const it = this.item;
    const mark = () => { this.dirty = true; };
    const input = (id, value, props = {}) => {
      const el = h("input", { class: "input", id, value: value || "", spellcheck: "false", ...props });
      el.addEventListener("input", mark);
      return el;
    };

    this.title = input("e-title", it.title, { autocomplete: "off" });
    // Popular sites are suggested for a new login's Name; the website fills it unless the user typed one (`autoTitle`).
    this.suggestSites = !it.id;
    this.autoTitle = false;
    this.title.addEventListener("input", () => { this.autoTitle = false; });
    const titleField = this.suggestSites
      ? siteSuggest(this.title, (text) => (this.item.kind === "login" ? text.trim() : ""), (site) => this.useSite(site))
      : this.title;
    this.username = input("e-user", it.username, { autocomplete: "off" });
    this.password = input("e-pass", it.password, { type: "password", autocomplete: "new-password", class: "input mono" });
    // One row per website or desktop-app pin, each with its match rule; Android apps only hide or show.
    this.urlRows = urlRows(it.urls, it.url_rules);
    if (!this.urlRows.length) this.urlRows.push({ url: "", rule: "subdomains" });
    this.urlFirst = h("div", { class: "url-rows", role: "group", "aria-labelledby": "e-url-label" });
    this.urlMore = h("div", { class: "url-rows", role: "group", "aria-labelledby": "e-urls-label" });
    this.renderUrlRows();
    this.appRows = appRows(it.android_apps, it.android_never_show);
    this.appList = h("div", { class: "url-rows", role: "group", "aria-labelledby": "e-apps-label" });
    this.renderAppRows();
    this.pwUndo = h("div", { role: "status" });
    this.lastGenerated = "";
    this.pwCheck = h("div", { class: "pw-check", role: "status", "aria-live": "polite", "aria-label": t("editor.pw_check") });
    this.password.addEventListener("input", () => this.schedulePasswordCheck());
    for (const el of [this.username, this.title]) el.addEventListener("input", () => this.schedulePasswordCheck());
    // The secret makes every future code: dots like the password, and the current code only with it.
    const totp = secretInput({ id: "e-totp", value: it.totp || "", placeholder: t("editor.totp_placeholder") }, mark);
    this.totp = totp.input;
    totp.el.querySelector("button").addEventListener("click", () => this.checkTotp());
    this.totpStatus = h("div", { class: "hint" });
    // Reading the screen is Windows only.
    // Windows reads the screen itself; elsewhere a screenshot does, from a file or the clipboard.
    const scanBtn = (cmd, iconName, text, tip) => h("button", { class: "btn small", type: "button", title: tip, on: { click: () => this.scanTotp(cmd) } }, icon(iconName), text);
    this.totpScanBtns = onWindows()
      ? [scanBtn("qr_scan_screen", "qr", t("editor.scan_qr"), t("editor.scan_qr_tip"))]
      : [
          scanBtn("totp_qr_from_file", "image", t("server.qr_from_picture"), null),
          scanBtn("totp_qr_from_clipboard", "qr", t("server.qr_from_clipboard"), t("server.qr_from_clipboard_other")),
        ];
    this.totpChoices = h("span", { class: "totp-scan" });
    this.totpScan = h("div", { class: "totp-scan" }, this.totpScanBtns, this.totpChoices);
    this.notes = h("textarea", { class: "input", id: "e-notes", rows: "4", maxlength: String(notesMaxLength((it.notes || "").length)) });
    this.notes.value = it.notes || "";
    this.notesCount = h("div", { class: "hint notes-count", "aria-live": "polite" });
    const countNotes = () => {
      const c = notesCounter(this.notes.value.length);
      this.notesCount.hidden = !c;
      this.notesCount.textContent = c ? t("editor.notes_count", { count: formatNumber(c.count), max: formatNumber(c.max) }) : "";
      this.notesCount.classList.toggle("full", !!c?.full);
    };
    countNotes();
    this.notes.addEventListener("input", mark);
    this.notes.addEventListener("input", countNotes);
    // A note's text and a login's notes sit up front; a card's or identity's notes go under More details (showKind moves the field).
    this.notesField = h("div", { class: "field" }, h("label", { for: "e-notes", text: t("field.notes") }), this.notes, this.notesCount);
    this.notesMain = h("div", { class: "notes-slot" });
    this.notesMore = h("div", { class: "notes-slot" });
    this.favorite = h("input", { type: "checkbox", checked: it.favorite });
    this.aiShare = h("input", { type: "checkbox", id: "e-ai", checked: !!it.ai_access });
    this.aiMode = h("select", { class: "input", id: "e-ai-mode" },
      h("option", { value: "ask", text: t("editor.ai_ask") }),
      h("option", { value: "allow", text: t("editor.ai_allow") }));
    this.aiMode.value = it.ai_access === "allow" ? "allow" : "ask";
    // In a shared vault every use asks.
    const aiShared = !!(it.vault && !it.vault.home);
    if (aiShared) {
      this.aiMode.value = "ask";
      this.aiMode.disabled = true;
    }
    this.aiModeRow = h("div", { class: "field" },
      h("label", { for: "e-ai-mode", text: t("editor.ai_mode") }),
      this.aiMode,
      h("span", { class: "hint", text: t(aiShared ? "editor.ai_mode_shared" : "editor.ai_mode_hint") }));
    this.aiModeRow.hidden = !this.aiShare.checked;
    this.aiShare.addEventListener("change", () => { this.aiModeRow.hidden = !this.aiShare.checked; this.dirty = true; });
    this.aiMode.addEventListener("change", () => { this.dirty = true; });
    this.favorite.addEventListener("change", mark);
    this.error = h("div", { class: "error-text", role: "alert" });

    this.reveal = iconButton("eye", t("password.show"), () => this.showPassword(this.password.type === "password"), "");
    const genBtn = iconButton("dice", t("editor.generate"), () => this.generate(), "");
    const genOptions = iconButton("chevronDown", t("editor.generator_options"), () => this.openGenerator(genOptions), "gen-more");
    genOptions.setAttribute("aria-haspopup", "dialog");
    genOptions.setAttribute("aria-expanded", "false");

    // The login's site goes along only with "Mention the website".
    const userGenSlot = h("div");
    const userGenBtn = iconButton("dice", t("editor.generate_username"), () => {
      if (userGenSlot.firstChild) {
        mount(userGenSlot);
        return;
      }
      mount(userGenSlot, usernamePanel((value) => {
        this.username.value = value;
        this.dirty = true;
        mount(userGenSlot);
        this.username.focus();
        this.schedulePasswordCheck();
      }, { website: siteOf(this.urlText()) }));
    }, "");

    let totpTimer = null;
    this.totp.addEventListener("input", () => {
      clearTimeout(totpTimer);
      totpTimer = setTimeout(() => this.checkTotp(), 250);
    });

    this.kindButtons = KINDS.map(([kind, label, iconName]) =>
      h("button", { type: "button", class: it.kind === kind ? "active" : "", title: label, "aria-label": label, dataset: { kind }, on: { click: () => this.setKind(kind) } }, icon(iconName), h("span", { class: "seg-label", text: KIND_SHORT[kind] || label })));
    // A saved item keeps its kind, and a typed kind comes from New: only a new login, note, card or
    // identity can switch.
    const switchable = !it.id && CLASSIC_KINDS.includes(it.kind);
    const kind = switchable
      ? h("div", { class: "segmented kinds", role: "tablist", "aria-label": t("editor.item_type") }, this.kindButtons.filter((b) => CLASSIC_KINDS.includes(b.dataset.kind)))
      : null;

    this.loginMain = h(
      "div",
      { class: "col" },
      h("div", { class: "field" }, h("div", { class: "label", id: "e-url-label", text: t("editor.website") }), this.urlFirst),
      // A row each: side by side, the password's box beside its three buttons is too narrow to read one.
      h("div", { class: "field" }, h("label", { for: "e-user", text: t("editor.username") }),
        h("div", { class: "input-group" }, this.username, userGenBtn)),
      h("div", { class: "field" }, h("label", { for: "e-pass", text: t("field.password") }),
        h("div", { class: "input-group" }, this.password, this.reveal, genBtn, genOptions), this.pwUndo, this.pwCheck),
      h("div", { class: "field" }, h("label", { for: "e-totp", text: t("editor.totp") }), totp.el, this.totpScan, this.totpStatus),
      userGenSlot,
    );
    this.loginMore = h(
      "div",
      { class: "col" },
      h("div", { class: "field" }, h("div", { class: "label", id: "e-urls-label", text: t("editor.more_websites") }), this.urlMore,
        // The auto-type pin is hidden on Linux (no auto-type there).
        h("div", { class: "row url-actions" },
          h("button", { class: "btn small", type: "button", on: { click: () => this.addUrl() } }, icon("plus"), t("editor.add_website")),
          hidden("editor.urls_pin_hint") ? null
            : infoTip(t("editor.urls_pin_hint", { app: t("editor.urls_hint_app_code"), example: t("editor.urls_hint_example_code") }), t("editor.more_websites")))),
      this.appRows.length
        ? h("div", { class: "field" }, h("div", { class: "label", id: "e-apps-label", text: t("field.android_apps") }), this.appList)
        : null,
    );
    this.cardFields = this.renderCard(mark);
    this.identityFields = this.renderIdentity(mark);
    this.typedFields = this.renderTyped(mark);

    this.vaultSelect = null;
    if (this.saveChoices.length > 1) {
      this.vaultSelect = h("select", { class: "input", id: "e-vault" }, this.saveChoices.map((v) =>
        h("option", { value: v.id, text: v.home ? v.name : t("editor.save_in_shared", { vault: v.name, role: vaultRoleLabel(v) || t("teams.vault_kind_team") }) })));
      this.vaultSelect.value = this.saveVault || this.saveChoices[0].id;
      this.vaultSelect.addEventListener("change", () => { this.saveVault = this.vaultSelect.value; mark(); });
    }

    this.passkeyList = h("div", { class: "fields" });
    this.renderPasskeys();

    this.fieldList = h("div", { class: "custom-fields" });
    this.renderFieldRows();
    this.tags = tagEditor(it.tags, mark);

    // An item's files: Add file once the item is saved (a new one says to save first).
    this.files = new AttachmentsSection(it, {
      caps: { edit: true, reveal: true, readOnly: false, fillOnly: false },
      editor: true,
      onChanged: () => { this.filesChanged = true; },
      onSaveFirst: () => this.save({ addFile: true }),
      onError: (e) => toast(errorText(e), "error"),
    });

    const detailsId = nextId("e-more");
    this.detailsToggle = h("button", {
      class: "more-toggle",
      type: "button",
      "aria-controls": detailsId,
      on: { click: () => this.showDetails(this.details.hidden) },
    }, h("span", { class: "grow", text: t("editor.more_details") }), icon("chevronDown"));

    const form = h(
      "form",
      { class: "editor", on: { submit: (e) => { e.preventDefault(); this.save(); } } },
      h("div", { class: "pane-header" },
        this.heading = h("h2", { class: "grow" }),
        kind),
      this.back = h("div", { class: "locked-note draft-note", role: "status", hidden: true }),
      h("div", { class: "card editor-card" },
        h("div", { class: "field" }, h("label", { for: "e-title", text: t("field.title") }), titleField),
        // In sight, not under "More details": a private login saved into a shared vault is seen by all its members.
        this.vaultSelect
          ? h("div", { class: "field" }, h("label", { for: "e-vault", text: t("editor.save_in") }), this.vaultSelect,
              h("span", { class: "hint", text: t("editor.save_in_hint") }))
          : null,
        this.loginMain,
        this.cardFields,
        this.identityFields,
        this.typedFields,
        this.notesMain,
        this.detailsToggle),
      this.details = h("div", { class: "more-body", id: detailsId }, h("div", { class: "card editor-card" },
        this.loginMore,
        this.notesMore,
        h("div", { class: "col" },
          h("div", { class: "label", text: t("editor.custom_fields") }),
          this.fieldList,
          h("div", { class: "row" },
            h("button", { class: "btn small", type: "button", on: { click: () => this.addField() } }, icon("plus"), t("editor.add_field")))),
        h("div", { class: "field" }, h("label", { for: this.tags.id, text: t("editor.tags") }), this.tags.el,
          h("span", { class: "hint", text: t("editor.tags_hint") })),
        h("label", { class: "check" }, this.favorite, t("editor.favorite")),
        h("div", { class: "col" },
          h("label", { class: "check" }, this.aiShare, t("editor.ai_share"),
            infoTip(t("editor.ai_share_info"), t("editor.ai_share"))),
          this.aiModeRow)),
      this.files.el ? h("div", { class: "card editor-card editor-files" }, this.files.el) : null,
      it.passkeys && it.passkeys.length ? (this.passkeySection = h("div", { class: "col" }, h("div", { class: "section-title", text: t("field.passkeys") }), this.passkeyList)) : null),
      // In the footer, so a failed Save is seen wherever the form is scrolled to. A field's own error stands under it.
      h("div", { class: "row sticky-actions" },
        this.error,
        h("span", { class: "faint key-hints" }, tx("editor.shortcuts", { save: h("kbd", { text: keyLabel("Mod+S") }), cancel: h("kbd", { text: t("keys.esc") }) })),
        h("span", { class: "spacer" }),
        h("button", { class: "btn", type: "button", text: t("common.cancel"), on: { click: () => this.cancel() } }),
        this.saveBtn = h("button", { class: "btn primary", type: "submit", text: t("common.save") })),
    );
    this.form = form;
    clearErrorOnEdit(form, this.error);
    // Keys are caught on the whole window: after a click on empty space the focus is on the body.
    this.detachKeys();
    this.keys = (e) => {
      if (!form.isConnected) {
        this.detachKeys();
        return;
      }
      const target = e.target;
      const where = this.pane.contains(target) ? "editor"
        : !target || target === document.body || target === document.documentElement ? "page" : "other";
      const action = editorKey(e, { mac: isMac(), where, dialog: !!document.querySelector(".modal-backdrop") });
      if (!action) return;
      e.preventDefault();
      e.stopPropagation();
      // Nothing changed: Save only closes the form.
      if (action === "cancel" || (this.item.id && !this.dirty)) this.cancel();
      else this.save();
    };
    document.addEventListener("keydown", this.keys);
    // The window goes away or behind another one: what was typed is written now.
    this.away = () => {
      if (this.keeper && this.isOpen()) this.keeper.flush();
    };
    window.addEventListener("blur", this.away);
    document.addEventListener("visibilitychange", this.away);

    this.paintSave();
    mount(this.pane, h("div", { class: "pane-inner" }, form));
    this.showDetails(this.detailsShown);
    this.showKind();
    if (it.totp) this.checkTotp();
    if (it.card && it.card.number) this.checkCard();
    if (it.password) this.checkPassword();
    if (this.startAt === "password" && this.password && !this.password.closest("[hidden]")) {
      this.password.focus();
      this.password.select();
    } else this.title.focus();
  }

  renderCard(mark) {
    const c = this.item.card || {};
    this.cardHolder = h("input", { class: "input", id: "e-holder", value: c.cardholder_name || "", spellcheck: "false", autocomplete: "off" });
    this.cardHolder.addEventListener("input", mark);
    let timer = null;
    this.cardNumber = secretInput({ id: "e-cardno", value: c.number || "", inputmode: "numeric", placeholder: t("editor.card_number_placeholder") }, () => {
      mark();
      clearTimeout(timer);
      timer = setTimeout(() => this.checkCard(), 200);
    });
    this.cardStatus = h("div", { class: "hint" });
    const months = [["0", t("editor.month")], ...Array.from({ length: 12 }, (_, i) => [String(i + 1), String(i + 1).padStart(2, "0")])];
    this.cardMonth = h("select", { class: "input", id: "e-month", "aria-label": t("editor.expiry_month") }, months.map(([v, label]) => h("option", { value: v, text: label })));
    this.cardMonth.value = String(c.expiry_month || 0);
    this.cardMonth.addEventListener("change", mark);
    this.cardYear = h("input", { class: "input", id: "e-year", type: "number", min: "2000", max: "2099", placeholder: t("editor.year"), value: c.expiry_year ? String(c.expiry_year) : "", "aria-label": t("editor.expiry_year") });
    this.cardYear.addEventListener("input", mark);
    this.cardCode = secretInput({ id: "e-cvv", value: c.security_code || "", inputmode: "numeric", maxlength: "8" }, mark);
    // Card PINs are four digits by default.
    this.cardPin = withPinGenerator(secretInput({ id: "e-pin", value: c.pin || "", inputmode: "numeric", maxlength: "12" }, mark), 4, mark);
    return h("div", { class: "col" },
      h("div", { class: "field" }, h("label", { for: "e-holder", text: t("card.holder") }), this.cardHolder),
      h("div", { class: "field" }, h("label", { for: "e-cardno", text: t("card.number") }), this.cardNumber.el, this.cardStatus),
      h("div", { class: "two" },
        h("div", { class: "field" }, h("label", { for: "e-month", text: t("card.expires") }),
          h("div", { class: "input-group" }, this.cardMonth, this.cardYear)),
        h("div", { class: "field" }, h("label", { for: "e-cvv", text: t("card.security_code") }), this.cardCode.el)),
      h("div", { class: "two" },
        h("div", { class: "field" }, h("label", { for: "e-pin", text: t("card.pin") }), this.cardPin.el),
        h("div")));
  }

  renderIdentity(mark) {
    const d = this.item.identity || {};
    this.identityInputs = {};
    return h("div", { class: "col identity-edit" }, IDENTITY_GROUPS.map(([group, fields]) =>
      h("div", { class: "col" },
        h("div", { class: "section-title", text: group }),
        h("div", { class: "two" }, fields.map(([key, label, props]) => {
          const id = `e-id-${key}`;
          const el = h("input", { class: "input", id, value: d[key] || "", spellcheck: "false", autocomplete: "off", ...props });
          el.addEventListener("input", mark);
          this.identityInputs[key] = el;
          return h("div", { class: `field${key.startsWith("address") ? " wide" : ""}` }, h("label", { for: id, text: label }), el);
        })))));
  }

  /** The form of a typed kind (empty for the other kinds): one row per field of `typedForm`. */
  renderTyped(mark) {
    const kind = this.item.kind;
    this.typedInputs = {};
    if (!isTypedKind(kind)) return h("div", { class: "col", hidden: true });
    const values = this.typedValues;
    const fields = typedForm(kind).map((f, i) => {
      const id = `e-typed-${i}`;
      const set = (value) => {
        values[f.key] = value;
        mark();
        if (f.key === "ssh_key.private_key") this.schedulePastedKey();
      };
      const props = { id, value: values[f.key] || "", spellcheck: "false", autocomplete: "off" };
      let control;
      if (f.type === "secret") {
        const secret = secretInput({ ...props, class: `input${f.mono ? " mono" : ""}` }, () => set(secret.input.value));
        if (f.pin) withPinGenerator(secret, f.pin, set);
        this.typedInputs[f.key] = secret.input;
        control = secret.el;
      } else if (f.type === "secret_area") {
        const secret = secretArea({ id, spellcheck: "false" }, () => set(secret.input.value));
        secret.input.value = values[f.key] || "";
        this.typedInputs[f.key] = secret.input;
        control = secret.el;
      } else if (f.type === "area") {
        control = h("textarea", { class: `input${f.mono ? " mono" : ""}`, id, rows: "3", spellcheck: "false", readonly: f.readonly ? "readonly" : null });
        control.value = values[f.key] || "";
        control.addEventListener("input", () => set(control.value));
      } else if (f.type === "select") {
        control = h("select", { class: "input", id }, selectOptions(f, values[f.key]).map(([value, label]) => h("option", { value, text: label })));
        control.value = values[f.key] || "";
        control.addEventListener("change", () => set(control.value));
      } else if (f.type === "check") {
        const box = h("input", { type: "checkbox", id, checked: !!values[f.key] });
        box.addEventListener("change", () => set(box.checked));
        this.typedInputs[f.key] = box;
        const row = h("div", { class: "field wide" }, h("label", { class: "check" }, box, f.label), f.hint ? h("span", { class: "hint", text: f.hint }) : null);
        if (f.key === "ssh_key.agent") {
          // Only for a key the SSH agent can sign with; other keys say so instead.
          this.agentRow = row;
          this.agentCannot = h("div", { class: "field wide hint", text: t("typed.ssh_agent_cannot") });
          return [row, this.agentCannot];
        }
        return row;
      } else {
        const type = { date: "date", email: "email", url: "url" }[f.type] || "text";
        control = h("input", { ...props, class: `input${f.mono ? " mono" : ""}`, type, placeholder: f.type === "url" ? "https://…" : "" });
        control.addEventListener("input", () => set(control.value));
      }
      if (!this.typedInputs[f.key]) this.typedInputs[f.key] = control;
      const wide = f.type === "area" || f.type === "secret_area";
      return h("div", { class: `field${wide ? " wide" : ""}` }, h("label", { for: id, text: f.label }), control,
        f.hint ? h("span", { class: "hint", text: f.hint }) : null);
    });
    const el = h("div", { class: "col typed-edit" }, kind === "ssh_key" ? this.sshActions() : null, h("div", { class: "two" }, fields));
    if (kind === "ssh_key") this.paintSshKey();
    return el;
  }

  /** An SSH key's buttons: Generate key and Import key; Copy public key and Export private key once there is one. */
  sshActions() {
    this.sshCopy = h("button", { class: "btn small", type: "button", on: { click: () => this.copySshPublic() } }, icon("copy"), t("typed.ssh_copy_public"));
    this.sshExport = h("button", { class: "btn small", type: "button", on: { click: () => this.exportSshKey() } }, icon("download"), t("typed.ssh_export"));
    return h("div", { class: "row ssh-actions" },
      h("button", { class: "btn small", type: "button", on: { click: () => this.generateSshKey() } }, icon("dice"), t("typed.ssh_generate")),
      h("button", { class: "btn small", type: "button", on: { click: () => this.importSshKey() } }, icon("upload"), t("typed.ssh_import")),
      this.sshCopy,
      this.sshExport);
  }

  /** What depends on the key: Copy and Export need one, the agent switch a key it can sign with. */
  paintSshKey() {
    const v = this.typedValues;
    const key = this.item.ssh_key || {};
    const has = !!String(v["ssh_key.private_key"] || "").trim();
    if (this.sshCopy) this.sshCopy.hidden = !String(v["ssh_key.public_key"] || "").trim();
    if (this.sshExport) this.sshExport.hidden = !has;
    const known = this.sshSigns !== undefined ? this.sshSigns : this.item.ssh_can_sign === true || sshCanSign(key.key_type || "");
    const canSign = has && known;
    if (this.agentRow) this.agentRow.hidden = !canSign;
    if (this.agentCannot) {
      this.agentCannot.hidden = canSign || !has;
      // Passyble uses no RSA: the hint says so and points to Ed25519.
      this.agentCannot.textContent = t(String(key.key_type || "").startsWith("rsa-") ? "typed.ssh_agent_rsa" : "typed.ssh_agent_cannot");
    }
  }

  /** A key pasted into the field is read once typing stops: its public key shows, and whether the agent can use it. */
  schedulePastedKey() {
    clearTimeout(this.pasteTimer);
    const n = ++this.pasteSeq;
    this.pasteTimer = setTimeout(async () => {
      const text = String(this.typedValues["ssh_key.private_key"] || "");
      if (!text.trim()) {
        this.sshSigns = false;
        this.paintSshKey();
        return;
      }
      const found = await invoke("ssh_key_read", { text, passphrase: null }).catch((e) => ({ error: errorText(e) }));
      if (n !== this.pasteSeq || !this.title.isConnected) return;
      if (found && found.key) {
        this.useSshKey({ ...found, key: { ...found.key, comment: this.typedValues["ssh_key.comment"] || found.key.comment } });
        this.error.textContent = "";
      } else {
        this.sshSigns = false;
        this.paintSshKey();
        this.error.textContent = found && found.needs_passphrase ? t("typed.ssh_use_import") : (found && found.error) || "";
      }
    }, CHECK_DELAY_MS);
  }

  /** Puts an imported or generated key (`{ key, can_sign }` from Rust) into the form. */
  useSshKey(found) {
    const key = found.key || {};
    this.item.ssh_key = { ...(this.item.ssh_key || {}), ...key, agent: !!(this.item.ssh_key && this.item.ssh_key.agent) && !!found.can_sign };
    this.sshSigns = !!found.can_sign;
    const values = this.typedValues;
    values["ssh_key.private_key"] = key.private_key || "";
    values["ssh_key.public_key"] = key.public_key || "";
    values["ssh_key.comment"] = key.comment || values["ssh_key.comment"] || "";
    values["ssh_key.agent"] = !!this.item.ssh_key.agent;
    for (const name of ["ssh_key.private_key", "ssh_key.public_key", "ssh_key.comment"]) {
      if (this.typedInputs[name]) this.typedInputs[name].value = values[name];
    }
    if (this.typedInputs["ssh_key.agent"]) this.typedInputs["ssh_key.agent"].checked = values["ssh_key.agent"];
    if (!this.title.value.trim() && values["ssh_key.comment"]) this.title.placeholder = values["ssh_key.comment"];
    this.dirty = true;
    this.paintSshKey();
  }

  /** Asks before a new key takes the place of the one in the form. */
  async mayReplaceSshKey() {
    if (!String(this.typedValues["ssh_key.private_key"] || "").trim()) return true;
    const ok = await confirmDialog({ title: t("typed.ssh_replace"), text: t("typed.ssh_replace_text"), confirm: t("editor.replace"), iconName: "key", danger: true });
    return ok && this.isOpen();
  }

  /** False once the editor closed (Cancel, Save, a lock), also while a question was up. */
  isOpen() {
    return this.keys !== null && this.form.isConnected;
  }

  /** "Import key": paste a private key or pick its file; an encrypted key asks for its passphrase. The key is stored decrypted. */
  async importSshKey() {
    if (!(await this.mayReplaceSshKey())) return;
    const dialog = modal({ label: t("typed.ssh_import") });
    const area = secretArea({ rows: "6", "aria-label": t("typed.private_key"), placeholder: "-----BEGIN OPENSSH PRIVATE KEY-----" }, () => {});
    const text = area.input;
    const file = h("input", { type: "file", hidden: true });
    const pick = h("button", { class: "btn small", type: "button", on: { click: () => file.click() } }, icon("folder"), t("typed.ssh_choose_file"));
    const pass = secretInput({ id: nextId("ssh-pass"), "aria-label": t("typed.ssh_passphrase") }, () => {});
    const passRow = h("div", { class: "field", hidden: true }, h("label", { for: pass.input.id, text: t("typed.ssh_passphrase") }), pass.el,
      h("span", { class: "hint", text: t("typed.ssh_passphrase_hint") }));
    const error = h("div", { class: "error-text", role: "alert" });
    const ok = h("button", { class: "btn primary", type: "submit", text: t("typed.ssh_import") });
    file.addEventListener("change", async () => {
      const f = file.files && file.files[0];
      if (!f) return;
      if (f.size > 64 * 1024) {
        error.textContent = t("errors.ssh_invalid");
        return;
      }
      try {
        text.value = await f.text();
        error.textContent = "";
      } catch {
        error.textContent = t("errors.ssh_invalid");
      }
    });
    let busy = false;
    const run = async () => {
      if (busy) return;
      busy = true;
      ok.disabled = true;
      error.textContent = "";
      try {
        const found = await invoke("ssh_key_read", { text: text.value, passphrase: passRow.hidden ? null : pass.input.value });
        if (found && found.needs_passphrase) {
          passRow.hidden = false;
          markInvalid(pass.input, t("errors.ssh_needs_passphrase"));
          return;
        }
        dialog.close();
        this.useSshKey(found);
        toast(t("typed.ssh_imported"));
      } catch (e) {
        error.textContent = errorText(e);
      } finally {
        busy = false;
        ok.disabled = false;
      }
    };
    mount(dialog.box, h("form", { class: "col", on: { submit: (e) => { e.preventDefault(); run(); } } },
      dialogHead("download", t("typed.ssh_import")),
      h("p", { class: "hint", text: t("typed.private_key_hint") }),
      area.el,
      h("div", { class: "row" }, pick, file),
      passRow,
      h("div", { class: "row" }, error, h("span", { class: "spacer" }),
        h("button", { class: "btn", type: "button", text: t("common.cancel"), on: { click: () => dialog.close() } }), ok)));
    text.focus();
  }

  /** "Generate key": a new ed25519 key (or ECDSA P-256 for servers that want a NIST curve) with the comment typed. */
  async generateSshKey() {
    if (!(await this.mayReplaceSshKey())) return;
    const dialog = modal({ label: t("typed.ssh_generate") });
    const algorithm = h("select", { class: "input", id: nextId("ssh-alg") },
      h("option", { value: "ed25519", text: t("typed.ssh_ed25519") }),
      h("option", { value: "ecdsa-p256", text: t("typed.ssh_ecdsa_p256") }));
    const comment = h("input", { class: "input", id: nextId("ssh-comment"), value: this.typedValues["ssh_key.comment"] || "", spellcheck: "false", autocomplete: "off", placeholder: "you@laptop" });
    const error = h("div", { class: "error-text", role: "alert" });
    const ok = h("button", { class: "btn primary", type: "submit", text: t("typed.ssh_generate") });
    const run = async () => {
      if (ok.disabled) return;
      ok.disabled = true;
      try {
        const made = await invoke("ssh_key_new", { algorithm: algorithm.value, comment: comment.value });
        dialog.close();
        this.useSshKey(made);
        toast(t("typed.ssh_generated"));
      } catch (e) {
        error.textContent = errorText(e);
        ok.disabled = false;
      }
    };
    mount(dialog.box, h("form", { class: "col", on: { submit: (e) => { e.preventDefault(); run(); } } },
      dialogHead("key", t("typed.ssh_generate")),
      h("div", { class: "field" }, h("label", { for: algorithm.id, text: t("typed.ssh_algorithm") }), algorithm),
      h("div", { class: "field" }, h("label", { for: comment.id, text: t("typed.comment") }), comment,
        h("span", { class: "hint", text: t("typed.ssh_comment_hint") })),
      h("div", { class: "row" }, error, h("span", { class: "spacer" }),
        h("button", { class: "btn", type: "button", text: t("common.cancel"), on: { click: () => dialog.close() } }), ok)));
    algorithm.focus();
  }

  copySshPublic() {
    const text = String(this.typedValues["ssh_key.public_key"] || "").trim();
    if (!text) return;
    invoke("copy_secret", { text }).then(() => copyToast(t("vault.copied_label", { label: t("typed.public_key") }))).catch((e) => { this.error.textContent = errorText(e); });
  }

  /** "Export private key": an OpenSSH key file, protected by a passphrase if one is typed, saved where the user picks. */
  exportSshKey() {
    const privateKey = String(this.typedValues["ssh_key.private_key"] || "");
    if (!privateKey.trim()) return;
    const dialog = modal({ label: t("typed.ssh_export") });
    const pass = secretInput({ id: nextId("ssh-export-pass") }, () => {});
    const error = h("div", { class: "error-text", role: "alert" });
    const ok = h("button", { class: "btn primary", type: "submit", text: t("typed.ssh_export") });
    const run = async () => {
      if (ok.disabled) return;
      ok.disabled = true;
      try {
        const keyType = (this.item.ssh_key && this.item.ssh_key.key_type) || "";
        const path = await invoke("ssh_key_export", { privateKey, passphrase: pass.input.value || null, fileName: sshFileName(keyType) });
        dialog.close();
        if (path) toast(t("typed.ssh_exported"));
      } catch (e) {
        error.textContent = errorText(e);
        ok.disabled = false;
      }
    };
    mount(dialog.box, h("form", { class: "col", on: { submit: (e) => { e.preventDefault(); run(); } } },
      dialogHead("upload", t("typed.ssh_export")),
      h("div", { class: "field" }, h("label", { for: pass.input.id, text: t("typed.ssh_export_passphrase") }), pass.el,
        h("span", { class: "hint", text: t("typed.ssh_export_hint") })),
      h("div", { class: "row" }, error, h("span", { class: "spacer" }),
        h("button", { class: "btn", type: "button", text: t("common.cancel"), on: { click: () => dialog.close() } }), ok)));
    pass.input.focus();
  }

  showKind() {
    const kind = this.item.kind;
    this.loginMain.hidden = kind !== "login";
    this.loginMore.hidden = kind !== "login";
    this.cardFields.hidden = kind !== "card";
    this.identityFields.hidden = kind !== "identity";
    this.typedFields.hidden = !isTypedKind(kind);
    if (this.passkeySection) this.passkeySection.hidden = kind !== "login";
    const notesAt = kind === "note" || kind === "login" ? this.notesMain : this.notesMore;
    if (this.notesField.parentElement !== notesAt) notesAt.append(this.notesField);
    // The text is all a note is: room for it, and no scroller inside the page's.
    this.notes.classList.toggle("note-body", kind === "note");
    for (const b of this.kindButtons) {
      const on = b.dataset.kind === kind;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", String(on));
    }
    const headings = this.item.id ? HEADINGS.edit : HEADINGS.new;
    this.heading.textContent = typedHeading(kind, !!this.item.id) || headings[kind] || headings.item;
    this.title.placeholder = isTypedKind(kind) ? typedTitlePlaceholder(kind) : kind === "card"
      ? t("editor.title_placeholder_card")
      : kind === "identity"
        ? t("editor.title_placeholder_identity")
        : kind === "note" ? t("editor.title_placeholder_note") : t("editor.title_placeholder_login");
  }

  showDetails(open) {
    this.detailsShown = open;
    this.details.hidden = !open;
    this.detailsToggle.setAttribute("aria-expanded", String(open));
  }

  setKind(kind) {
    if (this.item.kind === kind || this.item.id || !CLASSIC_KINDS.includes(kind)) return;
    this.item.kind = kind;
    this.dirty = true;
    this.showKind();
  }

  async checkCard() {
    const number = this.cardNumber.input.value.trim();
    if (!number) {
      this.cardStatus.className = "hint";
      this.cardStatus.textContent = "";
      return;
    }
    const r = await invoke("card_info", { number }).catch(() => null);
    if (!r || this.cardNumber.input.value.trim() !== number) return;
    const brand = r.brand_name || t("card.label");
    if (r.valid) {
      this.cardStatus.className = "ok-text";
      this.cardStatus.textContent = t("editor.card_valid", { brand });
    } else if (r.digits < 12) {
      this.cardStatus.className = "hint";
      this.cardStatus.textContent = r.brand_name ? r.brand_name : "";
    } else {
      this.cardStatus.className = "error-text";
      this.cardStatus.textContent = t("editor.card_invalid", { brand });
    }
  }

  /** An answer still on its way is for an older text and is dropped. */
  schedulePasswordCheck() {
    clearTimeout(this.pwTimer);
    this.pwSeq += 1;
    if (!this.password.value) {
      mount(this.pwCheck);
      return;
    }
    this.pwTimer = setTimeout(() => this.checkPassword(), CHECK_DELAY_MS);
  }

  /** `password_check` with the editor's context; only the newest answer is shown and a failure shows nothing. */
  async checkPassword() {
    clearTimeout(this.pwTimer);
    const n = ++this.pwSeq;
    if (!this.password.isConnected) return;
    if (!this.password.value) {
      mount(this.pwCheck);
      return;
    }
    const context = checkContext({ username: this.username.value, urls: this.urlText(), title: this.title.value, id: this.item.id });
    const result = await invoke("password_check", { password: this.password.value, ...context }).catch(() => null);
    if (n !== this.pwSeq || !this.password.isConnected) return;
    const feedback = passwordFeedback(result, this.password.value);
    if (!feedback.issues.length) {
      mount(this.pwCheck, feedback.strong ? h("span", { class: "ok-text", text: feedback.strong }) : null);
      return;
    }
    mount(this.pwCheck,
      h("ul", { class: "pw-issues" }, feedback.issues.map((i) => h("li", { class: i.severity, text: i.text }))),
      feedback.fix ? h("button", { class: "btn small", type: "button", text: t("editor.pw_use_strong"), on: { click: () => this.generate({ focus: true }) } }) : null);
  }

  showPassword(show) {
    this.password.type = show ? "text" : "password";
    mount(this.reveal, icon(show ? "eyeOff" : "eye"));
  }

  /** Puts a new generated password into the field, shown. A reply overtaken by a newer click is dropped. */
  async generate({ options = generatorOptions(), focus = false } = {}) {
    const n = ++this.genSeq;
    let pw;
    try {
      pw = await invoke("generate_password", { options });
    } catch (e) {
      this.error.textContent = errorText(e);
      return;
    }
    if (n !== this.genSeq || !this.password.isConnected) return;
    this.offerOldPassword(this.password.value);
    this.password.value = pw;
    this.lastGenerated = pw;
    pw = "";
    this.showPassword(true);
    this.dirty = true;
    if (focus) this.password.focus();
    this.checkPassword();
  }

  /** A generated password took the place of `old`: Undo brings it back, however many were generated since. */
  offerOldPassword(old) {
    if (!old || old === this.lastGenerated) return;
    const undo = h("button", { class: "btn small", type: "button", on: { click: () => {
      this.genSeq += 1;
      this.password.value = old;
      this.lastGenerated = "";
      this.dirty = true;
      mount(this.pwUndo);
      this.password.focus();
      this.checkPassword();
    } } }, icon("undo"), t("common.undo"));
    mount(this.pwUndo, h("div", { class: "row pw-undo" }, h("span", { class: "hint grow", text: t("editor.pw_replaced") }), undo));
  }

  /** The generator's options in a dropdown under `anchor`; every change is remembered and fills a new password. */
  openGenerator(anchor) {
    const reopen = !(this.popup && this.popup.anchor === anchor);
    this.closePopup();
    if (!reopen) return;
    const options = generatorOptions();
    const { kindSwitch, charOpts, wordOpts, sync } = generatorControls(options, () => {
      sync();
      saveGeneratorOptions(options);
      this.generate({ options });
    });
    const again = h("button", { class: "btn small", type: "button", title: t("generator.another"), on: { click: () => this.generate({ options }) } }, icon("retry"), t("generator.again"));
    const panel = h("div", { class: "menu generator gen-drop", role: "dialog", "aria-label": t("editor.generator_options") },
      h("div", { class: "row" }, kindSwitch, h("span", { class: "spacer" }), again), charOpts, wordOpts);
    this.popup = popover(anchor, panel, { onClose: () => { this.popup = null; } });
    kindSwitch.querySelector(".active").focus();
  }

  urlText() {
    return this.urlRows.map((r) => r.url).join("\n");
  }

  /** The website rows; the first up front, the others under More details. */
  renderUrlRows(focus = -1) {
    const rows = this.urlRows.map((row, i) => {
      const input = h("input", { class: "input", value: row.url, spellcheck: "false", autocomplete: "off", placeholder: "https://github.com", "aria-label": t("editor.website_n", { n: i + 1 }) });
      const badge = ruleBadgeEl(effectiveRule(row.url, row.rule));
      const paint = () => paintBadge(badge, effectiveRule(row.url, row.rule));
      input.addEventListener("input", () => {
        row.url = input.value;
        this.dirty = true;
        paint();
        this.schedulePasswordCheck();
        this.nameFromSite(row.url);
      });
      const gear = this.ruleButton(() => ({ url: row.url, app: isAppPin(row.url), rule: effectiveRule(row.url, row.rule) }), (rule) => {
        row.rule = rule;
        this.dirty = true;
        paint();
      });
      const remove = iconButton("close", t("editor.remove_website"), () => this.removeUrl(i));
      const field = this.suggestSites
        ? siteSuggest(input, siteQuery, (site) => {
            row.url = siteUrl(site.domain);
            input.value = row.url;
            this.dirty = true;
            paint();
            this.schedulePasswordCheck();
            this.setAutoTitle(site.name);
          })
        : input;
      return h("div", { class: "input-group url-row" }, field, badge, gear, remove);
    });
    mount(this.urlFirst, rows[0]);
    mount(this.urlMore, rows.slice(1));
    if (rows[focus]) rows[focus].querySelector("input").focus();
  }

  renderAppRows() {
    mount(this.appList, this.appRows.map((row) => {
      const badge = ruleBadgeEl(row.rule);
      const paint = () => paintBadge(badge, row.rule);
      const gear = this.ruleButton(() => ({ app: true, rule: row.rule }), (rule) => {
        row.rule = rule;
        this.dirty = true;
        paint();
      });
      return h("div", { class: "url-row app-row" }, icon("phoneApp"), h("span", { class: "grow selectable", text: row.package }), badge, gear);
    }));
  }

  useSite(site) {
    this.title.value = site.name;
    this.autoTitle = false;
    this.dirty = true;
    if (!this.urlRows[0].url.trim()) {
      this.urlRows[0].url = siteUrl(site.domain);
      this.renderUrlRows();
    }
    this.schedulePasswordCheck();
  }

  nameFromSite(url) {
    if (!this.suggestSites || (this.title.value.trim() && !this.autoTitle)) return;
    clearTimeout(this.nameTimer);
    const n = ++this.nameSeq;
    this.nameTimer = setTimeout(async () => {
      const site = siteQuery(url) ? url.trim() : "";
      const name = site ? await invoke("site_name_for", { url: site }).catch(() => null) : null;
      if (n === this.nameSeq && this.title.isConnected) this.setAutoTitle(typeof name === "string" ? name : null);
    }, SITE_DELAY_MS);
  }

  setAutoTitle(name) {
    const next = titleForSite(this.title.value, this.autoTitle, name);
    if (next.title === this.title.value && next.auto === this.autoTitle) return;
    this.title.value = next.title;
    this.autoTitle = next.auto;
    this.schedulePasswordCheck();
  }

  addUrl() {
    this.urlRows.push({ url: "", rule: "subdomains" });
    this.dirty = true;
    this.renderUrlRows(this.urlRows.length - 1);
  }

  removeUrl(i) {
    this.urlRows.splice(i, 1);
    if (!this.urlRows.length) this.urlRows.push({ url: "", rule: "subdomains" });
    this.dirty = true;
    this.renderUrlRows(Math.min(i, this.urlRows.length - 1));
    this.schedulePasswordCheck();
  }

  ruleButton(current, onPick) {
    const gear = iconButton("gear", t("editor.match_options"), () => this.openRuleMenu(gear, current(), onPick));
    gear.setAttribute("aria-haspopup", "menu");
    gear.setAttribute("aria-expanded", "false");
    return gear;
  }

  /** The rule menu under `anchor`: one radio item per rule; a shared-hosting site gets "Same host only" marked suggested, never chosen. */
  async openRuleMenu(anchor, { url = "", app = false, rule }, onPick) {
    const reopen = !(this.popup && this.popup.anchor === anchor);
    this.closePopup();
    if (!reopen) return;
    const site = url.trim();
    const suggestHost = !app && site ? await invoke("url_suggests_host_only", { url: site }).catch(() => false) : false;
    if (!anchor.isConnected || this.popup) return;
    const items = ruleOptions({ app, suggestHost }).map((o) => h("button", {
      class: "menu-item",
      type: "button",
      role: "menuitemradio",
      "aria-checked": String(o.rule === rule),
      on: { click: () => { this.closePopup(); onPick(o.rule); } },
    },
    h("span", { class: "menu-text" },
      h("span", { class: "rule-name" }, h("span", { text: o.label }), o.suggested ? h("span", { class: "rule-suggested", text: t("editor.rule_suggested") }) : null),
      h("span", { class: "menu-hint", text: o.hint })),
    o.rule === rule ? icon("check", "menu-check") : null));
    const menu = h("div", { class: "menu rule-menu", role: "menu", "aria-label": anchor.getAttribute("aria-label") }, items);
    menu.addEventListener("keydown", (e) => {
      const i = items.indexOf(document.activeElement);
      const to = { ArrowDown: (i + 1) % items.length, ArrowUp: (i - 1 + items.length) % items.length, Home: 0, End: items.length - 1 }[e.key];
      if (to === undefined) return;
      e.preventDefault();
      items[to].focus();
    });
    this.popup = popover(anchor, menu, { tabCloses: true, onClose: () => { this.popup = null; } });
    (items.find((b) => b.getAttribute("aria-checked") === "true") || items[0]).focus();
  }

  closePopup() {
    if (this.popup) this.popup.close();
  }

  addField() {
    this.fieldRows.push({ name: "", value: "", kind: "text" });
    this.dirty = true;
    this.renderFieldRows();
    const inputs = this.fieldList.querySelectorAll(".cf-name");
    if (inputs.length) inputs[inputs.length - 1].focus();
  }

  moveField(i, delta, focusSel) {
    const j = i + delta;
    if (j < 0 || j >= this.fieldRows.length) return;
    [this.fieldRows[i], this.fieldRows[j]] = [this.fieldRows[j], this.fieldRows[i]];
    this.dirty = true;
    this.renderFieldRows();
    const row = this.fieldList.children[j];
    const target = row && (row.querySelector(focusSel) || row.querySelector(".cf-name"));
    if (target && !target.disabled) target.focus();
    else if (row) row.querySelector(".cf-name").focus();
  }

  renderFieldRows() {
    const rows = this.fieldRows;
    mount(this.fieldList, rows.length ? rows.map((f, i) => {
      const name = h("input", { class: "input cf-name", value: f.name, placeholder: t("editor.field_name"), spellcheck: "false", autocomplete: "off", maxlength: String(Math.max(FIELD_NAME_MAX, f.name.length)), "aria-label": t("editor.field_name_label", { n: i + 1 }) });
      name.addEventListener("input", () => { f.name = name.value; this.dirty = true; });
      const props = { value: f.value, placeholder: f.kind === "url" ? "https://…" : t("editor.field_value"), "aria-label": t("editor.field_value_label", { n: i + 1 }), class: "input cf-value", maxlength: String(Math.max(FIELD_VALUE_MAX, f.value.length)) };
      let valueEl;
      if (f.kind === "hidden") {
        const secret = secretInput(props, () => { f.value = secret.input.value; this.dirty = true; });
        valueEl = secret.el;
      } else {
        const v = h("input", { ...props, type: f.kind === "url" ? "url" : "text", spellcheck: "false", autocomplete: "off" });
        v.addEventListener("input", () => { f.value = v.value; this.dirty = true; });
        valueEl = v;
      }
      const kind = h("select", { class: "input cf-kind", "aria-label": t("editor.field_type_label", { n: i + 1 }) }, FIELD_KINDS.map(([v, label]) => h("option", { value: v, text: label })));
      kind.value = f.kind;
      kind.addEventListener("change", () => { f.kind = kind.value; this.dirty = true; this.renderFieldRows(); });
      const up = iconButton("chevronUp", t("editor.move_up"), () => this.moveField(i, -1, ".cf-up"), "ghost small cf-up");
      const down = iconButton("chevronDown", t("editor.move_down"), () => this.moveField(i, 1, ".cf-down"), "ghost small cf-down");
      up.disabled = i === 0;
      down.disabled = i === rows.length - 1;
      const del = iconButton("trash", t("editor.remove_field"), () => {
        rows.splice(i, 1);
        this.dirty = true;
        this.renderFieldRows();
      }, "ghost small");
      return h("div", { class: "cf-row" }, name, valueEl, kind, h("div", { class: "cf-actions" }, up, down, del));
    }) : h("div", { class: "hint", text: t("editor.custom_fields_hint") }));
  }

  renderPasskeys() {
    const list = this.item.passkeys || [];
    mount(
      this.passkeyList,
      list.map((pk) =>
        h("div", { class: "frow" },
          icon("passkey"),
          h("div", { class: "value" },
            h("div", { text: pk.user_name || pk.user_display_name || t("editor.no_user_name") }),
            h("div", { class: "faint", text: pk.created_at ? t("editor.passkey_created", { site: pk.rp_id, date: formatDate(pk.created_at, { dateStyle: "short" }) }) : pk.rp_id })),
          iconButton("trash", t("editor.remove_passkey"), () => {
            this.item.passkeys = this.item.passkeys.filter((p) => p.credential_id !== pk.credential_id);
            this.dirty = true;
            this.renderPasskeys();
          })),
      ),
      list.length ? null : h("div", { class: "frow faint", text: t("editor.passkeys_removed") }),
    );
  }

  async checkTotp() {
    const value = this.totp.value.trim();
    if (!value) {
      this.totpStatus.className = "hint";
      this.totpStatus.textContent = t("editor.totp_hint");
      return;
    }
    const r = await invoke("totp_check", { input: value }).catch((e) => ({ valid: false, error: errorText(e) }));
    if (this.totp.value.trim() !== value) return;
    if (r.valid) {
      const who = [r.issuer, r.account].filter(Boolean).join(" · ");
      this.totpStatus.className = "ok-text";
      if (this.totp.type === "password") this.totpStatus.textContent = who ? t("editor.totp_works_who", { who }) : t("editor.totp_works");
      else this.totpStatus.textContent = who ? t("editor.totp_valid_who", { who, code: formatCode(r.code || "") }) : t("editor.totp_valid", { code: formatCode(r.code || "") });
    } else {
      this.totpStatus.className = "error-text";
      this.totpStatus.textContent = r.error || t("editor.totp_invalid");
    }
  }

  async scanTotp(cmd) {
    const busy = (on) => { for (const b of this.totpScanBtns) b.disabled = on; };
    busy(true);
    mount(this.totpChoices);
    this.totpStatus.className = "hint";
    this.totpStatus.textContent = t(cmd === "qr_scan_screen" ? "qrscan.scanning" : "qrscan.scanning_picture");
    let found;
    try {
      found = await invoke(cmd);
    } catch (e) {
      busy(false);
      this.totpStatus.className = "error-text";
      this.totpStatus.textContent = errorText(e);
      return;
    }
    busy(false);
    if (!found) {
      this.checkTotp();
      return;
    }
    const codes = found.codes || [];
    if (codes.length === 1) {
      this.useScanned(codes[0]);
      return;
    }
    this.totpStatus.className = "hint";
    this.totpStatus.textContent = t("editor.scan_pick");
    mount(this.totpChoices, codes.map((c) => h("button", {
      class: "btn small tonal",
      type: "button",
      text: [c.issuer, c.account].filter(Boolean).join(" · ") || t("otpauth.default_title"),
      on: { click: () => { mount(this.totpChoices); this.useScanned(c); } },
    })));
  }

  async useScanned(code) {
    const current = this.totp.value.trim();
    if (current && current !== code.uri) {
      const ok = await confirmDialog({ title: t("editor.scan_replace"), confirm: t("editor.replace"), iconName: "qr", danger: true });
      if (!this.isOpen()) return;
      if (!ok) {
        this.checkTotp();
        return;
      }
    }
    this.totp.value = code.uri;
    if (!this.title.value.trim() && code.issuer) this.title.value = code.issuer;
    if (!this.username.value.trim() && code.account) this.username.value = code.account;
    this.dirty = true;
    this.checkTotp();
    toast(t("editor.scan_done"));
  }

  detachKeys() {
    if (this.keys) document.removeEventListener("keydown", this.keys);
    this.keys = null;
    if (this.away) {
      window.removeEventListener("blur", this.away);
      document.removeEventListener("visibilitychange", this.away);
      this.away = null;
    }
    this.closePopup();
  }

  /** Esc, Cancel and Cmd+W: an open popup or list closes first; then the editor closes, asking about unsaved changes. */
  async cancel() {
    if (this.saving || this.asking) return;
    const list = this.pane.querySelector(".tag-suggest:not([hidden])");
    const step = cancelStep({ popup: !!this.popup, list: !!list, dirty: this.dirty });
    if (step === "popup") {
      this.closePopup();
      return;
    }
    if (step === "list") {
      pressEscape(list.parentElement.querySelector("input"));
      return;
    }
    if (step === "ask") {
      this.asking = true;
      const answer = await askSave();
      this.asking = false;
      // Locked or left meanwhile: nothing to close here.
      if (answer === "keep" || !this.isOpen()) return;
      if (answer === "save") {
        this.save();
        return;
      }
    }
    this.dirty = false;
    this.detachKeys();
    this.dropDraft();
    this.hooks.onCancel();
  }

  /** The item as the form has it now. `peek`: without ending a tag that is being typed. */
  collect({ peek = false } = {}) {
    const it = this.item;
    const kind = it.kind;
    const identity = {};
    for (const [key, el] of Object.entries(this.identityInputs)) identity[key] = el.value;
    return {
      ...it,
      title: this.title.value,
      username: this.username.value,
      password: this.password.value,
      ...savedUrls(this.urlRows),
      android_never_show: hiddenApps(this.appRows),
      totp: this.totp.value.trim() || null,
      notes: this.notes.value,
      favorite: this.favorite.checked,
      card: kind === "card"
        ? {
            cardholder_name: this.cardHolder.value,
            number: this.cardNumber.input.value,
            expiry_month: Number(this.cardMonth.value) || 0,
            expiry_year: Number(this.cardYear.value) || 0,
            security_code: this.cardCode.input.value,
            pin: this.cardPin.input.value,
            brand: (it.card && it.card.brand) || "",
          }
        : null,
      identity: kind === "identity" ? identity : null,
      // A typed kind's object (and the username, password or website its form has).
      ...(isTypedKind(kind) ? typedSave(it, kind, this.typedValues) : {}),
      fields: this.fieldRows
        .filter((f) => f.name.trim() || f.value)
        .map((f) => ({ name: f.name.trim(), value: f.value, kind: f.kind })),
      tags: peek ? this.tags.peek() : this.tags.values(),
      ai_access: this.aiShare.checked ? this.aiMode.value : null,
    };
  }

  /**
   * Saves `dto`. If the item changed since the editor opened (a sync, the extension, a file added here), only what the
   * user changed goes on top of the newer version; when that version has something the user hasn't seen, they decide
   * first. Resolves the saved item, or null when nothing was saved.
   */
  async send(dto) {
    let item = dto;
    for (let round = 1; ; round++) {
      try {
        return await invoke("save_item", { item });
      } catch (e) {
        if (!dto.id || !isItemChanged(e) || round > 5) throw e;
      }
      const fresh = await invoke("get_item_for_edit", { id: dto.id });
      if (!this.isOpen()) return null;
      const merged = mergeEdit({ loaded: this.loaded, fresh, base: this.untouched, mine: dto });
      item = merged.item;
      const rows = newerRows(merged.theirs, fresh, item);
      if (!rows.length) continue;
      const choice = merged.changed ? await openChangedDialog(rows) : "newer";
      if (!this.isOpen()) return null;
      if (choice === "keep") throw new Error(t("editor.conflict_unsaved"));
      if (choice === "newer") {
        this.dirty = false;
        this.detachKeys();
        this.dropDraft();
        this.hooks.onNewer(dto.id);
        return null;
      }
      item = takeTheirs(item, fresh, theirKeys(rows));
      round = 1;
    }
  }

  /** `addFile`: a new item is saved first, then its page asks for the file. Answers whether it was saved. */
  async save({ addFile = false } = {}) {
    // A second Save (click or Mod+S) while the first is on its way would save a new item twice.
    if (this.saving) return false;
    this.error.textContent = "";
    const it = this.item;
    const kind = it.kind;
    const dto = this.collect();
    const { identity } = dto;
    const year = kind === "card" ? dto.card.expiry_year : 0;
    const unnamed = this.fieldRows.findIndex((f) => !f.name.trim() && f.value);
    if (unnamed >= 0) {
      this.showDetails(true);
      markInvalid(this.fieldList.querySelectorAll(".cf-name")[unnamed], t("editor.field_needs_name"));
      return false;
    }
    if (kind === "card" && year && (year < 2000 || year > 2099) && !(year >= 0 && year < 100)) {
      markInvalid(this.cardYear, t("editor.year_four_digits"));
      return false;
    }
    const titleOptional = (kind === "card" && dto.card.number.trim()) || (kind === "identity" && (identity.first_name || identity.last_name))
      || (isTypedKind(kind) && titleFromFields(kind, this.typedValues));
    if (!dto.title.trim() && !titleOptional) {
      markInvalid(this.title, t("editor.needs_title"));
      return false;
    }
    // "Save in": `save_item` reads a new item's vault from the item itself (`ItemDto.vault_id`).
    if (!it.id && this.vaultSelect && this.saveVault) dto.vault_id = this.saveVault;
    this.saving = true;
    // What is typed after Save would be lost: the form waits for the answer.
    const focused = document.activeElement;
    this.paintSave();
    this.form.inert = true;
    this.form.setAttribute("aria-busy", "true");
    try {
      const saved = await this.send(dto);
      if (!saved) return false;
      this.dirty = false;
      this.detachKeys();
      this.dropDraft();
      toast(t("common.saved"));
      this.hooks.onSaved(saved, { addFile });
      return true;
    } catch (e) {
      this.error.textContent = errorText(e);
      return false;
    } finally {
      this.saving = false;
      this.paintSave();
      this.form.inert = false;
      this.form.removeAttribute("aria-busy");
      if (this.error.textContent && focused && focused.isConnected) focused.focus({ preventScroll: true });
    }
  }
}
