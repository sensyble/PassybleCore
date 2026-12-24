// Pure part of the item editor and of the item view's website badges (no DOM, no Tauri, so node can test it).
// Rules are pass-core's `UrlMatch`: "subdomains" (default), "host" (exact host only) and "never". Only
// non-default rules are stored, keyed by the entry's text exactly as in `urls`.

import { t } from "../i18n.js";
import { isCommandKey } from "./app-keys.js";
import { NESTED_KEY } from "./item-types-model.js";
import { APP_PIN } from "./merge-model.js";

export const DEFAULT_RULE = "subdomains";
const WEB_RULES = ["subdomains", "host", "never"];
// An app pin or an Android app has no host: it matches or is hidden.
const APP_RULES = ["subdomains", "never"];

export const isAppPin = (url) => APP_PIN.test(String(url || ""));

export const ruleChoices = (url) => (isAppPin(url) ? APP_RULES : WEB_RULES);

export const effectiveRule = (url, rule) => (ruleChoices(url).includes(rule) ? rule : DEFAULT_RULE);

export function ruleOf(rules, url) {
  const found = (rules || []).find((r) => r && r.url === url);
  return found && WEB_RULES.includes(found.rule) ? found.rule : DEFAULT_RULE;
}

export function urlRows(urls, rules) {
  return (urls || []).map((url) => ({ url, rule: ruleOf(rules, url) }));
}

/** What a save sends from the rows: `urls` (trimmed, empty rows dropped) and `url_rules` (non-default only). */
export function savedUrls(rows) {
  const kept = (rows || [])
    .map((r) => ({ url: String(r.url || "").trim(), rule: r.rule }))
    .filter((r) => r.url)
    .map((r) => ({ url: r.url, rule: effectiveRule(r.url, r.rule) }));
  return {
    urls: kept.map((r) => r.url),
    url_rules: kept.filter((r) => r.rule !== DEFAULT_RULE),
  };
}

export function appRows(packages, neverShow) {
  const hidden = new Set(neverShow || []);
  return (packages || []).map((pkg) => ({ package: pkg, rule: hidden.has(pkg) ? "never" : DEFAULT_RULE }));
}

export const hiddenApps = (rows) => (rows || []).filter((r) => r.rule === "never").map((r) => r.package);

/** The options of a row's menu. `suggestHost` marks "Same host only" as suggested (never chosen for the user). */
export function ruleOptions({ app = false, suggestHost = false } = {}) {
  if (app) {
    return [
      { rule: "subdomains", label: t("editor.rule_match_app"), hint: t("editor.rule_match_app_hint"), suggested: false },
      { rule: "never", label: t("editor.rule_never"), hint: t("editor.rule_never_app_hint"), suggested: false },
    ];
  }
  return [
    { rule: "subdomains", label: t("editor.rule_subdomains"), hint: t("editor.rule_subdomains_hint"), suggested: false },
    { rule: "host", label: t("editor.rule_host"), hint: t(suggestHost ? "editor.rule_host_hint_shared" : "editor.rule_host_hint"), suggested: suggestHost },
    { rule: "never", label: t("editor.rule_never"), hint: t("editor.rule_never_hint"), suggested: false },
  ];
}

export function ruleBadge(rule) {
  if (rule === "host") return t("editor.rule_badge_host");
  if (rule === "never") return t("editor.rule_badge_never");
  return null;
}

/** What a website row's text asks site suggestions for: the bare host as typed; "" for an app pin. */
export function siteQuery(text) {
  const value = String(text || "").trim();
  if (isAppPin(value)) return "";
  return value.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").replace(/^www\./i, "").split(/[/?#]/)[0].toLowerCase();
}

export const siteUrl = (domain) => `https://${domain}`;

/** A new login's Name after the website changed: a site's name fills an empty or auto-filled Name, never a typed one. */
export function titleForSite(title, auto, name) {
  if (String(title || "").trim() && !auto) return { title, auto: false };
  if (name) return { title: name, auto: true };
  return { title: auto ? "" : title, auto: false };
}

/** Whether "More details" starts open: only for an existing item that already has something in there. */
export function detailsOpen(item) {
  if (!item || !item.id) return false;
  const some = (list) => Array.isArray(list) && list.length > 0;
  const filled = (text) => !!String(text || "").trim();
  const { urls, url_rules: rules } = savedUrls(urlRows(item.urls, item.url_rules));
  const login = item.kind === "login"
    && (urls.length > 1 || rules.length > 0 || some(item.android_apps) || some(item.passkeys));
  return login
    || (item.kind !== "note" && item.kind !== "login" && filled(item.notes))
    || some(item.fields) || some(item.tags) || !!item.favorite || !!item.ai_access;
}

/** What keydown `e` does in the editor: "cancel" (Esc), "save" (Mod+S) or null. `where`: "editor", "page" or "other"; `dialog`: a dialog is open and takes every key. */
export function editorKey(e, { mac = false, where = "editor", dialog = false } = {}) {
  if (!e || e.defaultPrevented || dialog || where === "other") return null;
  if (isCommandKey(e, "cancel", mac)) return "cancel";
  if (isCommandKey(e, "save", mac)) return "save";
  return null;
}

/** Esc in one of the editor's popups: marks it handled and runs `close()`. False for any other key. */
export function takeEscape(e, close) {
  if (!e || e.key !== "Escape") return false;
  e.preventDefault();
  e.stopPropagation();
  close();
  return true;
}

/** What cancelling does first: close a popup, else a suggestion list, else ask about unsaved changes, else close. */
export function cancelStep({ popup = false, list = false, dirty = false } = {}) {
  if (popup) return "popup";
  if (list) return "list";
  return dirty ? "ask" : "close";
}

/** Whether a request for a new item opens its form. `keepEdit` (the extension's): not over a form with unsaved changes. */
export const opensNewItem = (keepEdit, view) => !(keepEdit && view && view.unsaved && view.unsaved());

export const NOTES_MAX = 20000;
export const FIELD_VALUE_MAX = 5000;
export const FIELD_NAME_MAX = 500;

/** The notes counter: null below 90% of `max`. A note already over the cap keeps its length as the limit. */
export function notesCounter(length, max = NOTES_MAX) {
  if (length < max * 0.9) return null;
  return { count: length, max, full: length >= max };
}

export const notesMaxLength = (length, max = NOTES_MAX) => Math.max(max, length);

// ---- an item that changed while it was being edited

const PLAIN = ["title", "username", "password", "totp", "notes", "favorite", "ai_access"];
// Lists merge entry by entry: what names an entry.
const LISTS = {
  urls: (r) => r.url,
  fields: (f) => f.name,
  tags: (tag) => tag.toLowerCase(),
  android_never_show: (pkg) => pkg,
  passkeys: (p) => p.credential_id,
};
const NESTED = ["card", "identity", ...new Set(Object.values(NESTED_KEY))];
// The parts of an SSH key the user names or switches; the others belong to one key and stay together.
const SSH_OWN = ["ssh_key.comment", "ssh_key.agent"];

/** The same text for the same content: key order and empty values don't count. */
function canon(v) {
  if (v === undefined || v === null || v === "" || v === false || v === 0) return "";
  if (Array.isArray(v)) return v.length ? `[${v.map(canon).join(",")}]` : "";
  if (typeof v !== "object") return JSON.stringify(v);
  const own = Object.keys(v).sort().map((k) => [k, canon(v[k])]).filter(([, x]) => x);
  return own.length ? `{${own.map(([k, x]) => `${k}:${x}`).join(",")}}` : "";
}

const same = (a, b) => canon(a) === canon(b);

/** An item's editable parts by key: `password`, `urls` (with their rules), `card.number`, `wifi.ssid`... */
function parts(item) {
  const out = { urls: urlRows(item.urls, item.url_rules), android_apps: item.android_apps || [] };
  for (const key of PLAIN) out[key] = item[key];
  for (const key of ["fields", "tags", "android_never_show", "passkeys"]) out[key] = item[key] || [];
  for (const name of NESTED) for (const [k, v] of Object.entries(item[name] || {})) out[`${name}.${k}`] = v;
  return out;
}

/** Both sides' changes to a list. `clash`: the same entry was changed on both; `mine` wins there. */
function mergeList(base, mine, theirs, nameOf) {
  const byName = (list) => {
    const seen = {};
    return new Map(list.map((x) => {
      const name = nameOf(x) || "";
      seen[name] = (seen[name] || 0) + 1;
      return [`${seen[name]} ${name}`, x];
    }));
  };
  const [b, m, o] = [byName(base), byName(mine), byName(theirs)];
  const list = [];
  let clash = false;
  for (const [id, x] of m) {
    const untouched = b.has(id) && same(x, b.get(id));
    if (untouched) {
      if (o.has(id)) list.push(o.get(id));
      continue;
    }
    list.push(x);
    if (!same(o.get(id), b.get(id)) && !same(o.get(id), x)) clash = true;
  }
  for (const [id, x] of o) {
    if (m.has(id)) continue;
    if (!b.has(id)) list.push(x);
    else if (!same(x, b.get(id))) clash = true;
  }
  return { list, clash };
}

/**
 * The user's edit on top of a newer version of the item. `loaded`: the item the editor started from, `fresh`: the
 * newer version, `base` and `mine`: what the form gave when it opened and what it gives now. Only what the user
 * changed is taken from `mine`; where both changed the same thing, `mine` wins and `both` says so. `{ item, theirs:
 * [{ key, value, both }], changed }`: the item to save, what is new in the newer version (what both changed alike
 * left out), and whether the user changed anything.
 */
export function mergeEdit({ loaded, fresh, base, mine }) {
  const [was, now, from, to] = [loaded, fresh, base, mine].map(parts);
  const keys = [...new Set([was, now, from, to].flatMap(Object.keys))];
  const edited = new Set(keys.filter((key) => !same(from[key], to[key])));
  if (keys.some((key) => key.startsWith("ssh_key.") && edited.has(key) && !SSH_OWN.includes(key))) {
    for (const key of keys) if (key.startsWith("ssh_key.") && !SSH_OWN.includes(key)) edited.add(key);
  }
  const item = JSON.parse(JSON.stringify(fresh));
  const clashes = new Set();
  for (const key of edited) {
    const [name, sub] = key.split(".");
    if (LISTS[key]) {
      const { list, clash } = mergeList(from[key], to[key], now[key], LISTS[key]);
      if (key === "urls") Object.assign(item, savedUrls(list));
      else item[key] = list;
      if (clash) clashes.add(key);
      continue;
    }
    if (sub) item[name] = { ...(item[name] || {}), [sub]: to[key] };
    else item[key] = to[key];
    if (!same(was[key], now[key])) clashes.add(key);
  }
  const theirs = keys
    .filter((key) => !same(was[key], now[key]) && !same(now[key], to[key]))
    .map((key) => ({ key, value: now[key], both: clashes.has(key) }));
  return { item, theirs, changed: edited.size > 0 };
}

/** Whether a part belongs to an SSH key itself: those are taken over together or not at all. */
export const ofSshKey = (key) => key.startsWith("ssh_key.") && !SSH_OWN.includes(key);

/** `item` with the parts `keys` as the newer version `fresh` has them: where both changed one and the user took theirs. */
export function takeTheirs(item, fresh, keys) {
  const out = JSON.parse(JSON.stringify(item));
  const now = parts(fresh);
  const taken = new Set(keys);
  if (keys.some(ofSshKey)) for (const key of [...Object.keys(now), ...Object.keys(parts(item))]) if (ofSshKey(key)) taken.add(key);
  for (const key of taken) {
    const [name, sub] = key.split(".");
    if (key === "urls") Object.assign(out, savedUrls(now.urls));
    else if (sub) out[name] = { ...(out[name] || {}), [sub]: now[key] };
    else out[key] = now[key];
  }
  return out;
}
