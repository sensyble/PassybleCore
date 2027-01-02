// The pure part of Password health (views/health.js): one row per login with everything that is wrong with its password,
// worst first, the tips, and which checks found something. No DOM, no Tauri (test/health-model.test.mjs). Password problems
// count against "look fine"; the account checks (two-step sign-in, no password, duplicates, passkeys) are listed but don't.

import { t, tn } from "../i18n.js";

/** Every check, in the order the view shows them. `problem`: counts against "look fine". */
export const CHECKS = [
  { id: "breached", problem: true },
  { id: "weak", problem: true },
  { id: "reused", problem: true },
  { id: "insecure", problem: true },
  { id: "contains_name", problem: true },
  { id: "old", problem: true },
  { id: "no_two_factor", problem: false },
  { id: "no_password", problem: false },
  { id: "duplicates", problem: false },
  { id: "passkeys", problem: false },
];

/**
 * Each check with what it found: `{ id, problem, count, items }` in [CHECKS] order. `items` are items, or
 * groups for `reused` and `duplicates` (`count` then counts groups for `duplicates`). `breached` is left
 * out before a check.
 */
export function healthChecks(report, breachedItems = null) {
  const lists = {
    breached: breachedItems,
    weak: report.weak,
    reused: report.reused,
    insecure: report.insecure || [],
    contains_name: report.contains_name || [],
    old: report.old,
    no_two_factor: report.no_two_factor || [],
    no_password: report.no_password || [],
    duplicates: report.duplicates || [],
    passkeys: report.passkeys || [],
  };
  const out = [];
  for (const check of CHECKS) {
    const items = lists[check.id];
    if (!items) continue;
    const count = check.id === "reused" ? items.reduce((n, g) => n + g.length, 0) : items.length;
    out.push({ ...check, count, items });
  }
  return out;
}

const METHOD = {
  totp: t("health.method.totp"),
  security_key: t("health.method.security_key"),
  sms: t("health.method.sms"),
  call: t("health.method.call"),
  email: t("health.method.email"),
  app: t("health.method.app"),
  device: t("health.method.device"),
};

export function methodText(code) {
  return Object.hasOwn(METHOD, code) ? METHOD[code] : "";
}

export function methodTexts(codes, max = 3) {
  return (codes || []).map(methodText).filter(Boolean).slice(0, max);
}

/** Whether the master password tip shows: Rust says so and it wasn't dismissed in this view since (`dismissed`). */
export function showMasterTip(report, dismissed = false) {
  return !dismissed && !!(report && report.master_password_tip === true);
}

export function masterTipDialog(report) {
  if (report && report.account_password) return "account";
  return report && report.master_password_server ? "server" : "vault";
}

/**
 * What the breach card shows for the app's breach check (it runs in the app, not the pane):
 * `{ mode: "idle" | "running" | "done" | "stopped" | "failed", ... }`; `breaches` (item id → count) only when done.
 */
export function breachCard(status) {
  const s = status || {};
  switch (s.state) {
    case "running": {
      const done = Number(s.done) || 0;
      const total = Number(s.total) || 0;
      return { mode: "running", done, total, pct: total ? Math.round((done / total) * 100) : 0 };
    }
    case "done":
      return {
        mode: "done",
        breaches: new Map((s.results || []).map((r) => [r.id, r.count])),
        checked: Number(s.checked) || 0,
        failed: Number(s.failed) || 0,
        total: Number(s.total) || 0,
      };
    case "stopped":
      return { mode: "stopped", reason: s.reason === "locked" ? "locked" : "cancelled" };
    case "failed":
      return { mode: "failed", error: String(s.error || "") };
    default:
      return { mode: "idle" };
  }
}

export function breachNoticeNeeded(report) {
  return !(report && report.breach_notice_hidden === true);
}

export function httpsChanges(urls) {
  return (urls || [])
    .map((u) => String(u).trim())
    .filter((u) => /^http:\/\//i.test(u))
    .map((from) => ({ from, to: `https://${from.slice("http://".length)}` }));
}

/**
 * Automatic breach checks (`password_health` → `breach_watch`, `breach_watch_set`, `breach_watch_status`):
 * `{ enabled, found: [{ id, title, count, checked_at }] }`, found items with a count only, most seen first.
 */
export function breachWatch(value) {
  const w = value || {};
  const found = (Array.isArray(w.found) ? w.found : [])
    .filter((f) => f && f.id && Number(f.count) > 0)
    .map((f) => ({ id: String(f.id), title: f.title || "", count: Number(f.count), checked_at: Number(f.checked_at) || 0 }))
    .sort((a, b) => b.count - a.count || b.checked_at - a.checked_at);
  return { enabled: w.enabled === true, found, unread: Math.max(0, Number(w.unread) || 0) };
}

/** The rail button's name: with the number of finds nobody has looked at yet. */
export function healthButtonLabel(unread) {
  return unread > 0 ? tn("health.title_new", unread) : t("health.title");
}

/**
 * Every breach known: the last "Check passwords" results with the automatic checks' finds added (the
 * higher count wins). Null when neither found anything and no check ran.
 */
export function allBreaches(breaches, watch) {
  const found = (watch && watch.found) || [];
  if (!breaches && !found.length) return breaches;
  const out = new Map(breaches || []);
  for (const f of found) out.set(f.id, Math.max(out.get(f.id) || 0, f.count));
  return out;
}

// Worst first: a password that is out there, one that is guessed, one that opens several accounts.
const WORST = ["breached", "weak", "reused", "contains_name", "insecure", "old"];

/**
 * The passwords to change: one row per login, `{ item, reasons }`, worst first, its reasons too. A reason: `{ id }` with
 * what it needs to be said: `count` (breached), `score` (weak), `others` (reused: the logins that share it), `changed_at`
 * (old), `can_use_https` (insecure: a login with nothing else wrong is a tip, its password can stay). `breaches`: item id → count or null (`allBreaches`); `known(id)`: a login the report
 * doesn't list (strong, unique and recent, but in a breach).
 */
export function passwordRows(report, breaches, known = () => null) {
  const rows = new Map();
  const add = (item, reason) => {
    if (!item || !item.id) return;
    const row = rows.get(item.id) || { item, reasons: [] };
    if (!row.reasons.some((r) => r.id === reason.id)) row.reasons.push(reason);
    // The fuller entry: an automatic find knows a title only.
    if (!row.item.domain && item.domain) row.item = item;
    rows.set(item.id, row);
  };
  for (const i of report.weak || []) add(i, { id: "weak", score: i.score });
  for (const group of report.reused || []) for (const i of group) add(i, { id: "reused", others: group.filter((o) => o.id !== i.id) });
  for (const i of report.contains_name || []) add(i, { id: "contains_name" });
  for (const i of report.insecure || []) add(i, { id: "insecure", can_use_https: !!i.can_use_https, urls: i.urls || [] });
  for (const i of report.old || []) add(i, { id: "old", changed_at: i.password_changed_at });
  const other = [...(report.no_two_factor || []), ...(report.passkeys || [])];
  for (const [id, count] of breaches || []) {
    if (count > 0) add((rows.get(id) || {}).item || other.find((i) => i.id === id) || known(id), { id: "breached", count });
  }
  const rank = (reason) => WORST.indexOf(reason.id);
  const list = [...rows.values()].filter((row) => row.reasons.some((r) => r.id !== "insecure"));
  for (const row of list) row.reasons.sort((a, b) => rank(a) - rank(b));
  const worst = (row) => rank(row.reasons[0]);
  return list.sort((a, b) => worst(a) - worst(b)
    || b.reasons.length - a.reasons.length
    || (b.reasons[0].count || 0) - (a.reasons[0].count || 0)
    || (a.reasons[0].score || 0) - (b.reasons[0].score || 0)
    || String(a.item.title || "").localeCompare(String(b.item.title || "")));
}

/** "Look fine" beside the list: the logins checked that aren't on it. */
export const fineCount = (report, rows) => Math.max(0, report.checked - rows.length);

/**
 * The tips, one row per login: `{ item, insecure, no_password, two_factor, passkey }`, each the report's entry or null.
 * `rows`: the passwords to change, whose rows offer https themselves.
 */
export function tipRows(report, rows = []) {
  const listed = new Set(rows.map((r) => r.item.id));
  const tips = new Map();
  const insecure = (report.insecure || []).filter((i) => !listed.has(i.id));
  for (const [name, list] of [["insecure", insecure], ["no_password", report.no_password], ["two_factor", report.no_two_factor], ["passkey", report.passkeys]]) {
    for (const i of list || []) {
      if (!tips.has(i.id)) tips.set(i.id, { item: i, insecure: null, no_password: null, two_factor: null, passkey: null });
      tips.get(i.id)[name] = i;
    }
  }
  return [...tips.values()];
}

/** Which of a login's addresses is a website to open (`open_item_url` takes `url.<index>`, http and https only), or -1. */
export function websiteIndex(urls) {
  return (urls || []).findIndex((u) => /^\s*(https?:\/\/|[^:/\s]+\.[^:/\s]+)/i.test(String(u)));
}
