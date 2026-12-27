// Shared helpers for every window: Tauri bridge, DOM building (no innerHTML with data), icons,
// errors, toasts, password fields, dialogs and the TOTP ring.

import { asMessage, friendlyError } from "./errors.js";
import { isCancelText, isRed, reportable, sideOf } from "./error-sides.js";
import { formatDate, t, tn, tx } from "./i18n.js";
import { ICONS } from "./icons.js";
import { isMac } from "./platform.js";
import { attachTooltip } from "./tooltip.js";
import { comboParts, hasMod, macKeyLabel, withMod } from "./views/shortcuts-model.js";

export { formatDate, formatDateTime, formatNumber, formatTime, inSentence, t, tn, tx } from "./i18n.js";

export { cardExpired, cardLabel, expiryText, hasTag, identityName, initials, tagKey } from "./views/items-model.js";

const tauri = window.__TAURI__;

/** Calls a Rust command. Argument names are camelCase (Tauri maps them to snake_case). */
export function invoke(cmd, args) {
  return tauri.core.invoke(cmd, args);
}

export function listen(event, handler) {
  return tauri.event.listen(event, (e) => handler(e.payload));
}

/**
 * Runs `fn` each time this window comes back on screen. A window hidden in the tray is suspended or
 * trimmed, so an event sent meanwhile may only run now: views with live state refresh here.
 */
export function onShown(fn) {
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) fn();
  });
}

// Open latency: first frame painted after the window came on screen (logged only with PASSYBLE_PERF=1).
if (tauri && typeof document !== "undefined") {
  onShown(() => requestAnimationFrame(() => requestAnimationFrame(() => {
    tauri.core.invoke("perf_painted").catch(() => {});
  })));
}

export { asMessage, friendlyError, isCancelled, isLockedError, LOCKED_ERROR, looksTechnical, says, withoutStop } from "./errors.js";
export { isRed, reportable, sideOf } from "./error-sides.js";

/** What a form's line for errors says about `e`: nothing for one that stands under its field already ([`invalid`]). */
export const errorText = (e) => (e && e.atField ? "" : friendlyError(e));

/** Creates an element. `props`: attributes, `class`, `text`, `on: {event: fn}`, `dataset`, `value`. */
export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") el.className = value;
    else if (key === "text") el.textContent = value;
    else if (key === "on") for (const [ev, fn] of Object.entries(value)) el.addEventListener(ev, fn);
    else if (key === "dataset") Object.assign(el.dataset, value);
    else if (key === "value") el.value = value;
    else if (key === "checked") el.checked = Boolean(value);
    else if (value === true) el.setAttribute(key, "");
    else el.setAttribute(key, String(value));
  }
  append(el, children);
  return el;
}

function append(el, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

export function mount(el, ...children) {
  el.replaceChildren();
  append(el, children);
}

const SVG_NS = "http://www.w3.org/2000/svg";

/** A Lucide icon as an <svg>. Unknown names fall back to "key". */
export function icon(name, cls) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "2");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("class", cls ? `icon ${cls}` : "icon");
  for (const [tag, attrs] of ICONS[name] || ICONS.key) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    svg.append(el);
  }
  return svg;
}

export function iconButton(name, title, onClick, cls = "ghost") {
  return h("button", { class: `btn icon ${cls}`, title, "aria-label": title.replace(/\s*[(（][^()（）]*[)）]$/, ""), type: "button", on: { click: onClick } }, icon(name));
}

/** A small (i) button with `text` as its tooltip. Inside a <label> it doesn't toggle the control. */
export function infoTip(text, label = null) {
  const name = typeof label === "string" && label ? t("common.about", { name: label }) : t("common.more_info");
  const tip = h("button", { class: "tip", type: "button", "aria-label": name }, icon("info"));
  attachTooltip(tip, text);
  return tip;
}

/** A short line (`lead`, optional) and a small "Why?" with `text` as its tooltip. */
export function whyNote(lead, text) {
  const why = h("button", { class: "why-toggle", type: "button", text: t("common.why") });
  attachTooltip(why, text);
  return h("p", { class: "why" }, lead ? h("span", { text: `${lead} ` }) : null, why);
}

/** A settings group: a title (null: the page's own is enough) with an optional (i), then a card holding `rows`. */
export function settingsGroup(title, rows, { info = null, cls = "", sub = null } = {}) {
  return h(
    "section",
    { class: `set-group ${cls}`.trim() },
    title ? h("h3", { class: "set-head" }, h("span", { text: title }), info ? infoTip(info, title) : null) : null,
    sub ? h("p", { class: "set-intro", text: sub }) : null,
    h("div", { class: "card set-card" }, rows),
  );
}

/** Numbers the switches of settings rows, for their labels. */
let switches = 0;

/**
 * One settings row: icon, `title`, an optional `value` line showing state (`valueClass` "warn" or
 * "ok"), an optional (i) `info`, and a `control` at the end. A checkbox `control` is drawn as a
 * switch and the whole row toggles it; `id` labels another control. `onClick` makes the row a
 * button with a chevron: no (i) then, a click anywhere on it opens the page, which explains itself. The row keeps
 * `valueEl` and `controlEl` for later updates, and `infoText` for the settings search.
 */
export function settingsRow(iconName, title, { value = null, valueClass = "", info = null, control = null, onClick = null, id = null, cls = "", valueTitle = null } = {}) {
  const isSwitch = control && control.tagName === "INPUT" && control.type === "checkbox";
  const valueEl = h("span", { class: `set-sub ${valueClass}`.trim(), title: valueTitle || (typeof value === "string" ? value : null) }, value);
  const label = id && !isSwitch && typeof title === "string" ? h("label", { for: id, text: title }) : h("span", { class: "set-title" }, title);
  const controlEl = h("span", { class: "set-control" }, isSwitch ? h("span", { class: "switch" }, control) : control);
  const row = h(
    isSwitch ? "label" : "div",
    { class: `set-row${onClick ? " set-link" : ""} ${cls}`.trim() },
    icon(iconName, "set-ico"),
    h("span", { class: "set-text" }, h("span", { class: "set-label" }, label, info && !onClick ? infoTip(info, title) : null), valueEl),
    controlEl,
    onClick ? icon("chevronRight", "set-chev") : null,
  );
  if (isSwitch) {
    // A label without `for` belongs to the first control in it, which is the (i) where a row has one.
    control.id = control.id || `set-switch-${++switches}`;
    row.htmlFor = control.id;
    if (typeof title === "string" && !control.hasAttribute("aria-label")) control.setAttribute("aria-label", title);
  }
  if (onClick) {
    row.setAttribute("role", "button");
    row.setAttribute("tabindex", "0");
    row.addEventListener("click", (e) => {
      if (!e.target.closest(".set-control button, .set-control input, .set-control select")) onClick();
    });
    row.addEventListener("keydown", (e) => {
      if ((e.key === "Enter" || e.key === " ") && e.target === row) {
        e.preventDefault();
        onClick();
      }
    });
  }
  row.valueEl = valueEl;
  row.controlEl = controlEl;
  row.infoText = info || "";
  return row;
}

let fieldErrors = 0;

/** Takes the field errors in `form` away: the red edges and the texts under the fields. */
export function clearInvalid(form) {
  for (const line of form.querySelectorAll(".field-error")) line.remove();
  for (const input of form.querySelectorAll('[aria-invalid="true"]')) {
    input.removeAttribute("aria-invalid");
    if ((input.getAttribute("aria-describedby") || "").startsWith("field-error-")) input.removeAttribute("aria-describedby");
  }
}

/**
 * Marks a field as the one with the error: a red edge, `message` right under it (left out, the caller says it), the
 * focus on it, and all of it in sight. One field at a time; any edit in the form takes it away again.
 */
export function markInvalid(input, message = "") {
  const form = input.closest("form, .modal, .pane-inner") || input.parentElement;
  clearInvalid(form);
  input.setAttribute("aria-invalid", "true");
  if (message) {
    const line = h("div", { class: "error-text field-error", id: `field-error-${++fieldErrors}`, role: "alert", text: asMessage(message) });
    (input.closest(".field > *, .check, .cf-row") || input).after(line);
    if (!input.hasAttribute("aria-describedby")) input.setAttribute("aria-describedby", line.id);
  }
  form.addEventListener("input", () => clearInvalid(form), { once: true });
  input.focus();
  // A frame later: a message in the action bar makes the bar taller, which may cover the field.
  requestAnimationFrame(() => (input.closest(".field") || input).scrollIntoView({ block: "nearest" }));
}

/**
 * A form's check that failed: `throw invalid(input, text)`. The text stands under the field (`markInvalid`), so the
 * form's own error line, which is for what the app or the service answered, stays empty (`errorText`).
 */
export function invalid(input, message = "") {
  markInvalid(input, message);
  return Object.assign(new Error(message), { atField: true });
}

/**
 * Editing anything in `root` clears what the last try said there: an old error next to a fixed field reads as
 * still wrong. Runs before the fields' own listeners, so an error they set themselves stays.
 */
export function clearErrorOnEdit(root, ...lines) {
  root.addEventListener("input", () => {
    for (const el of lines.length ? lines : root.querySelectorAll(".row > .error-text")) el.textContent = "";
  }, true);
}

/**
 * What an error line, note or banner holds (error-sides.js): the text, and under a fault of ours the way to report
 * it. Neutral text for what is nobody's or somebody else's.
 */
function errorParts(text) {
  const message = asMessage(text);
  return [
    isRed(message) ? message : h("span", { class: "error-text calm", text: message }),
    reportable(message) && problemReporter
      ? [" ", h("button", { class: "link report-problem", type: "button", text: t("support.report"), on: { click: () => problemReporter(message) } })]
      : null,
  ];
}

/** Puts `e` (a rejected command, an error or a text) into the error line `line`; a cancel or a field's own error empties it. */
export function showError(line, e) {
  const text = errorText(e);
  mount(line, text ? errorParts(text) : null);
}

/** `e` where a list or a result would stand. */
export function errorNote(e) {
  const line = h("div", { class: "error-text", role: "alert" });
  showError(line, e);
  return line;
}

/** `e` as a banner: red for a fault of ours or a mistake, neutral for the rest. Null for a cancel. */
export function errorBanner(e) {
  const text = errorText(e);
  if (!text) return null;
  const report = reportable(text) && problemReporter
    ? h("button", { class: "btn small", type: "button", text: t("support.report"), on: { click: () => problemReporter(text) } })
    : null;
  const cls = `banner ${isRed(text) ? "error" : sideOf(text) === "quiet" ? "" : "warn"}`.trim();
  return report
    ? h("div", { class: cls, role: "alert" }, h("span", { class: "grow", text }), report)
    : h("div", { class: cls, role: "alert", text });
}

/** "Loading…" with the one spinner, for a dialog, a list or a small window. */
export function loadingLine(text = t("common.loading")) {
  return h("p", { class: "loading-line", role: "status" }, icon("sync", "spin"), h("span", { text }));
}

/** The same as a row of a settings card. */
export function loadingRow(text = t("common.loading")) {
  const row = settingsRow("sync", text);
  row.querySelector(".set-ico").classList.add("spin");
  return row;
}

/** What a list or a small window shows when it has nothing: an icon, a title, one line and at most one button. */
export function emptyNote(iconName, title, text = null, action = null) {
  return h("div", { class: "empty-note" },
    icon(iconName),
    h("p", { class: "t", text: title }),
    text ? h("p", { text }) : null,
    action);
}

/** A dialog's icon and title. */
export function dialogHead(iconName, title, cls = "") {
  return h("div", { class: "row" }, h("span", { class: `modal-icon ${cls}`.trim() }, icon(iconName)), h("h2", { class: "grow", text: title }));
}

export function agoText(ms, now = Date.now()) {
  const diff = Math.max(0, now - ms);
  const min = Math.round(diff / 60000);
  if (min < 1) return t("time.just_now");
  if (min < 60) return tn("time.minutes_ago", min);
  const hours = Math.round(min / 60);
  if (hours < 24) return tn("time.hours_ago", hours);
  const days = Math.round(hours / 24);
  if (days === 1) return t("time.yesterday");
  if (days < 7) return tn("time.days_ago", days);
  return formatDate(ms);
}

/**
 * A shortcut as the user's language names its keys ("Ctrl+Shift+L" is "Strg+Umschalt+L" in German).
 * Display only: hotkey strings and key handling stay English. "Mod" is Ctrl, or Cmd on a Mac, where
 * shortcuts show as Apple symbols.
 */
export function keyLabel(combo) {
  if (!combo) return "";
  if (isMac()) return macKeyLabel(combo, (key) => (Object.hasOwn(NAMED_KEYS, key) ? t(NAMED_KEYS[key]) : key));
  const names = {
    Ctrl: t("keys.ctrl"),
    Control: t("keys.ctrl"),
    Alt: t("keys.alt"),
    Shift: t("keys.shift"),
    Super: t("keys.win"),
    Win: t("keys.win"),
    Meta: t("keys.win"),
    Space: t("keys.space"),
    Insert: t("keys.insert"),
    Delete: t("keys.delete"),
    Backspace: t("keys.backspace"),
    Home: t("keys.home"),
    End: t("keys.end"),
    PageUp: t("keys.page_up"),
    PageDown: t("keys.page_down"),
    Enter: t("keys.enter"),
    Esc: t("keys.esc"),
    Escape: t("keys.esc"),
  };
  return comboParts(withMod(combo, false))
    .map((key) => (Object.hasOwn(names, key) ? names[key] : key))
    .join("+");
}

// The named keys a Mac still spells out after the modifier symbols ("⌘ Space" reads "⌘Space").
const NAMED_KEYS = {
  Space: "keys.space",
  Insert: "keys.insert",
  Home: "keys.home",
  End: "keys.end",
  PageUp: "keys.page_up",
  PageDown: "keys.page_down",
  Enter: "keys.enter",
  Esc: "keys.esc",
  Escape: "keys.esc",
};

export function modKey(e) {
  return hasMod(e, isMac());
}

export function withShortcut(label, shortcut) {
  return shortcut ? t("common.with_shortcut", { label, shortcut: keyLabel(shortcut) }) : label;
}

let toastHost;
// The last toast of each `options.group`.
const grouped = new Map();
let problemReporter = null;
/** Faults of ours offer the main window's "Report this problem" through this. */
export function setProblemReporter(fn) {
  problemReporter = typeof fn === "function" ? fn : null;
}

/**
 * A short message at the bottom of the window. `options.action`: `{ label, icon?, onClick }` adds a
 * button (e.g. Undo); such toasts stay longer. An error whose side is ours offers "Report this
 * problem" instead, one that is nobody's or somebody else's looks neutral, and a cancel says nothing. A toast of a `options.group` takes the place of
 * that group's last one instead of standing under it. Returns `{ close() }`.
 */
export function toast(message, kind = "", ms = 0, options = {}) {
  const error = kind === "error";
  if (error && (!message || (typeof message === "string" && isCancelText(message)))) return { close() {} };
  if (error && typeof message === "string" && !isRed(message)) kind = "";
  if (!toastHost) {
    toastHost = h("div", { id: "toasts", role: "status", "aria-live": "polite" });
    document.body.append(toastHost);
  }
  const reporter = problemReporter;
  const action = options.action
    || (error && reporter && typeof message === "string" && reportable(message)
      ? { label: t("support.report"), icon: "lifeBuoy", onClick: () => reporter(String(message)) }
      : null);
  const duration = ms || (action ? 8000 : error ? 6000 : 2600);
  const el = h("div", { class: `toast ${kind}${action ? " has-action" : ""}` }, h("span", { class: "grow", text: typeof message === "string" ? asMessage(message) : message }));
  let timer = null;
  const close = () => {
    clearTimeout(timer);
    el.remove();
  };
  if (action) {
    el.append(
      h(
        "button",
        {
          class: "btn small toast-action",
          type: "button",
          on: {
            click: () => {
              close();
              action.onClick();
            },
          },
        },
        action.icon ? icon(action.icon) : null,
        action.label,
      ),
      h("button", { class: "btn icon ghost small", type: "button", title: t("common.dismiss"), "aria-label": t("common.dismiss"), on: { click: close } }, icon("close")),
    );
  }
  if (options.group) {
    if (grouped.has(options.group)) grouped.get(options.group)();
    grouped.set(options.group, close);
  }
  toastHost.append(el);
  timer = setTimeout(close, duration);
  return { close };
}

/** "Copied": only the last copy is on the clipboard, so its message replaces the one before. */
export function copyToast(message, ms = 0) {
  return toast(message, "", ms, { group: "copy" });
}

/** A password input with a show/hide toggle and a Caps Lock warning. `props` go to the <input>. */
export function passwordField(props = {}) {
  const input = h("input", { class: "input", type: "password", spellcheck: "false", autocomplete: "current-password", ...props });
  const caps = h("div", { class: "caps-warning", role: "status", hidden: true }, icon("alert"), t("password.caps_lock"));
  const toggle = h(
    "button",
    {
      class: "btn icon ghost reveal",
      type: "button",
      title: t("password.show"),
      "aria-label": t("password.show"),
      "aria-pressed": "false",
      tabindex: "-1",
      on: {
        click: () => {
          const show = input.type === "password";
          input.type = show ? "text" : "password";
          toggle.title = show ? t("password.hide") : t("password.show");
          toggle.setAttribute("aria-label", toggle.title);
          toggle.setAttribute("aria-pressed", String(show));
          mount(toggle, icon(show ? "eyeOff" : "eye"));
          input.focus();
        },
      },
    },
    icon("eye"),
  );
  const capsCheck = (e) => {
    if (e.getModifierState) caps.hidden = !e.getModifierState("CapsLock");
  };
  input.addEventListener("keydown", capsCheck);
  input.addEventListener("keyup", capsCheck);
  input.addEventListener("blur", () => { caps.hidden = true; });
  const el = h("div", { class: "password-field" }, h("div", { class: "input-wrap" }, input, toggle), caps);
  return {
    el,
    input,
    focus: (options) => input.focus(options),
    reset() {
      input.value = "";
      input.type = "password";
      toggle.title = t("password.show");
      toggle.setAttribute("aria-label", toggle.title);
      toggle.setAttribute("aria-pressed", "false");
      mount(toggle, icon("eye"));
    },
  };
}

/** `sha256:<base64url>` as groups of four characters, for comparing by eye. */
export function fingerprint(pin) {
  const body = String(pin || "").replace(/^sha256:/, "");
  return (body.match(/.{1,4}/g) || []).join(" ");
}

/** "Trust this server?" (trust on first use) for a certificate that isn't publicly trusted. Resolves `true` if trusted. */
export function trustDialog({ host, pin }) {
  return new Promise((resolve) => {
    let ok = false;
    const m = modal({ label: t("trust.title"), cls: "trust", onClose: () => resolve(ok) });
    // Trusting comes after comparing: Enter doesn't do it by itself.
    const cancel = h("button", { class: "btn", type: "button", text: t("common.cancel"), on: { click: () => m.close() } });
    mount(m.box,
      h("div", { class: "row" }, h("span", { class: "modal-icon warn" }, icon("shieldAlert")), h("h2", { class: "grow", text: t("trust.title") })),
      h("p", {}, tx("trust.body", { host: h("strong", { class: "selectable", text: host }) })),
      h("div", { class: "fingerprint" },
        h("div", { class: "label", text: t("trust.fingerprint") }),
        h("div", { class: "fp selectable mono", text: fingerprint(pin) })),
      h("p", { class: "muted", text: t("trust.compare") }),
      h("div", { class: "row modal-actions" },
        h("span", { class: "spacer" }),
        cancel,
        h("button", { class: "btn primary", type: "button", on: { click: () => { ok = true; m.close(); } } }, icon("shield"), t("trust.confirm"))));
    cancel.focus();
  });
}

export function formatCode(code) {
  if (!code) return "";
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

export function maskCode(code) {
  return code ? formatCode(code).replace(/\S/g, "•") : "••• •••";
}

/**
 * A 2FA code shown as dots until revealed (eye button, hover, or press and hold). The digits are
 * only in the DOM while visible. Returns `{ el, eye, set(code), setText(text) }`; `setText` shows a
 * message (an error) instead.
 */
export function maskedCode({ revealed = false, onToggle = null, cls = "code" } = {}) {
  let code = null;
  let message = null;
  let pinned = !!revealed;
  let hover = false;
  let press = false;
  const el = h("span", { class: `${cls} masked-code` });
  const eye = h("button", { class: "btn icon ghost", type: "button" });
  const render = () => {
    const show = !!code && (pinned || hover || press);
    el.textContent = message || (show ? formatCode(code) : maskCode(code));
    el.classList.toggle("masked", !message && !show);
    el.classList.toggle("selectable", show);
    const label = pinned ? t("code.hide") : t("code.show");
    eye.title = label;
    eye.setAttribute("aria-label", label);
    eye.setAttribute("aria-pressed", String(pinned));
    mount(eye, icon(pinned ? "eyeOff" : "eye"));
  };
  eye.addEventListener("click", () => {
    pinned = !pinned;
    render();
    if (onToggle) onToggle(pinned);
  });
  el.addEventListener("pointerenter", () => { hover = true; render(); });
  el.addEventListener("pointerleave", () => { hover = false; press = false; render(); });
  el.addEventListener("pointerdown", () => { press = true; render(); });
  for (const ev of ["pointerup", "pointercancel"]) el.addEventListener(ev, () => { press = false; render(); });
  render();
  return {
    el,
    eye,
    set(next) {
      message = null;
      code = next || null;
      render();
    },
    setText(text) {
      message = text || null;
      render();
    },
  };
}

const RING_R = 11;
const RING_C = 2 * Math.PI * RING_R;

export function ring() {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 28 28");
  svg.setAttribute("class", "ring");
  const track = document.createElementNS(SVG_NS, "circle");
  const bar = document.createElementNS(SVG_NS, "circle");
  for (const c of [track, bar]) {
    c.setAttribute("cx", "14");
    c.setAttribute("cy", "14");
    c.setAttribute("r", String(RING_R));
  }
  track.setAttribute("class", "track");
  bar.setAttribute("class", "bar");
  bar.setAttribute("stroke-dasharray", String(RING_C));
  svg.append(track, bar);
  return {
    el: svg,
    set(remaining, period) {
      // A short arc stays visible at the very end of the period.
      const fraction = Math.max(0.04, Math.min(1, remaining / (period || 30)));
      bar.setAttribute("stroke-dashoffset", String(RING_C * (1 - fraction)));
      svg.classList.toggle("low", remaining <= 5);
    },
  };
}

/** `fetchCode()` must resolve `{code, period, remaining_secs}`. */
export function liveTotp(fetchCode, { onCode, onError, shouldRefresh = () => true } = {}) {
  let remaining = 0;
  let period = 30;
  let timer = null;
  let stopped = false;
  let fetching = false;
  // Seconds to wait after a failed fetch: a lasting error (item deleted, vault locked) would
  // otherwise ask Rust again, and report it again, every second.
  let retryIn = 0;

  async function refresh() {
    if (fetching || stopped) return;
    fetching = true;
    try {
      const c = await fetchCode();
      if (stopped) return;
      retryIn = 0;
      remaining = c.remaining_secs;
      period = c.period;
      onCode && onCode(c.code, remaining, period);
    } catch (e) {
      if (stopped) return;
      retryIn = 5;
      onError && onError(errorText(e));
    } finally {
      fetching = false;
    }
  }

  function tick() {
    if (stopped) return;
    if (retryIn > 0) {
      retryIn -= 1;
      return;
    }
    remaining -= 1;
    if (remaining <= 0) {
      if (shouldRefresh()) refresh();
      else onCode && onCode(null, 0, period);
    } else {
      onCode && onCode(undefined, remaining, period);
    }
  }

  refresh();
  timer = setInterval(tick, 1000);
  return {
    refresh,
    stop() {
      stopped = true;
      clearInterval(timer);
    },
  };
}

/** The letter avatar for a title. `kind`: a note or card shows its icon; `letters` replaces the first letter. */
// The typed kinds' avatars show the kind's icon (item-types-model.js KIND_ICONS).
const TYPED_AVATARS = {
  ssh_key: "terminal",
  api_credential: "code",
  bank_account: "landmark",
  passport: "bookUser",
  driver_licence: "car",
  wifi: "wifi",
  software_licence: "package",
  crypto_wallet: "wallet",
};

export function avatar(title, kind, letters = null) {
  const text = (title || "?").trim();
  const el = h("div", { class: `avatar${kind === "card" ? " card-avatar" : ""}`, "aria-hidden": "true" });
  if (kind === "note") el.append(icon("note"));
  else if (kind === "card") el.append(icon("creditCard"));
  else if (TYPED_AVATARS[kind]) el.append(icon(TYPED_AVATARS[kind]));
  else if (letters) el.textContent = letters;
  else el.textContent = (Array.from(text)[0] || "?").toUpperCase();
  return el;
}

const FOCUSABLE = "a[href], button, input, select, textarea, summary, [tabindex]";

function focusStops(box) {
  return [...box.querySelectorAll(FOCUSABLE)].filter((el) => !el.disabled && el.tabIndex >= 0 && el.getClientRects().length);
}

/** `fn` as a button's action: a second click while the first one still runs does nothing. */
export function once(fn) {
  let busy = false;
  return async (...args) => {
    if (busy) return undefined;
    busy = true;
    try {
      return await fn(...args);
    } finally {
      busy = false;
    }
  };
}

/**
 * A dialog over the window; put the content in `box`. Esc closes it unless `escape` is false, or a
 * function that answers false right now (a step that must be finished), or [`holdDialog`] holds it. `onEscape`: runs
 * instead of closing. Tab stays inside, and focus goes back to where it was once it closes.
 */
export function modal({ label, cls = "", onClose = null, escape = true, onEscape = null } = {}) {
  const box = h("div", { class: `modal ${cls}`.trim(), role: "dialog", "aria-modal": "true", "aria-label": label || "", tabindex: "-1" });
  const backdrop = h("div", { class: "modal-backdrop" }, box);
  const opener = document.activeElement;
  let open = true;
  const keys = (e) => {
    if (e.key !== "Escape" && e.key !== "Tab") return;
    // A dialog opened over this one handles its own keys.
    const backdrops = document.querySelectorAll(".modal-backdrop");
    if (backdrops[backdrops.length - 1] !== backdrop) return;
    if (e.key === "Tab") {
      keepFocusInside(box, e);
      return;
    }
    if (box.dataset.busy) {
      e.preventDefault();
      e.stopPropagation();
      return;
    }
    if (!(typeof escape === "function" ? escape() : escape)) return;
    e.preventDefault();
    e.stopPropagation();
    if (onEscape) onEscape();
    else close();
  };
  const close = () => {
    if (!open) return;
    open = false;
    document.removeEventListener("keydown", keys, true);
    const hadFocus = backdrop.contains(document.activeElement);
    backdrop.remove();
    if (hadFocus && opener && opener.isConnected && opener !== document.body) opener.focus({ preventScroll: true });
    if (onClose) onClose();
  };
  document.addEventListener("keydown", keys, true);
  clearErrorOnEdit(box);
  document.body.append(backdrop);
  // The dialog itself, when its content focuses nothing: Enter must not press the button behind it again.
  queueMicrotask(() => {
    if (open && !backdrop.contains(document.activeElement)) box.focus({ preventScroll: true });
  });
  return { box, close, isOpen: () => open };
}

function keepFocusInside(box, e) {
  const at = document.activeElement;
  if (at && at.closest(".menu")) return;
  const stops = focusStops(box);
  if (!stops.length) {
    e.preventDefault();
    box.focus({ preventScroll: true });
    return;
  }
  const edge = e.shiftKey ? stops[0] : stops[stops.length - 1];
  if (at !== edge && at !== box && box.contains(at)) return;
  if (at === box && !e.shiftKey) return;
  e.preventDefault();
  (e.shiftKey ? stops[stops.length - 1] : stops[0]).focus();
}

/**
 * Holds the dialog around `el` open while a step runs whose answer must be seen (codes shown once): Esc
 * does nothing and its buttons wait. `on` false lets go again.
 */
export function holdDialog(el, on) {
  const box = el.closest(".modal");
  if (!box) return;
  if (on) {
    box.dataset.busy = "1";
    for (const b of box.querySelectorAll(".modal-actions button:not(:disabled)")) {
      b.disabled = true;
      b.dataset.held = "1";
    }
  } else {
    delete box.dataset.busy;
    for (const b of box.querySelectorAll("button[data-held]")) {
      b.disabled = false;
      delete b.dataset.held;
    }
  }
}

/**
 * "Are you sure?" for what can't be undone. `confirm` repeats the title's verb, never "OK". Resolves `true` to go ahead. With `danger` (a red button) or
 * `safe` the focus is on Cancel, so Enter and Esc both keep things as they are.
 */
export function confirmDialog({ title, text = null, confirm, cancel = t("common.cancel"), iconName = "alert", danger = false, safe = danger }) {
  return new Promise((resolve) => {
    let answer = false;
    const m = modal({ label: title, cls: "narrow", onClose: () => resolve(answer) });
    const go = h("button", {
      class: `btn ${danger ? "primary danger-fill" : "primary"}`,
      type: "button",
      on: { click: () => { answer = true; m.close(); } },
    }, icon(iconName), confirm);
    const back = h("button", { class: "btn", type: "button", text: cancel, on: { click: () => m.close() } });
    mount(m.box,
      h("div", { class: "row" }, h("span", { class: `modal-icon${danger ? " danger" : ""}` }, icon(iconName)), h("h2", { class: "grow", text: title })),
      typeof text === "string" ? h("p", { text }) : text,
      h("div", { class: "row modal-actions" },
        h("span", { class: "spacer" }),
        back,
        go));
    (safe ? back : go).focus();
  });
}

/**
 * "Discard your changes?" Resolves `true` to discard. Never `window.confirm`: in the app Tauri's dialog
 * plugin replaces it with one that answers with a promise, so `!confirm(...)` never stopped anything.
 */
export function confirmDiscard() {
  return confirmDialog({
    title: t("editor.discard"),
    text: t("editor.discard_text"),
    confirm: t("editor.discard_confirm"),
    cancel: t("editor.keep_editing"),
    iconName: "trash",
    danger: true,
  });
}

/**
 * Leaving a form with changes that can be saved here: resolves "save", "discard" or "keep" (also for Esc). The focus is
 * on Keep editing, so Enter and Esc both change nothing.
 */
export function askSave() {
  return new Promise((resolve) => {
    let answer = "keep";
    const m = modal({ label: t("editor.unsaved"), onClose: () => resolve(answer) });
    const button = (cls, text, value) => h("button", { class: `btn ${cls}`.trim(), type: "button", text, on: { click: () => { answer = value; m.close(); } } });
    const keep = button("", t("editor.keep_editing"), "keep");
    mount(m.box,
      h("div", { class: "row" }, h("span", { class: "modal-icon" }, icon("edit")), h("h2", { class: "grow", text: t("editor.unsaved") })),
      h("p", { text: t("editor.unsaved_text") }),
      h("div", { class: "row modal-actions ask-save" },
        keep,
        button("danger", t("editor.dont_save"), "discard"),
        button("primary", t("common.save"), "save")));
    keep.focus();
  });
}

/** A QR code from Rust's module grid (`{ size, path }`, quiet zone included): black on white in both themes so phones can scan it. */
export function qrCode({ size, path }, label = t("common.qr_code")) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${size} ${size}`);
  svg.setAttribute("class", "qr");
  svg.setAttribute("shape-rendering", "crispEdges");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", label);
  const bg = document.createElementNS(SVG_NS, "rect");
  bg.setAttribute("width", String(size));
  bg.setAttribute("height", String(size));
  bg.setAttribute("fill", "#fff");
  const fg = document.createElementNS(SVG_NS, "path");
  fg.setAttribute("fill", "#000");
  fg.setAttribute("d", path);
  svg.append(bg, fg);
  return svg;
}

/** A small link to sensyble.net. Rust opens the site (`open_sensyble_site` allows that one address only). */
export function sensybleCredit() {
  return h("button", {
    class: "link sensyble-credit",
    type: "button",
    text: t("about.credit"),
    title: "www.sensyble.net",
    on: { click: () => invoke("open_sensyble_site").catch((e) => toast(friendlyError(e), "error")) },
  });
}

// The wordmark's key mark: the app icon's, the same in both themes.
const WORDMARK_Y = "M18.677 9.033L17.92 9.436L16.808 8.77L15.956 9.223L17.068 9.889L16.31 10.292L13.727 8.73L13.727 9.151C13.728 11.475 13.677 12.383 12.229 13.708L11.219 12.691C12.285 11.696 12.185 10.858 12.152 9.01L12.084 5.135L13.756 4.245L13.769 6.118ZM6.582 16.971C5.728 15.364 6.337 13.37 7.944 12.516C9.55 11.661 11.545 12.271 12.399 13.878C13.253 15.484 12.643 17.479 11.037 18.333C9.43 19.187 7.436 18.577 6.582 16.971ZM7.658 16.398C8.196 17.41 9.453 17.795 10.465 17.256C11.477 16.718 11.861 15.462 11.323 14.45C10.785 13.438 9.528 13.054 8.516 13.592C7.504 14.13 7.12 15.386 7.658 16.398Z";

export function wordmark() {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "4.705 3.160 14.935 17.171");
  svg.setAttribute("aria-hidden", "true");
  for (const [fill, stroke] of [["#4f6b00", true], ["#c6f432", false]]) {
    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", WORDMARK_Y);
    path.setAttribute("fill", fill);
    if (stroke) {
      path.setAttribute("stroke", fill);
      path.setAttribute("stroke-width", "1.771");
      path.setAttribute("stroke-linejoin", "round");
    }
    svg.append(path);
  }
  return h("div", { class: "wordmark", role: "img", "aria-label": "Passyble" }, "Pass", svg, "ble");
}

/**
 * Fits a small window's height to what `root` shows (`max` at most, then it scrolls) and centres it again. The window needs
 * core:window:allow-set-size and allow-center.
 */
export function fitHeight(root, { width, max, min = 180 }) {
  const win = window.__TAURI__ && window.__TAURI__.window;
  if (!win || !win.getCurrentWindow || !win.LogicalSize) return;
  requestAnimationFrame(() => {
    const was = root.style.height;
    root.style.height = "auto";
    const natural = Math.ceil(root.getBoundingClientRect().height);
    root.style.height = was;
    const height = Math.max(min, Math.min(max, natural));
    if (Math.abs(height - window.innerHeight) < 2) return;
    const current = win.getCurrentWindow();
    current.setSize(new win.LogicalSize(width, height)).then(() => current.center()).catch(() => {});
  });
}

export function escapeHides(extra) {
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      if (extra) extra();
      invoke("hide_window");
    }
  });
}

/** Esc pressed at `target` (Close Window on a Mac does what Esc does). True when something took it. */
export function pressEscape(target) {
  const e = new KeyboardEvent("keydown", { key: "Escape", code: "Escape", bubbles: true, cancelable: true });
  (target || document.body).dispatchEvent(e);
  return e.defaultPrevented;
}

// The focus ring is for the keyboard: <html> gets "mouse" on a pointer press and loses it on any key.
document.addEventListener("pointerdown", () => document.documentElement.classList.add("mouse"), true);
document.addEventListener("keydown", (e) => {
  if (e && e.key) document.documentElement.classList.remove("mouse");
}, true);

// Web-page shortcuts that make no sense in an app window.
document.addEventListener("contextmenu", (e) => {
  if (!e.target.closest("input, textarea, .selectable")) e.preventDefault();
});
document.addEventListener("keydown", (e) => {
  if ((e.key === "F5") || (modKey(e) && (e.key === "r" || e.key === "p" || e.key === "R"))) e.preventDefault();
});
