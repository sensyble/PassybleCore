// The password generator (vault view page, the editor's Generate and options dropdown) and the username or
// e-mail panel next to the editor's username field (generator.rs). Usernames, plus and catch-all addresses are
// made locally; an alias is made at the user's service only on "Create alias", and the website goes along
// only with "Mention the website".

import { copyToast, errorText, h, icon, invoke, mount, t, toast } from "../lib.js";
import { copyCommand, emailSources, PIN_MAX, PIN_MIN, pinLength } from "./generator-model.js";
import { checkContext, passwordFeedback } from "./password-issues-model.js";

const STORE_KEY = "pass.generator";
const DEFAULTS = {
  length: 20,
  lowercase: true,
  uppercase: true,
  digits: true,
  symbols: true,
  avoid_ambiguous: true,
  passphrase: false,
  words: 6,
  pin: false,
  pin_length: 6,
  avoid_weak: true,
};

function loadOptions() {
  try {
    return { ...DEFAULTS, ...JSON.parse(localStorage.getItem(STORE_KEY) || "{}") };
  } catch {
    return { ...DEFAULTS };
  }
}

/** The options for the password field (the editor): never a PIN, that choice belongs to the generator page. */
export function generatorOptions() {
  return { ...loadOptions(), pin: false };
}

export function saveGeneratorOptions(options) {
  try {
    localStorage.setItem(STORE_KEY, JSON.stringify(options));
  } catch {
    // Storage unavailable: options just aren't remembered.
  }
}

/** The password options, changed in place; `onChange()` after each change, `sync()` shows `options` again. `pin: true` adds the PIN choice. Returns `{ kindSwitch, charOpts, wordOpts, pinOpts, sync }`. */
export function generatorControls(options, onChange, { pin = false } = {}) {
  const lengthLabel = h("span", { class: "mono small value-pill" });
  const slider = h("input", { type: "range", min: "8", max: "64", value: String(options.length), "aria-label": t("generator.length") });
  const wordsSlider = h("input", { type: "range", min: "4", max: "10", value: String(options.words), "aria-label": t("generator.words") });

  const toggle = (key, label) => {
    const input = h("input", { type: "checkbox", checked: options[key] });
    input.addEventListener("change", () => {
      options[key] = input.checked;
      onChange();
    });
    return h("label", { class: "check" }, input, label);
  };

  const charOpts = h(
    "div",
    { class: "col" },
    h("div", { class: "row" }, h("span", { class: "label", text: t("generator.length") }), slider, lengthLabel),
    h(
      "div",
      { class: "opts" },
      toggle("lowercase", "a-z"),
      toggle("uppercase", "A-Z"),
      toggle("digits", "0-9"),
      toggle("symbols", "!@#"),
      toggle("avoid_ambiguous", t("generator.avoid_ambiguous")),
    ),
  );
  const wordsLabel = h("span", { class: "mono small value-pill" });
  const wordOpts = h("div", { class: "row" }, h("span", { class: "label", text: t("generator.words") }), wordsSlider, wordsLabel);

  const pinLabel = h("span", { class: "mono small value-pill" });
  const pinSlider = h("input", { type: "range", min: String(PIN_MIN), max: String(PIN_MAX), value: String(pinLength(options.pin_length)), "aria-label": t("generator.pin_length") });
  const weakInput = h("input", { type: "checkbox", checked: options.avoid_weak !== false });
  weakInput.addEventListener("change", () => {
    options.avoid_weak = weakInput.checked;
    onChange();
  });
  const pinOpts = h(
    "div",
    { class: "col" },
    h("div", { class: "row" }, h("span", { class: "label", text: t("generator.length") }), pinSlider, pinLabel),
    h("div", { class: "opts" }, h("label", { class: "check" }, weakInput, t("generator.avoid_weak_pins"))),
  );

  const kindButtons = [
    h("button", { type: "button", role: "tab", text: t("generator.characters"), on: { click: () => setKind("characters") } }),
    h("button", { type: "button", role: "tab", text: t("generator.passphrase"), on: { click: () => setKind("passphrase") } }),
  ];
  if (pin) kindButtons.push(h("button", { type: "button", role: "tab", text: t("generator.pin"), on: { click: () => setKind("pin") } }));
  const kindSwitch = h("div", { class: "segmented", role: "tablist" }, ...kindButtons);

  function setKind(kind) {
    options.passphrase = kind === "passphrase";
    options.pin = kind === "pin";
    onChange();
  }

  function sync() {
    const kind = pin && options.pin ? "pin" : options.passphrase ? "passphrase" : "characters";
    lengthLabel.textContent = String(options.length);
    wordsLabel.textContent = String(options.words);
    pinLabel.textContent = String(pinLength(options.pin_length));
    charOpts.hidden = kind !== "characters";
    wordOpts.hidden = kind !== "passphrase";
    pinOpts.hidden = kind !== "pin";
    ["characters", "passphrase", "pin"].forEach((k, i) => {
      if (!kindSwitch.children[i]) return;
      kindSwitch.children[i].classList.toggle("active", k === kind);
      kindSwitch.children[i].setAttribute("aria-selected", String(k === kind));
    });
  }

  slider.addEventListener("input", () => {
    options.length = Number(slider.value);
    onChange();
  });
  wordsSlider.addEventListener("input", () => {
    options.words = Number(wordsSlider.value);
    onChange();
  });
  pinSlider.addEventListener("input", () => {
    options.pin_length = Number(pinSlider.value);
    onChange();
  });
  sync();
  return { kindSwitch, charOpts, wordOpts, pinOpts, sync };
}

/** `onCopied`: after a password was copied (and kept). */
export function generatorPanel({ onCopied = null } = {}) {
  const options = loadOptions();
  const preview = h("div", { class: "preview selectable", role: "status", "aria-label": t("generator.password") });
  const strength = h("div", { class: "gen-strength" });
  const { kindSwitch, charOpts, wordOpts, pinOpts, sync } = generatorControls(options, () => generate(), { pin: true });

  let seq = 0;
  // The password on show; "" while the preview holds an error (Copy must not copy that).
  let current = "";
  async function generate() {
    const n = ++seq;
    sync();
    saveGeneratorOptions(options);
    try {
      const password = await invoke("generate_password", { options });
      if (n === seq) {
        current = password;
        preview.textContent = password;
        rate(password);
      }
    } catch (e) {
      if (n === seq) {
        current = "";
        preview.textContent = errorText(e);
        mount(strength);
      }
    }
  }

  /** What the editor says about this password; a PIN isn't rated as one. */
  async function rate(password) {
    const n = seq;
    const result = options.pin ? null : await invoke("password_check", { password, ...checkContext() }).catch(() => null);
    if (n !== seq) return;
    const { strong, issues } = passwordFeedback(result, password);
    mount(strength, strong ? h("span", { class: "ok-text", text: strong }) : issues.length ? h("span", { class: "hint", text: issues[0].text }) : null);
  }

  const panel = h(
    "div",
    { class: "generator" },
    h("div", { class: "gen-out" },
      preview,
      h("div", { class: "gen-out-actions" },
        h("button", { class: "btn", type: "button", title: t("generator.another"), on: { click: generate } }, icon("retry"), t("generator.again")),
        h("button", {
          class: "btn primary",
          type: "button",
          on: {
            click: () => current && invoke(copyCommand(options), { text: current })
              .then(() => { copyToast(t("common.copied_clears")); if (onCopied) onCopied(); })
              .catch((e) => toast(errorText(e), "error")),
          },
        }, icon("copy"), t("common.copy")))),
    strength,
    h("div", { class: "row" }, kindSwitch),
    charOpts,
    wordOpts,
    pinOpts,
  );
  generate();
  return panel;
}

const USER_STORE_KEY = "pass.generator.username";
const USER_DEFAULTS = {
  mode: "username",
  kind: "words",
  capitalize: true,
  include_number: false,
  separator: "-",
  length: 12,
  // "plus", "catch_all" or "alias:<service id>".
  email: "plus",
};
const SEPARATORS = ["-", "_", ".", ""];

function loadUserOptions() {
  try {
    return { ...USER_DEFAULTS, ...JSON.parse(localStorage.getItem(USER_STORE_KEY) || "{}") };
  } catch {
    return { ...USER_DEFAULTS };
  }
}

function saveUserOptions(options) {
  try {
    localStorage.setItem(USER_STORE_KEY, JSON.stringify(options));
  } catch {
    // Storage unavailable: options just aren't remembered.
  }
}

/** The username / e-mail panel. `onUse(value)` fills the username field. `website`: the login's host, offered for "Mention the website" (off by default, never remembered). */
export function usernamePanel(onUse, { website = "" } = {}) {
  const options = loadUserOptions();
  let sources = [];
  const preview = h("div", { class: "preview selectable", "aria-live": "polite" });
  const hint = h("div", { class: "hint" });
  const error = h("div", { class: "error-text", role: "alert" });

  const toggle = (key, label) => {
    const input = h("input", { type: "checkbox", checked: options[key] });
    input.addEventListener("change", () => {
      options[key] = input.checked;
      generate();
    });
    return h("label", { class: "check" }, input, label);
  };
  const kind = h("select", { class: "input", "aria-label": t("generator.username") },
    [["words", t("generator.kind_words")], ["word_number", t("generator.kind_word_number")], ["characters", t("generator.kind_characters")]]
      .map(([value, text]) => h("option", { value, text })));
  kind.value = options.kind;
  kind.addEventListener("change", () => { options.kind = kind.value; generate(); });
  const separator = h("select", { class: "input", "aria-label": t("generator.separator") },
    SEPARATORS.map((s) => h("option", { value: s, text: s || t("generator.separator_none") })));
  separator.value = SEPARATORS.includes(options.separator) ? options.separator : "-";
  separator.addEventListener("change", () => { options.separator = separator.value; generate(); });
  const lengthLabel = h("span", { class: "mono small value-pill" });
  const slider = h("input", { type: "range", min: "4", max: "32", value: String(options.length), "aria-label": t("generator.length") });
  slider.addEventListener("input", () => { options.length = Number(slider.value); generate(); });

  const capitalize = toggle("capitalize", t("generator.capitalize"));
  const number = toggle("include_number", t("generator.include_number"));
  const sepRow = h("div", { class: "row" }, h("span", { class: "label", text: t("generator.separator") }), separator);
  const lengthRow = h("div", { class: "row" }, h("span", { class: "label", text: t("generator.length") }), slider, lengthLabel);
  const userOpts = h("div", { class: "col" }, kind, h("div", { class: "opts" }, capitalize, number), sepRow, lengthRow);

  const source = h("select", { class: "input", "aria-label": t("generator.email") });
  source.addEventListener("change", () => { options.email = source.value; generate(); });
  const mention = h("input", { type: "checkbox" });
  mention.addEventListener("change", () => generate());
  const mentionRow = h("label", { class: "check" }, mention, t("generator.mention_website", { site: website }));
  mentionRow.hidden = !website;
  const emailOpts = h("div", { class: "col" }, source, mentionRow);

  const again = h("button", { class: "btn small", type: "button", title: t("generator.another"), on: { click: () => generate() } }, icon("retry"), t("generator.again"));
  const create = h("button", { class: "btn", type: "button", on: { click: () => createAlias() } }, icon("mail"), t("generator.create_alias"));
  const use = h("button", { class: "btn tonal", type: "button", on: { click: () => preview.textContent && onUse(preview.textContent) } });
  const copy = h("button", {
    class: "btn",
    type: "button",
    on: {
      click: () => preview.textContent && invoke("copy_secret", { text: preview.textContent })
        .then(() => copyToast(t("common.copied_clears")))
        .catch((e) => toast(errorText(e), "error")),
    },
  }, icon("copy"), t("common.copy"));

  const modeSwitch = h(
    "div",
    { class: "segmented", role: "tablist" },
    h("button", { type: "button", role: "tab", text: t("generator.username"), on: { click: () => setMode("username") } }),
    h("button", { type: "button", role: "tab", text: t("generator.email"), on: { click: () => setMode("email") } }),
  );

  function setMode(mode) {
    options.mode = mode;
    generate();
  }

  const current = () => sources.find((s) => s.value === options.email) || sources[0] || null;

  function show(value) {
    preview.textContent = value;
    use.disabled = !value;
    copy.disabled = !value;
  }

  let seq = 0;
  async function generate() {
    const n = ++seq;
    const email = options.mode === "email";
    modeSwitch.children[0].classList.toggle("active", !email);
    modeSwitch.children[1].classList.toggle("active", email);
    modeSwitch.children[0].setAttribute("aria-selected", String(!email));
    modeSwitch.children[1].setAttribute("aria-selected", String(email));
    userOpts.hidden = email;
    emailOpts.hidden = !email;
    sepRow.hidden = options.kind !== "words";
    number.hidden = options.kind !== "words";
    capitalize.hidden = options.kind === "characters";
    lengthRow.hidden = options.kind !== "characters";
    lengthLabel.textContent = String(options.length);
    use.textContent = email ? t("generator.use_email") : t("generator.use_username");
    error.textContent = "";
    hint.textContent = "";
    create.hidden = true;
    again.hidden = false;
    saveUserOptions(options);
    if (!email) {
      try {
        const name = await invoke("generate_username", { options });
        if (n === seq) show(name);
      } catch (e) {
        if (n === seq) { show(""); error.textContent = errorText(e); }
      }
      return;
    }
    const src = current();
    source.hidden = !src;
    mentionRow.hidden = !website || !src;
    if (!src) {
      show("");
      hint.textContent = t("generator.email_not_set_up");
      again.hidden = true;
      return;
    }
    source.value = src.value;
    // DuckDuckGo's API takes no note: nothing about the site can go there.
    const takesSite = !src.service || src.service.id !== "duckduckgo";
    mentionRow.hidden = !website || !takesSite;
    if (!takesSite) mention.checked = false;
    if (src.service) {
      // A new alias is an account change at the service: only on request.
      show("");
      again.hidden = true;
      create.hidden = false;
      hint.textContent = mention.checked
        ? t("generator.alias_hint_site", { service: src.service.name, site: website })
        : t("generator.alias_hint", { service: src.service.name });
      return;
    }
    try {
      const address = await invoke("generate_email", { kind: src.value, website: mention.checked ? website : null });
      if (n === seq) show(address);
    } catch (e) {
      if (n === seq) { show(""); error.textContent = errorText(e); }
    }
  }

  async function createAlias() {
    const src = current();
    if (!src || !src.service) return;
    const n = ++seq;
    create.disabled = true;
    mount(create, t("generator.creating"));
    error.textContent = "";
    try {
      const alias = await invoke("generate_alias", { serviceId: src.service.id, website: mention.checked ? website : null });
      if (n === seq) show(alias);
    } catch (e) {
      if (n === seq) error.textContent = errorText(e);
    } finally {
      create.disabled = false;
      mount(create, icon("mail"), t("generator.create_alias"));
    }
  }

  const panel = h(
    "div",
    { class: "generator" },
    h("div", { class: "row" }, modeSwitch, h("span", { class: "spacer" }), again),
    preview,
    userOpts,
    emailOpts,
    hint,
    h("div", { class: "row" }, error, create, h("span", { class: "spacer" }), copy, use),
  );
  show("");
  generate();
  // The addresses and services are in the (unlocked) vault: loaded once.
  invoke("generator_settings").then((s) => {
    sources = emailSources(s);
    mount(source, sources.map((src) => h("option", { value: src.value, text: src.label })));
    if (options.mode === "email") generate();
  }).catch(() => {
    if (options.mode === "email") generate();
  });
  return panel;
}
