// Pure part of the typed kinds (SSH key, API credential, bank account, passport, driver's license,
// Wi-Fi network, software license, crypto wallet): their fields in the editor and the detail view,
// list filters, row subtitles and the Wi-Fi QR code's drawing. No DOM, no Tauri, so node can test it.
//
// A field's `key` is where it lives in the item: `username`, `password` or `url` (the first website)
// for the item's own fields, `<nested>.<field>` (`bank.iban`, `wifi.ssid`) for the kind's object, as
// pass-core's `item_named_fields` names them. Secret fields are masked and fetched one at a time.

import { t } from "../i18n.js";

/** The kinds that came after login, note, card and identity, in the order the New menu lists them. */
export const TYPED_KINDS = ["ssh_key", "api_credential", "bank_account", "passport", "driver_licence", "wifi", "software_licence", "crypto_wallet"];

/** The kinds a new item can switch between in the editor (a typed kind is picked from New and stays). */
export const CLASSIC_KINDS = ["login", "note", "card", "identity"];

export const isTypedKind = (kind) => TYPED_KINDS.includes(kind);

/** The item's object for each typed kind (pass-core `ItemKind::nested_key`). */
export const NESTED_KEY = {
  ssh_key: "ssh_key",
  api_credential: "api",
  bank_account: "bank",
  passport: "passport",
  driver_licence: "driver_licence",
  wifi: "wifi",
  software_licence: "licence",
  crypto_wallet: "wallet",
};

export const KIND_ICONS = {
  login: "key",
  note: "note",
  card: "creditCard",
  identity: "idCard",
  ssh_key: "terminal",
  api_credential: "code",
  bank_account: "landmark",
  passport: "bookUser",
  driver_licence: "car",
  wifi: "wifi",
  software_licence: "package",
  crypto_wallet: "wallet",
};

const KIND_LABELS = {
  login: t("kind.login"),
  note: t("kind.note"),
  card: t("card.label"),
  identity: t("kind.identity"),
  ssh_key: t("kind.ssh_key"),
  api_credential: t("kind.api_credential"),
  bank_account: t("kind.bank_account"),
  passport: t("kind.passport"),
  driver_licence: t("kind.driver_licence"),
  wifi: t("kind.wifi"),
  software_licence: t("kind.software_licence"),
  crypto_wallet: t("kind.crypto_wallet"),
};

export const kindLabel = (kind) => KIND_LABELS[kind] || t("kind.note");

/** The list filter of each typed kind: `[key, label]`, the key `kind:<kind>`. */
const KIND_FILTERS = [
  ["kind:ssh_key", t("vault.filter_ssh_keys")],
  ["kind:api_credential", t("vault.filter_api_credentials")],
  ["kind:bank_account", t("vault.filter_bank_accounts")],
  ["kind:passport", t("vault.filter_passports")],
  ["kind:driver_licence", t("vault.filter_driver_licences")],
  ["kind:wifi", t("vault.filter_wifi")],
  ["kind:software_licence", t("vault.filter_software_licences")],
  ["kind:crypto_wallet", t("vault.filter_crypto_wallets")],
];

/** The type filters worth offering: those of the typed kinds `items` has, plus `current` (a filter in use stays listed). */
export function typeFilters(items, current = null) {
  const kinds = new Set((items || []).map((i) => i.kind));
  return KIND_FILTERS.filter(([key]) => kinds.has(key.slice(5)) || key === current);
}

export const typeFilterLabel = (key) => (KIND_FILTERS.find(([k]) => k === key) || [])[1] || null;

/** Whether `item` passes a `kind:<kind>` filter; `null` for any other filter. */
export function matchesKindFilter(item, filter) {
  if (!String(filter || "").startsWith("kind:")) return null;
  return item.kind === filter.slice(5);
}

const HEADINGS = {
  new: {
    ssh_key: t("editor.new_ssh_key"),
    api_credential: t("editor.new_api_credential"),
    bank_account: t("editor.new_bank_account"),
    passport: t("editor.new_passport"),
    driver_licence: t("editor.new_driver_licence"),
    wifi: t("editor.new_wifi"),
    software_licence: t("editor.new_software_licence"),
    crypto_wallet: t("editor.new_crypto_wallet"),
  },
  edit: {
    ssh_key: t("editor.edit_ssh_key"),
    api_credential: t("editor.edit_api_credential"),
    bank_account: t("editor.edit_bank_account"),
    passport: t("editor.edit_passport"),
    driver_licence: t("editor.edit_driver_licence"),
    wifi: t("editor.edit_wifi"),
    software_licence: t("editor.edit_software_licence"),
    crypto_wallet: t("editor.edit_crypto_wallet"),
  },
};

/** The editor's heading for a typed kind ("New Wi-Fi network", "Edit bank account"); null for other kinds. */
export const typedHeading = (kind, existing) => HEADINGS[existing ? "edit" : "new"][kind] || null;

const TITLE_PLACEHOLDERS = {
  ssh_key: t("editor.title_placeholder_ssh_key"),
  api_credential: t("editor.title_placeholder_api_credential"),
  bank_account: t("editor.title_placeholder_bank_account"),
  passport: t("editor.title_placeholder_document"),
  driver_licence: t("editor.title_placeholder_document"),
  wifi: t("editor.title_placeholder_wifi"),
  software_licence: t("editor.title_placeholder_software_licence"),
  crypto_wallet: t("editor.title_placeholder_crypto_wallet"),
};

export const typedTitlePlaceholder = (kind) => TITLE_PLACEHOLDERS[kind] || "";

/** The field whose value names a typed item saved without a title (as `save_item` does); null when the kind has none. */
export const TITLE_FROM = {
  ssh_key: "ssh_key.comment",
  bank_account: "bank.bank_name",
  passport: "passport.full_name",
  driver_licence: "driver_licence.full_name",
  wifi: "wifi.ssid",
  software_licence: "licence.product",
};

const F = (key, label, type = "text", extra = {}) => ({ key, label, type, ...extra });

const choice = (value, label) => [value, label];

const CREDENTIAL_TYPES = [
  choice("", t("typed.choose")),
  choice("api_key", t("typed.credential_api_key")),
  choice("bearer", t("typed.credential_bearer")),
  choice("oauth_client", t("typed.credential_oauth_client")),
  choice("basic", t("typed.credential_basic")),
];
const ACCOUNT_TYPES = [
  choice("", t("typed.choose")),
  choice("checking", t("typed.account_checking")),
  choice("savings", t("typed.account_savings")),
  choice("business", t("typed.account_business")),
];
// pass-core `WIFI_SECURITY`; "" is "not set" (a QR code then treats it as WPA with a password).
const WIFI_SECURITY = [
  choice("", t("typed.choose")),
  choice("wpa3", "WPA3"),
  choice("wpa2", "WPA2"),
  choice("wpa", "WPA"),
  choice("wep", "WEP"),
  choice("none", t("typed.security_none")),
];
const WALLET_TYPES = [
  choice("", t("typed.choose")),
  choice("hardware", t("typed.wallet_hardware")),
  choice("software", t("typed.wallet_software")),
  choice("exchange", t("typed.wallet_exchange")),
  choice("paper", t("typed.wallet_paper")),
];

const idDocument = (prefix, number) => [
  F(`${prefix}.full_name`, t("typed.full_name")),
  F(`${prefix}.number`, number, "text", { mono: true }),
  F(`${prefix}.nationality`, t("typed.nationality")),
  F(`${prefix}.issuing_country`, t("typed.issuing_country")),
  F(`${prefix}.issuing_authority`, t("typed.issuing_authority")),
  F(`${prefix}.birth_date`, t("identity.birth_date"), "date"),
  F(`${prefix}.birth_place`, t("typed.birth_place")),
  F(`${prefix}.sex`, t("typed.sex")),
  F(`${prefix}.issued_on`, t("typed.issued_on"), "date"),
  F(`${prefix}.expires_on`, t("typed.expires_on"), "date"),
];

/** The editor's fields of each typed kind, in order. */
const FORMS = {
  // The public key, type and fingerprint come from the private key (read when imported or saved).
  ssh_key: [
    F("ssh_key.private_key", t("typed.private_key"), "secret_area", { mono: true, hint: t("typed.private_key_hint") }),
    F("ssh_key.public_key", t("typed.public_key"), "area", { mono: true, readonly: true }),
    F("ssh_key.comment", t("typed.comment")),
    F("ssh_key.agent", t("typed.ssh_agent"), "check", { hint: t("typed.ssh_agent_hint") }),
  ],
  api_credential: [
    F("username", t("typed.key_id"), "text", { mono: true }),
    F("password", t("typed.secret"), "secret", { mono: true }),
    F("url", t("typed.endpoint"), "url"),
    F("api.credential_type", t("typed.credential_type"), "select", { options: CREDENTIAL_TYPES }),
    F("api.valid_from", t("typed.valid_from"), "date"),
    F("api.expires", t("typed.expires_on"), "date"),
  ],
  bank_account: [
    F("bank.bank_name", t("typed.bank_name")),
    F("bank.holder", t("typed.account_holder")),
    F("bank.account_type", t("typed.account_type"), "select", { options: ACCOUNT_TYPES }),
    F("bank.account_number", t("typed.account_number"), "secret", { mono: true }),
    F("bank.routing_number", t("typed.routing_number"), "text", { mono: true }),
    F("bank.iban", t("typed.iban"), "secret", { mono: true }),
    F("bank.bic", t("typed.bic"), "text", { mono: true }),
    F("bank.branch", t("typed.branch")),
    F("bank.pin", t("card.pin"), "secret", { mono: true, pin: 4 }),
  ],
  passport: idDocument("passport", t("typed.passport_number")),
  driver_licence: [
    ...idDocument("driver_licence", t("typed.licence_number")).slice(0, 2),
    F("driver_licence.licence_class", t("typed.licence_class")),
    F("driver_licence.region", t("typed.region")),
    ...idDocument("driver_licence", "").slice(2),
  ],
  wifi: [
    F("wifi.ssid", t("typed.ssid")),
    F("password", t("field.password"), "secret", { mono: true }),
    F("wifi.security", t("typed.security"), "select", { options: WIFI_SECURITY }),
    F("wifi.hidden", t("typed.hidden_network"), "check"),
  ],
  software_licence: [
    F("licence.product", t("typed.product")),
    F("licence.version", t("typed.version")),
    F("licence.license_key", t("typed.license_key"), "secret", { mono: true }),
    F("licence.licensed_to", t("typed.licensed_to")),
    F("username", t("typed.registered_email"), "email"),
    F("licence.company", t("identity.company")),
    F("licence.order_number", t("typed.order_number"), "text", { mono: true }),
    F("licence.purchase_date", t("typed.purchase_date"), "date"),
    F("licence.expires", t("typed.expires_on"), "date"),
    F("url", t("typed.download_page"), "url"),
  ],
  crypto_wallet: [
    F("wallet.wallet_type", t("typed.wallet_type"), "select", { options: WALLET_TYPES }),
    F("wallet.network", t("typed.network")),
    F("wallet.address", t("typed.address"), "text", { mono: true }),
    F("wallet.recovery_phrase", t("typed.recovery_phrase"), "secret_area", { mono: true }),
    F("password", t("typed.wallet_password"), "secret", { mono: true }),
    F("wallet.derivation_path", t("typed.derivation_path"), "text", { mono: true }),
  ],
};

/** Fields the detail view shows but the editor doesn't (filled by the app: an SSH key's type and fingerprint). */
const READ_ONLY = {
  ssh_key: [
    F("ssh_key.key_type", t("typed.key_type")),
    F("ssh_key.fingerprint", t("typed.fingerprint"), "text", { mono: true }),
  ],
};

/** Whether Passyble's SSH agent can sign with an SSH key of `keyType` (pass-core `ssh_can_sign`). */
export const sshCanSign = (keyType) => keyType === "ed25519" || keyType === "ecdsa-p256";

/** The usual file name of an exported private key of `keyType`: `id_ed25519`, `id_ecdsa`, `id_rsa`. */
export function sshFileName(keyType) {
  const type = String(keyType || "");
  if (type.startsWith("ecdsa")) return "id_ecdsa";
  if (type.startsWith("rsa")) return "id_rsa";
  return "id_ed25519";
}

/** A new item's starting values: a Wi-Fi network is WPA2 unless the user picks another. */
const DEFAULTS = { wifi: { "wifi.security": "wpa2" } };

export const typedForm = (kind) => FORMS[kind] || [];

/** The value at `key` of `item` (see the file's comment), as text ("" when unset); a check field's as a boolean. */
export function fieldValue(item, key) {
  if (!item) return "";
  if (key === "username" || key === "password") return item[key] || "";
  if (key === "url") return (item.urls || [])[0] || "";
  const [nested, field] = key.split(".");
  const obj = item[nested];
  const value = obj && typeof obj === "object" ? obj[field] : undefined;
  if (typeof value === "boolean") return value;
  return value === undefined || value === null ? "" : String(value);
}

/** The values the editor starts with for `item` of `kind`: `{ key: value }` for every field of its form. */
export function formValues(item, kind) {
  const out = {};
  const fresh = !item || !item.id;
  for (const f of typedForm(kind)) {
    const value = fieldValue(item, f.key);
    out[f.key] = f.type === "check" ? value === true : value;
    if (fresh && !out[f.key] && DEFAULTS[kind] && DEFAULTS[kind][f.key] !== undefined) out[f.key] = DEFAULTS[kind][f.key];
  }
  return out;
}

/**
 * The options of a select field, keeping a value another app stored that isn't one of them (shown
 * as stored, so saving doesn't change it).
 */
export function selectOptions(field, value) {
  const options = field.options || [];
  if (value && !options.some(([v]) => v === value)) return [...options, [value, value]];
  return options;
}

/**
 * What a save sends for a typed item: the item's own `username`, `password` and `urls` where the
 * form has them, and the kind's object, starting from the one the editor got (so fields the form
 * doesn't show, such as an SSH key's fingerprint or a newer app's keys, go back unchanged).
 */
export function typedSave(item, kind, values) {
  const nested = NESTED_KEY[kind];
  if (!nested) return {};
  const obj = { ...((item && item[nested]) || {}) };
  const out = { [nested]: obj };
  for (const f of typedForm(kind)) {
    const value = values[f.key];
    if (f.key === "username" || f.key === "password") {
      out[f.key] = String(value ?? "");
    } else if (f.key === "url") {
      const rest = ((item && item.urls) || []).slice(1);
      const first = String(value ?? "").trim();
      out.urls = first ? [first, ...rest] : rest;
    } else {
      const field = f.key.slice(nested.length + 1);
      obj[field] = f.type === "check" ? !!value : String(value ?? "");
    }
  }
  return out;
}

/** Whether a typed item can be saved without a title: its name comes from a field (`TITLE_FROM`) that has a value. */
export function titleFromFields(kind, values) {
  const key = TITLE_FROM[kind];
  return !!(key && String(values[key] ?? "").trim());
}

/** The mask of a bank account number: `•••• 1234` with its last four characters, else dots. */
export const accountMask = (last4) => (last4 ? `•••• ${last4}` : "••••••••");

const MASKS = { "bank.account_number": null, "bank.iban": "•••• •••• •••• ••••", "bank.pin": "••••", "ssh_key.private_key": "••••••••••••", "licence.license_key": "•••••-•••••-•••••", "wallet.recovery_phrase": "•••• •••• •••• ••••" };

/**
 * The detail view's rows of a typed item: `{ key, label, type, mono, value?, secret, mask? }` for
 * each field with a value, in the form's order, the read-only ones after the public key. A secret
 * (`item.secrets` names those set; `password` when `has_password`) has no `value` but a `mask`;
 * its value is fetched when shown. Locked (the soft-lock list): none.
 */
export function detailRows(item) {
  if (!item || !isTypedKind(item.kind) || item.locked) return [];
  const secrets = new Set(item.secrets || []);
  const rows = [];
  const add = (f) => {
    if (f.key === "password") {
      if (item.has_password || item.password) rows.push({ ...f, secret: true, mask: "••••••••" });
      return;
    }
    if (f.type === "secret" || f.type === "secret_area") {
      if (!secrets.has(f.key)) return;
      const mask = f.key === "bank.account_number" ? accountMask(item.bank_last4) : MASKS[f.key] || "••••••••";
      rows.push({ ...f, secret: true, mask });
      return;
    }
    const value = fieldValue(item, f.key);
    if (f.key === "ssh_key.agent") {
      // The agent switch: on, or a key the agent can't sign with.
      const keyType = fieldValue(item, "ssh_key.key_type");
      if (keyType && !sshCanSign(keyType)) rows.push({ ...f, secret: false, value: t("typed.ssh_agent_cannot") });
      else if (value === true) rows.push({ ...f, secret: false, value: t("typed.yes") });
      return;
    }
    if (f.type === "check") {
      if (value === true) rows.push({ ...f, secret: false, value: t("typed.yes") });
      return;
    }
    if (!value) return;
    const shown = f.type === "select" ? (selectOptions(f, value).find(([v]) => v === value) || [value, value])[1] : value;
    rows.push({ ...f, secret: false, value: shown });
  };
  for (const f of typedForm(item.kind)) {
    add(f);
    if (f.key === "ssh_key.public_key") for (const r of READ_ONLY.ssh_key) add(r);
  }
  return rows;
}

/** A list row's second line for a typed kind: its public line, else the kind's name; null for other kinds. */
export function typedSubtitle(item) {
  if (!isTypedKind(item.kind)) return null;
  return item.detail || kindLabel(item.kind);
}

/** Whether an expiry date (`YYYY-MM-DD`) has passed on `now`. */
export function dateExpired(date, now = new Date()) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(date || ""));
  if (!m) return false;
  const end = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 23, 59, 59);
  return end < now;
}

/** The SVG path of a QR code (`rows` of "1"/"0" from `wifi_qr` or `totp_qr`), one unit per module, offset by the quiet zone. */
export function qrPath(rows, quiet = 4) {
  const parts = [];
  (rows || []).forEach((row, y) => {
    let x = 0;
    while (x < row.length) {
      if (row[x] !== "1") {
        x += 1;
        continue;
      }
      let end = x;
      while (end < row.length && row[end] === "1") end += 1;
      parts.push(`M${x + quiet} ${y + quiet}h${end - x}v1h${x - end}z`);
      x = end;
    }
  });
  return parts.join("");
}
