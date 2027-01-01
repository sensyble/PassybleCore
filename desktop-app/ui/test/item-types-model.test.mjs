// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// The typed kinds (SSH key, API credential, bank account, passport, driver's license, Wi-Fi
// network, software license, crypto wallet): forms, saves, detail rows, filters and the QR drawing.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  accountMask,
  CLASSIC_KINDS,
  dateExpired,
  detailRows,
  fieldValue,
  formValues,
  isTypedKind,
  KIND_ICONS,
  kindLabel,
  matchesKindFilter,
  NESTED_KEY,
  qrPath,
  selectOptions,
  sshCanSign,
  sshFileName,
  titleFromFields,
  TYPED_KINDS,
  typedForm,
  typedHeading,
  typedSave,
  typedSubtitle,
  typeFilterLabel,
  typeFilters,
} from "../views/item-types-model.js";
import { matchesFilter, rowSubtitle } from "../views/items-model.js";
import { ICONS } from "../icons.js";

const FIELDS_RS = readFileSync(fileURLToPath(new URL("../../../core/src/fields.rs", import.meta.url)), "utf8");

test("every kind has a label, an icon and a heading", () => {
  assert.equal(TYPED_KINDS.length, 8);
  for (const kind of [...CLASSIC_KINDS, ...TYPED_KINDS]) {
    assert.ok(kindLabel(kind), kind);
    assert.ok(ICONS[KIND_ICONS[kind]], `${kind}: icon ${KIND_ICONS[kind]}`);
  }
  for (const kind of TYPED_KINDS) {
    assert.ok(isTypedKind(kind));
    assert.ok(typedForm(kind).length > 0, kind);
    assert.ok(typedHeading(kind, false) && typedHeading(kind, true), kind);
    assert.notEqual(typedHeading(kind, false), typedHeading(kind, true));
  }
  assert.equal(kindLabel("wifi"), "Wi-Fi network");
  assert.equal(typedHeading("bank_account", false), "New bank account");
  assert.equal(typedHeading("login", false), null);
  assert.ok(!isTypedKind("card"));
});

test("form fields are the names pass-core gives them", () => {
  for (const kind of TYPED_KINDS) {
    const nested = NESTED_KEY[kind];
    for (const f of typedForm(kind)) {
      if (["username", "password", "url"].includes(f.key)) continue;
      const [prefix, field] = f.key.split(".");
      assert.equal(prefix, nested, f.key);
      // Named directly, or as an identity document's field under its prefix.
      const named = FIELDS_RS.includes(`"${f.key}"`) || FIELDS_RS.includes(`("${field}",`);
      assert.ok(named, `${f.key} is not in core/src/fields.rs`);
    }
  }
});

test("a new Wi-Fi network starts as WPA2; an existing item keeps what it has", () => {
  assert.equal(formValues(null, "wifi")["wifi.security"], "wpa2");
  assert.equal(formValues({ id: "", kind: "wifi" }, "wifi")["wifi.hidden"], false);
  const stored = { id: "x", kind: "wifi", password: "pw", wifi: { ssid: "Home", security: "", hidden: true } };
  const values = formValues(stored, "wifi");
  assert.equal(values["wifi.security"], "");
  assert.equal(values["wifi.ssid"], "Home");
  assert.equal(values["wifi.hidden"], true);
  assert.equal(values.password, "pw");
  assert.equal(fieldValue({ urls: ["https://a.example", "https://b.example"] }, "url"), "https://a.example");
  assert.equal(fieldValue({ driver_licence: { number: "D-1" } }, "driver_licence.number"), "D-1");
  assert.equal(fieldValue(null, "wifi.ssid"), "");
});

test("a save sends the kind's whole object back, form fields changed", () => {
  const stored = {
    id: "x",
    kind: "ssh_key",
    ssh_key: { private_key: "PRIVATE", public_key: "ssh-ed25519 AAAA", fingerprint: "SHA256:abc", key_type: "ed25519", agent: true, from_a_newer_app: 1 },
  };
  const values = formValues(stored, "ssh_key");
  values["ssh_key.comment"] = "laptop";
  const sent = typedSave(stored, "ssh_key", values);
  assert.deepEqual(sent, {
    ssh_key: { private_key: "PRIVATE", public_key: "ssh-ed25519 AAAA", fingerprint: "SHA256:abc", key_type: "ed25519", agent: true, from_a_newer_app: 1, comment: "laptop" },
  });
  assert.equal(stored.ssh_key.comment, undefined, "the editor's copy isn't changed");

  // The item's own fields: the first website replaced, the others kept.
  const api = { id: "y", kind: "api_credential", urls: ["https://old.example", "https://docs.example"], api: { credential_type: "bearer" } };
  const v = formValues(api, "api_credential");
  v.username = "key-1";
  v.password = "secret";
  v.url = " https://api.example ";
  const out = typedSave(api, "api_credential", v);
  assert.equal(out.username, "key-1");
  assert.equal(out.password, "secret");
  assert.deepEqual(out.urls, ["https://api.example", "https://docs.example"]);
  assert.equal(out.api.credential_type, "bearer");
  v.url = "";
  assert.deepEqual(typedSave(api, "api_credential", v).urls, ["https://docs.example"]);

  // A new item, a check field.
  const wifi = formValues(null, "wifi");
  wifi["wifi.ssid"] = "Cafe";
  wifi["wifi.hidden"] = true;
  assert.deepEqual(typedSave(null, "wifi", wifi), { wifi: { ssid: "Cafe", security: "wpa2", hidden: true }, password: "" });
  assert.deepEqual(typedSave(null, "login", {}), {});
});

test("a title comes from a field where the kind has one", () => {
  assert.ok(titleFromFields("wifi", { "wifi.ssid": "Home" }));
  assert.ok(!titleFromFields("wifi", { "wifi.ssid": "  " }));
  assert.ok(titleFromFields("bank_account", { "bank.bank_name": "Demo Bank" }));
  assert.ok(titleFromFields("passport", { "passport.full_name": "Alex Demo" }));
  assert.ok(!titleFromFields("crypto_wallet", { "wallet.network": "bitcoin" }), "a wallet needs a title");
  assert.ok(!titleFromFields("api_credential", { username: "id" }));
});

test("select fields keep a value another app stored", () => {
  const field = typedForm("bank_account").find((f) => f.key === "bank.account_type");
  assert.deepEqual(selectOptions(field, "checking"), field.options);
  const kept = selectOptions(field, "Joint account");
  assert.deepEqual(kept[kept.length - 1], ["Joint account", "Joint account"]);
  assert.deepEqual(selectOptions(field, ""), field.options);
});

test("detail rows: secrets masked, the rest shown, in the form's order", () => {
  const bank = {
    id: "b",
    kind: "bank_account",
    bank: { bank_name: "Demo Bank", account_type: "savings", account_number: "", iban: "", pin: "", bic: "DEUTDEFF" },
    secrets: ["bank.account_number", "bank.iban"],
    bank_last4: "4321",
  };
  const rows = detailRows(bank);
  assert.deepEqual(rows.map((r) => r.key), ["bank.bank_name", "bank.account_type", "bank.account_number", "bank.iban", "bank.bic"]);
  const number = rows.find((r) => r.key === "bank.account_number");
  assert.equal(number.secret, true);
  assert.equal(number.mask, "•••• 4321");
  assert.equal(number.value, undefined);
  assert.equal(rows.find((r) => r.key === "bank.account_type").value, "Savings");
  assert.equal(rows.find((r) => r.key === "bank.iban").mask, "•••• •••• •••• ••••");
  assert.equal(accountMask(""), "••••••••");

  const ssh = {
    id: "s",
    kind: "ssh_key",
    ssh_key: { public_key: "ssh-ed25519 AAAA", fingerprint: "SHA256:abc", key_type: "ed25519", comment: "laptop" },
    secrets: ["ssh_key.private_key"],
  };
  assert.deepEqual(detailRows(ssh).map((r) => r.key), ["ssh_key.private_key", "ssh_key.public_key", "ssh_key.key_type", "ssh_key.fingerprint", "ssh_key.comment"]);

  const wifi = { id: "w", kind: "wifi", password: "pw", has_password: true, wifi: { ssid: "Home", security: "wpa3", hidden: true } };
  const shown = detailRows(wifi);
  assert.deepEqual(shown.map((r) => r.key), ["wifi.ssid", "password", "wifi.security", "wifi.hidden"]);
  assert.equal(shown.find((r) => r.key === "password").secret, true);
  assert.equal(shown.find((r) => r.key === "password").value, undefined);
  assert.equal(shown.find((r) => r.key === "wifi.security").value, "WPA3");
  assert.equal(shown.find((r) => r.key === "wifi.hidden").value, "Yes");

  // Soft-locked or another kind: nothing.
  assert.deepEqual(detailRows({ ...wifi, locked: true }), []);
  assert.deepEqual(detailRows({ kind: "login" }), []);
});

test("list filters and subtitles of the typed kinds", () => {
  const items = [
    { kind: "login", username: "octo" },
    { kind: "wifi", detail: "Home" },
    { kind: "bank_account", detail: "" },
  ];
  assert.deepEqual(typeFilters(items).map(([key]) => key), ["kind:bank_account", "kind:wifi"]);
  assert.deepEqual(typeFilters(items, "kind:passport").map(([key]) => key), ["kind:bank_account", "kind:passport", "kind:wifi"]);
  assert.equal(typeFilterLabel("kind:wifi"), "Wi-Fi networks");
  assert.equal(typeFilterLabel("cards"), null);
  assert.equal(matchesKindFilter(items[1], "kind:wifi"), true);
  assert.equal(matchesKindFilter(items[0], "kind:wifi"), false);
  assert.equal(matchesKindFilter(items[0], "logins"), null);
  assert.equal(matchesFilter(items[1], "kind:wifi"), true);
  assert.equal(matchesFilter(items[2], "kind:wifi"), false);
  assert.equal(matchesFilter(items[1], "logins"), false);
  assert.equal(rowSubtitle(items[1]), "Home");
  assert.equal(rowSubtitle(items[2]), "Bank account");
  assert.equal(rowSubtitle(items[0]), "octo");
  assert.equal(typedSubtitle(items[0]), null);
});

test("expiry dates", () => {
  const now = new Date(2026, 11, 20);
  assert.ok(dateExpired("2026-12-19", now));
  assert.ok(!dateExpired("2026-12-20", now));
  assert.ok(!dateExpired("2031-01-01", now));
  assert.ok(!dateExpired("soon", now));
});

test("the QR code's path: one rectangle per run of dark modules, inside the quiet zone", () => {
  assert.equal(qrPath(["110", "001"], 4), "M4 4h2v1h-2zM6 5h1v1h-1z");
  assert.equal(qrPath(["0"], 4), "");
  assert.equal(qrPath(["1"], 0), "M0 0h1v1h-1z");
  assert.equal(qrPath(null), "");
  // A 2FA link's code is larger: every dark module is drawn, none outside.
  const rows = Array.from({ length: 41 }, (_, y) => Array.from({ length: 41 }, (_, x) => ((x * y + x) % 3 ? "0" : "1")).join(""));
  const drawn = Array.from({ length: 41 }, () => Array(41).fill("0"));
  for (const [, x, y, w] of qrPath(rows, 4).matchAll(/M(\d+) (\d+)h(\d+)v1h-\d+z/g)) for (let i = 0; i < Number(w); i++) drawn[y - 4][x - 4 + i] = "1";
  assert.deepEqual(drawn.map((r) => r.join("")), rows);
});

test("SSH keys: which ones the agent can use, and their file names", () => {
  assert.ok(sshCanSign("ed25519"));
  assert.ok(sshCanSign("ecdsa-p256"));
  for (const type of ["ecdsa-p384", "ecdsa-p521", "rsa-4096", ""]) assert.ok(!sshCanSign(type), type);
  assert.equal(sshFileName("ed25519"), "id_ed25519");
  assert.equal(sshFileName("ecdsa-p256"), "id_ecdsa");
  assert.equal(sshFileName("rsa-3072"), "id_rsa");
  const rsa = { id: "r", kind: "ssh_key", ssh_key: { key_type: "rsa-4096", agent: false }, secrets: ["ssh_key.private_key"] };
  assert.equal(detailRows(rsa).find((r) => r.key === "ssh_key.agent").value, "Can't be used with the SSH agent yet");
  const ed = { id: "e", kind: "ssh_key", ssh_key: { key_type: "ed25519", agent: true } };
  assert.equal(detailRows(ed).find((r) => r.key === "ssh_key.agent").value, "Yes");
  assert.equal(detailRows({ ...ed, ssh_key: { key_type: "ed25519" } }).find((r) => r.key === "ssh_key.agent"), undefined);
  assert.equal(typedForm("ssh_key").find((f) => f.key === "ssh_key.public_key").readonly, true);
});
