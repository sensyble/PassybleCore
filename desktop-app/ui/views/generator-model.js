// The pure part of the username / e-mail generator (views/generator.js) and of Settings →
// Username and e-mail generator (views/aliases.js), tested by test/generator-model.test.mjs.

import { t } from "../i18n.js";

/** The host of the first web address in the editor's URL list, "" if none (`windows:app.exe` and the like). */
export function siteOf(urls) {
  for (const line of String(urls || "").split(/\r?\n/)) {
    const u = line.trim();
    if (!u) continue;
    if (/^[a-z][a-z0-9+.-]*:/i.test(u) && !/^https?:/i.test(u)) continue;
    try {
      const host = new URL(/^https?:/i.test(u) ? u : `https://${u}`).hostname;
      if (host.includes(".")) return host;
    } catch {
    }
  }
  return "";
}

const GENERATED_FROM = {
  generator: t("rail.generator"),
  tray: t("generated.from_tray"),
  shortcut: t("generated.from_shortcut"),
  extension: t("generated.from_extension"),
};

/** Where a recently generated password was used. The site is what the browser reported, so the text says so. */
export const generatedFrom = (entry) => (entry.site ? t("generated.from_browser", { site: entry.site }) : GENERATED_FROM[entry.source] || "Passyble");

/** The command that copies what the generator shows. A password is also kept under "Recently generated", a PIN never. */
export const copyCommand = (options) => (options.pin ? "copy_secret" : "copy_generated");

/** The e-mail sources the generator offers, from `generator_settings`, the default first. */
export function emailSources(settings) {
  const sources = [];
  if (settings && settings.address) sources.push({ value: "plus", label: t("generator.email_plus") });
  if (settings && settings.domain) sources.push({ value: "catch_all", label: t("generator.email_catch_all") });
  const services = ((settings && settings.services) || []).filter((s) => s.configured);
  services.sort((a, b) => Number(b.default) - Number(a.default));
  for (const s of services) sources.push({ value: `alias:${s.id}`, label: t("generator.email_alias", { service: s.name }), service: s });
  return sources;
}

export function serviceState(service) {
  if (!service.configured) return t("settings.alias_not_set_up");
  return service.default ? t("settings.alias_default_value") : t("settings.alias_set_up_value");
}

export function generatorSummary(settings) {
  const def = ((settings && settings.services) || []).find((s) => s.configured && s.default);
  if (def) return def.name;
  if (settings && (settings.address || settings.domain)) return t("settings.generator_email_only");
  return t("settings.alias_not_set_up");
}

/** What the alias dialog sends: the token only when one was typed (`null` keeps the saved one), server and domain only where the service uses them. */
export function aliasConfig(service, { token = "", baseUrl = "", domain = "" } = {}) {
  return {
    service: service.id,
    token: token.trim() ? token.trim() : null,
    base_url: service.self_hostable ? baseUrl.trim() : "",
    domain: service.uses_domain ? domain.trim() : "",
  };
}

export const PIN_MIN = 4;
export const PIN_MAX = 12;
export const PIN_DEFAULT = 6;

/** A saved PIN length kept inside 4 to 12, 6 when it is not a number. */
export function pinLength(value) {
  const n = Math.round(Number(value));
  if (!Number.isFinite(n)) return PIN_DEFAULT;
  return Math.min(PIN_MAX, Math.max(PIN_MIN, n));
}
