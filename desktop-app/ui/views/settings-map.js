// The map of Settings: its sections, every row with its one home, and the search over them. No DOM, no Tauri
// (test/settings-map.test.mjs checks it against settings.js and against the rows there were before).
//
// A row's `id` is its `data-row` on the page, what a link names (`showSettings({ section, row })`) and what the search
// opens. `words`: the everyday words people look for, in their language ("fingerprint", "lost phone"). The search
// reads titles, captions and help texts off the page itself, so it only finds what this PC, this vault and its rules show.

/** Sections in the order of the sidebar: `[key, name, line under the title]`. `teams` is a page of its own (teams.js). */
export const SECTIONS = [
  ["account", "settings.account", "settings.account_sub"],
  ["vaults", "settings.vaults", "settings.vaults_sub"],
  ["security", "settings.security", "settings.security_sub"],
  ["filling", "settings.filling", "settings.filling_sub"],
  ["app", "settings.app", "settings.app_sub"],
  ["teams", "teams.title", null],
  // Its name is a product's: the same in every language.
  ["server", "Passyble Server", null],
  ["developers", "settings.developers", "settings.developers_sub"],
  ["help", "help.title", "settings.help_sub"],
];

/** Every row: `[id, section, title, everyday words]`. A title without a dot is a name, not a key. */
export const ROWS = [
  ["account", "account", "account.title", "settings.words.account"],
  ["reset", "account", "account_reset.row", "settings.words.password"],
  ["key_changed", "account", "account_keys.fingerprint", null],
  ["locked_keys", "account", "account_reset.locked_title", null],
  ["passyble_password", "account", "account_keys.title", "settings.words.password"],
  ["kit", "account", "account_keys.kit_title", "settings.words.kit"],
  ["recovery_code", "account", "account_keys.recovery_code", "settings.words.recovery"],
  ["devices", "account", "devices.title", "settings.words.devices"],
  ["key_fingerprint", "account", "account_keys.fingerprint", null],

  ["vault_name", "vaults", "settings.name", "settings.words.vault_name"],
  ["vault_file", "vaults", "settings.file", "settings.words.vault_file"],
  ["vault_password", "vaults", "settings.vault_password", "settings.words.password"],
  ["vault_recovery", "vaults", "recovery.title", "settings.words.recovery"],
  ["sync_missing", "vaults", "settings.sync", "settings.words.sync"],
  ["drive_backup", "vaults", "onboarding.google_backup", "settings.words.sync"],
  ["server_sync", "vaults", "Passyble Server", "settings.words.sync"],
  ["webdav", "vaults", "WebDAV", "settings.words.webdav"],
  ["sync_status", "vaults", "settings.sync", "settings.words.sync"],
  ["files_waiting", "vaults", "settings.sync", null],
  ["stop_backup", "vaults", "settings.turn_off_backup", "settings.words.stop_backup"],
  ["drive_old_versions", "vaults", "settings.google_old_versions", null],
  ["drive_remove", "vaults", "settings.google_remove", "settings.words.drive_remove"],
  ["import", "vaults", "settings.import", "settings.words.import"],
  ["export", "vaults", "settings.export", "settings.words.export"],
  ["switch_vault", "vaults", "settings.switch_vault", "settings.words.switch_vault"],
  ["remove_here", "vaults", "vaults.remove_here", "settings.words.remove_vault"],
  ["delete_vault", "vaults", "vaults.delete_account", "settings.words.remove_vault"],

  ["hello", "security", "settings.windows_hello", "settings.words.hello"],
  ["device_key", "security", "account_keys.on_this_pc", "settings.words.device_key"],
  ["ask_master", "security", "settings.ask_master", "settings.words.device_key"],
  ["auto_lock", "security", "settings.auto_lock", "settings.words.lock"],
  ["keep_list", "security", "settings.keep_list", "settings.words.keep_list"],
  ["confirm_each_fill", "security", "settings.confirm_each_fill", "settings.words.confirm_fill"],
  ["after_confirming", "security", "settings.after_confirming", null],
  ["breach_watch", "security", "breach_watch.switch", "settings.words.breach"],

  ["extension", "filling", "settings.extension", "settings.words.extension"],
  ["windows_passkeys", "filling", "settings.windows_passkeys", "settings.words.passkeys"],
  ["passkeys_next", "filling", "settings.pp_switch_on", null],
  ["auto_type", "filling", "shortcuts.auto_type", "settings.words.auto_type"],
  ["aliases", "filling", "settings.generator", "settings.words.aliases"],
  ["otpauth", "filling", "settings.otpauth_title", "settings.words.otpauth"],

  ["language", "app", "settings.language", "settings.words.language"],
  ["notifications", "app", "settings.notifications", "settings.words.notifications"],
  ["site_icons", "app", "settings.site_icons", "settings.words.site_icons"],
  ["start_with_windows", "app", "settings.start_with_windows", "settings.words.startup"],
  ["start_in_tray", "app", "settings.start_in_tray", "settings.words.startup"],
  ["quick_access", "app", "shortcuts.quick_access", "settings.words.shortcut"],
  ["scan_qr", "app", "shortcuts.scan_qr", "settings.words.shortcut"],
  ["show_app", "app", "shortcuts.show_app", "settings.words.shortcut"],
  ["lock", "app", "shortcuts.lock", "settings.words.shortcut"],
  ["sync_now", "app", "shortcuts.sync_now", "settings.words.shortcut"],
  ["generate_password", "app", "shortcuts.generate_password", "settings.words.shortcut"],
  ["new_note", "app", "shortcuts.new_note", "settings.words.shortcut"],

  ["teams", "teams", "teams.title", "settings.words.teams"],

  ["server_devices", "server", "settings.devices", "settings.words.devices"],
  ["server_two_factor", "server", "twofactor.title", "settings.words.two_factor"],
  ["server_recovery_codes", "server", "twofactor.recovery_codes", null],
  ["server_activity", "server", "twofactor.activity", null],

  ["ssh", "developers", "developer.ssh_agent", "settings.words.ssh"],
  ["cli", "developers", "developer.cli", "settings.words.cli"],
  ["ai", "developers", "aitools.title", "settings.words.ai"],
  ["extension_ids", "developers", "settings.developer", null],

  ["setup", "help", "setup.title", "settings.words.setup"],
  ["checklist", "help", "help.checklist", "settings.words.setup"],
  ["guide_fill", "help", "help.fill_title", null],
  ["guide_autotype", "help", "help.autotype_title", null],
  ["guide_totp", "help", "help.totp_title", "settings.words.otpauth"],
  ["guide_passkeys", "help", "help.passkeys_title", null],
  ["guide_sync", "help", "help.sync_title", "settings.words.sync"],
  ["guide_import", "help", "help.import_title", null],
  ["guide_recovery", "help", "help.recovery_title", "settings.words.recovery"],
  ["guide_keys", "help", "help.keys_title", "settings.words.shortcut"],
  ["support", "help", "support.title", "settings.words.support"],
  ["downloads", "help", "help.downloads", "settings.words.downloads"],
  ["version", "help", "settings.about", "settings.words.version"],
  ["auto_update", "help", "settings.auto_update", "settings.words.version"],
  ["log_file", "help", "settings.log_file", "settings.words.log"],
  ["device_id", "help", "settings.device_id", null],
];

const BY_ID = new Map(ROWS.map((r) => [r[0], r]));

/** The section row `id` is in, or null. */
export const sectionOfRow = (id) => (BY_ID.has(id) ? BY_ID.get(id)[1] : null);

/** The i18n key of a row's everyday words, or null. */
export const wordsOfRow = (id) => (BY_ID.has(id) ? BY_ID.get(id)[3] : null);

/** Text as it is compared: small letters, no accents, one kind of space. */
export function plain(text) {
  return String(text || "").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/ß/g, "ss").replace(/[\s\u00a0]+/g, " ").trim();
}

// Scripts that don't put spaces between words: a word may stand anywhere in the text.
const UNSPACED = /[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]/;

/** `word` in `text`: anywhere, or with `start` only where a word begins ("pin" isn't in "typing"). */
function has(text, word, start) {
  if (!start || UNSPACED.test(word)) return text.includes(word);
  for (let at = text.indexOf(word); at >= 0; at = text.indexOf(word, at + 1)) {
    if (at === 0 || !/[\p{L}\p{N}\p{M}]/u.test(text[at - 1])) return true;
  }
  return false;
}

/**
 * The entries `query` means, best first: it is the title or one of the everyday words, else every word of it is in the
 * title, in the title and the everyday words, in those and the caption, or also in the help text. `entries`:
 * `[{ id, section, title, words, value, help }]`, `words` with commas between them.
 */
export function searchSettings(entries, query) {
  const asked = plain(query);
  const words = asked.split(" ").filter(Boolean);
  if (!words.length) return [];
  const hits = [];
  entries.forEach((entry, order) => {
    const title = plain(entry.title);
    const everyday = plain(entry.words);
    const value = plain(entry.value);
    const help = plain(entry.help);
    // Compound words ("Autosperre") count in the short texts; long ones match from the start of a word.
    const inTitle = (w) => has(title, w, w.length < 3);
    const inWords = (w) => has(everyday, w, w.length < 3);
    const tests = [
      () => title === asked || everyday.split(/\s*,\s*/).includes(asked),
      () => words.every((w) => has(title, w, true)),
      () => words.every(inTitle),
      () => words.every((w) => inTitle(w) || has(everyday, w, true)),
      () => words.every((w) => inTitle(w) || inWords(w)),
      () => words.every((w) => inTitle(w) || inWords(w) || has(value, w, true)),
      () => words.every((w) => inTitle(w) || inWords(w) || has(value, w, true) || has(help, w, true)),
    ];
    const rank = tests.findIndex((test) => test());
    if (rank >= 0) hits.push({ entry, rank, order });
  });
  return hits.sort((a, b) => a.rank - b.rank || a.order - b.order).map((x) => x.entry);
}
