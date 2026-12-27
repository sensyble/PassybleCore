// Whose side an error is on (Features/design-review/ERRORS.md), told by the text's key, never by its words. Rust and
// the windows fill the same catalogs, so a message is recognised in any language, also inside another one
// ("Couldn't sync Personal: ..."). A text that isn't listed is the person's own to fix, or a security warning: red,
// and nothing to report.
//
//   us      a fault in Passyble or its services: red, with "Report this problem"
//   other   Google, a server somebody else runs, the system: neutral
//   nobody  offline, changed elsewhere, not yet: neutral
//   quiet   nothing to do here: neutral and short
//
// `core:` keys are pass-core's texts (Core/core/locales), which `i18n_state` sends for CORE_SHOWN of
// src-tauri/src/i18n.rs; the tests hold the two lists together.

import { activeCatalog, t, templatesOf } from "./i18n.js";

const errors = (names) => names.trim().split(/\s+/).map((n) => (n.includes(".") ? n : `errors.${n}`));

export const SIDES = Object.freeze({
  us: errors(`generic our_service_problem our_service_refused teams_unexpected_answer google_api_disabled
    google_client_rejected update_no_info update_failed pp_manifest_mismatch pp_files_missing pp_no_folder pp_start_failed
    extension_files_missing native_register_failed shortcut_unknown ipc settings.helper_missing_info
    core:account_key.invalid_salt core:pinning.tls_setup`),
  other: errors(`server_problem_host server_busy_host server_refused_host server_answer_host name_problem name_busy
    webdav_refused google_busy google_refused google_failed google_http google_no_access google_no_refresh google_revoke
    google_no_account google_store google_store_read google_cant_start account_cant_start account_not_stored
    server_too_old no_server_vault unexpected_server_address teams_server_no_create update_no_info_host
    hello_failed hello_no_dialog hello_damaged hello_other_vault hello_invalidated hello_key_gone hello_key_stale
    hello_seal_failed hello_keys_unavailable hello_not_set_up hello_not_set_up_short tpm_locked warnings.hello_setup_failed
    pp_register_failed pp_unregister_failed pp_sync_failed pp_package_check_failed autostart_on_failed autostart_off_failed
    copy_failed screen_capture_failed browser_open open_folder_failed otpauth_handler_failed hotkey_register
    webdav_password_not_stored
    core:alias.server_error core:alias.unexpected_answer core:alias.rate_limited core:net.server_error core:net.busy
    core:net.refused core:net.unexpected_answer core:net.too_large core:gdrive.server_error core:gdrive.unexpected_answer
    core:gdrive.no_upload_session core:server.invalid_vault_path core:server.invalid_salt core:server.cant_send_email
    core:server.no_devices_api core:server.no_security_events core:webdav.unexpected_304 core:webdav.no_etag`),
  nobody: errors(`offline cant_reach_host cant_reach_server cant_reach_ours cant_reach_name update_unreachable
    server_problem our_service_busy vault_locked unlock_first unlock_to_sync still_locked teams_unlock_first
    item_not_found item_changed item_partial fields_changed websites_changed history_changed
    signed_out device_signed_out token_missing password_changed_elsewhere sign_in_expired sign_in_session_expired
    google_sign_in_again google_removed_elsewhere google_too_long google_code_expired google_sign_in_first
    account_code_expired account_vault_approval account_vault_no_cloud account_vault_signed_out
    teams_sign_in_again teams_sign_in_first teams_reauth_required teams_access_changed teams_new_key_not_there
    teams_vault_gone teams_vault_not_open teams_subscription_inactive admin_recovery_waiting emergency_not_released
    handover_gone handover_not_now handover_busy handover_owner_no_keys handover_leave_nothing_changed handover_leave_unknown
    vault_file_unavailable vault_file_busy vault_not_read vault_not_listed file_not_read breach_check_failed
    different_vault_open no_vault_open no_sync_build no_webdav_build no_gdrive_build no_network_build google_not_set_up
    updates_off update_no_target pp_unsupported pp_unsupported_short pp_removal_pending pp_no_identity pp_windows_only
    pp_needs_dev_mode screen_scan_unsupported native_windows_only autostart_windows_only
    account_keys.changed_meanwhile account_keys.new_device_expired account_keys.request_gone account_keys.try_again
    account_keys.locked_gone account_keys.reset_not_due account_keys.off
    core:net.connection_lost core:pinning.cant_connect core:alias.cant_reach core:webdav.kept_changing
    core:gdrive.kept_changing core:gdrive.vault_gone core:gdrive.vault_removed core:vault.no_item
    core:vault.no_item_in_trash core:vault.unsupported_version core:server.no_such_device core:share.members_rollback
    core:share.no_upload core:share.handover_sync_first core:share.handover_stale core:share.takeover_changed
    core:share.old_copy_changed core:share.waiting_update core:share.pq_keys_missing core:server.members_manager_only
    core:server.subscription_inactive core:attachments.not_available`),
  quiet: errors(`nothing_to_copy no_totp_secret no_code_to_copy no_code_to_type no_window nothing_to_type_into
    too_late_undo too_late_undo_vault device_already_signed_out update_installing update_not_found breach_check_running
    sync_not_set_up no_release_notes no_codes_to_save quickaccess.no_username quickaccess.no_code quickaccess.no_password
    core:merge.already_undone core:share.takeover_not_needed core:share.old_copy_not_needed`),
});

/** What says that a person can't reach something: with the system offline, that is all there is to say. */
const UNREACHABLE = errors("cant_reach_host cant_reach_server cant_reach_ours cant_reach_name update_unreachable core:pinning.cant_connect");

/** Texts for a cancel the person made. They know: it is never told back to them. */
const CANCELS = errors("hello_cancelled hello_verification_cancelled google_cancelled");

const STOPS = /[.\u3002\u0964]$/;

/** A template as a pattern: `{name}` is anything, the core's `{action}: ` label and a final stop may be missing. */
function pattern(template) {
  const text = template.replace(/^\{action\}: /, "").replace(STOPS, "");
  return text.split(/\{[A-Za-z0-9_]+\}/).map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("[^]+?");
}

let known = null;

/** Every listed key with its side, the longest text first: a short one may stand inside a longer one. */
function patterns() {
  const catalog = activeCatalog();
  if (known && known.catalog === catalog) return known.list;
  const list = [];
  for (const [side, keys] of Object.entries(SIDES)) {
    for (const key of keys) for (const text of templatesOf(key)) list.push({ side, key, size: text.length, re: new RegExp(pattern(text), "i") });
  }
  list.sort((a, b) => b.size - a.size);
  known = { catalog, list };
  return list;
}

function find(message) {
  const text = String(message || "");
  return text ? patterns().find((p) => p.re.test(text)) || null : null;
}

/** `"us"`, `"other"`, `"nobody"`, `"quiet"`, or null: the person's own, or a warning. */
export function sideOf(message) {
  const found = find(message);
  return found ? found.side : null;
}

/** Whether the message looks like an error (red). */
export function isRed(message) {
  const side = sideOf(message);
  return side === null || side === "us";
}

/**
 * What a problem report may quote of `message`: the fixed text of a fault that is ours, never what was filled into it
 * or around it (a vault, a file, an address). Null for a mistake of the person and for somebody else's outage.
 */
export function reportable(message) {
  const found = find(message);
  if (!found || found.side !== "us") return null;
  return (templatesOf(found.key)[0] || "").replace(/^\{action\}: /, "").replace(/\{[A-Za-z0-9_]+\}/g, "...");
}

/** Whether `text` says that the person cancelled: the code of a sign-in, or Windows Hello's and Google's text. */
export function isCancelText(text) {
  const s = String(text || "").trim().replace(STOPS, "");
  return s === "cancelled" || CANCELS.some((key) => templatesOf(key).some((own) => own.replace(STOPS, "") === s));
}

/** The system says there is no network (no request is made to find out). */
const systemOffline = () => typeof navigator !== "undefined" && navigator.onLine === false;

/** `text` with "can't reach ..." replaced by "This PC is offline" while the system says so. A server on this PC needs no network. */
export function offlineWords(text, offline = systemOffline()) {
  const s = String(text || "");
  if (!offline || !s) return s;
  for (const key of UNREACHABLE) {
    for (const own of templatesOf(key)) {
      const found = new RegExp(pattern(own), "i").exec(s);
      if (found && !/\b(localhost|127\.\d+\.\d+\.\d+)\b|\[::1\]/.test(found[0])) {
        return s.slice(0, found.index) + t("errors.offline").replace(STOPS, "") + s.slice(found.index + found[0].length);
      }
    }
  }
  return s;
}
