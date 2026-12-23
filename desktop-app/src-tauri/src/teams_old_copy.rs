//! A shared vault of which only an older copy was offered (`share.members_rollback`, docs/ARCHITECTURE.md §15.4): what is
//! known about the copy, opening it to read, and, for somebody who manages the vault, making it the current one with a
//! new key. The core checks and decides everything ([`pass_core::Vault::old_copy_preview`]); the window shows it and asks.

use pass_agent::OldCopy;
use pass_core::{CanConfirm, MemberInfo, MemberPin};
use serde_json::{json, Value};
use tauri::AppHandle;

use crate::commands::{blocking, pass_err};
use crate::contact_pins::status_words;
use crate::teams;
use crate::teams_vaults::{after_sync, agent_of, shown_role};

type Res<T> = Result<T, String>;

/// The copy as the window shows it. `account`: this account. `manage`, `writable`: what the server takes from it.
fn preview_json(copy: &OldCopy, account: &str, manage: bool, writable: bool) -> Value {
    let p = &copy.preview;
    let can_confirm = if manage && writable { p.can_confirm } else { CanConfirm::No };
    json!({
        "signed_by": p.signed_by,
        "signer_fingerprint": p.signer_fingerprint,
        "signer_status": status_words(&p.signer_status).0,
        "lists_behind": p.lists_behind,
        "key_replaced_since": p.key_replaced_since,
        "accepted_before": p.accepted_before,
        "written_at": p.written_at,
        "role": p.role.as_str(),
        "can_confirm": can_confirm,
        "members": p.members.iter().map(|m| {
            let mut v = member_json(m, &p.pins, account);
            if m.account == account {
                v["shown_role"] = json!(shown_role(manage, writable, m.role).as_str());
            }
            v
        }).collect::<Vec<_>>(),
        "changes": p.changes.iter().map(teams::change_words).collect::<Vec<_>>(),
        "people": teams::accounts_in(&p.changes),
        "confirm": p.confirm,
        "own_file": copy.own_file,
    })
}

fn member_json(m: &MemberInfo, pins: &[MemberPin], account: &str) -> Value {
    let pin = pins.iter().find(|p| p.account == m.account).map(|p| status_words(&p.status).0);
    json!({
        "account": m.account,
        "role": m.role.as_str(),
        "you": m.account == account,
        "pin": pin,
        "waiting": m.waiting,
        "unsigned_key": m.unsigned_key,
        "unusable_key": m.unusable_key,
    })
}

#[tauri::command]
pub async fn shared_old_copy(app: AppHandle, key: String) -> Res<Value> {
    blocking(move || {
        let agent = agent_of(&app)?;
        let copy = agent.old_copy(&key).map_err(|e| {
            // It opens as usual by now: the page shows that.
            teams::emit_changed(&app);
            pass_err(e)
        })?;
        let config = agent.linked_configs().into_iter().find(|c| c.key == key);
        let (account, manage, writable) = config.map(|c| (c.account, c.manage, c.writable)).unwrap_or_default();
        Ok(preview_json(&copy, &account, manage, writable))
    })
    .await
}

#[tauri::command]
pub async fn shared_old_copy_open(app: AppHandle, key: String) -> Res<Value> {
    blocking(move || {
        agent_of(&app)?.open_old_copy(&key).map_err(pass_err)?;
        teams::emit_changed(&app);
        Ok(json!({}))
    })
    .await
}

/// `confirm`: what [`shared_old_copy`] gave with the list the person decided about. `remove`: who loses access.
#[tauri::command]
pub async fn shared_old_copy_confirm(
    app: AppHandle,
    key: String,
    confirm: String,
    items_may_be_changed: bool,
    remove: Vec<String>,
) -> Res<Value> {
    blocking(move || {
        let agent = agent_of(&app)?;
        let done = agent.confirm_old_copy(&key, &confirm, items_may_be_changed, remove, |config, vault| {
            crate::teams_pq::directory(&app, config, vault)
        });
        // Also after an error: if only the upload failed, the vault has its new list.
        after_sync(&app, &agent);
        done.map_err(pass_err)?;
        Ok(json!({}))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use pass_core::{MemberChange, MemberRole, OldCopyPreview, PinStatus};

    fn copy() -> OldCopy {
        let member = |account: &str, role| MemberInfo {
            account: account.into(),
            role,
            group: None,
            fingerprint: "7K3QD".into(),
            added_by: "acc_max".into(),
            added_at: 0,
            waiting: false,
            unsigned_key: false,
            unusable_key: false,
        };
        OldCopy {
            preview: OldCopyPreview {
                signed_by: "acc_ben".into(),
                signer_fingerprint: Some("7K3QD".into()),
                signer_status: PinStatus::Changed { pinned_fingerprint: "M2XPA".into() },
                epoch: 3,
                key_epoch: 1,
                quantum_resistant: false,
                remembered_epoch: 5,
                remembered_key_epoch: 2,
                remembered_quantum_resistant: false,
                accepted_before: true,
                lists_behind: Some(2),
                key_replaced_since: true,
                written_at: 1_764_752_400_000,
                role: MemberRole::Manage,
                can_confirm: CanConfirm::Unknown,
                members: vec![member("acc_max", MemberRole::Manage), member("acc_ben", MemberRole::Edit)],
                pins: vec![MemberPin { account: "acc_ben".into(), status: PinStatus::Pinned }],
                changes: vec![MemberChange::Remove { account: "acc_dan".into() }],
                confirm: "stands-for-this-list".into(),
            },
            own_file: false,
        }
    }

    #[test]
    fn the_window_gets_every_fact_the_person_decides_on() {
        let j = preview_json(&copy(), "acc_max", true, true);
        assert_eq!(j["signer_status"], "changed");
        assert_eq!(j["can_confirm"], "unknown");
        assert_eq!(j["key_replaced_since"], true);
        assert_eq!(j["own_file"], false);
        assert_eq!(j["confirm"], "stands-for-this-list");
        assert_eq!(j["people"], json!(["acc_dan"]));
        assert!(j["changes"][0].as_str().unwrap().contains("acc_dan"));
        assert_eq!(j["members"][0]["you"], true);
        assert_eq!(j["members"][0]["pin"], Value::Null);
        assert_eq!(j["members"][1]["you"], false);
        assert_eq!(j["members"][1]["pin"], "pinned");
        assert_eq!(j["members"][1]["role"], "edit");
    }

    #[test]
    fn no_new_key_is_offered_where_the_server_would_refuse_it() {
        assert_eq!(preview_json(&copy(), "acc_max", false, true)["can_confirm"], "no");
        let mut sure = copy();
        sure.preview.can_confirm = CanConfirm::Yes;
        assert_eq!(preview_json(&sure, "acc_max", true, true)["can_confirm"], "yes");
        assert_eq!(preview_json(&sure, "acc_max", false, true)["can_confirm"], "no");
        assert_eq!(preview_json(&sure, "acc_max", true, false)["can_confirm"], "no");
    }

    #[test]
    fn the_own_row_shows_what_the_account_can_still_do() {
        let j = preview_json(&copy(), "acc_max", false, true);
        assert_eq!(j["members"][0]["role"], "manage");
        assert_eq!(j["members"][0]["shown_role"], "edit");
        assert_eq!(preview_json(&copy(), "acc_max", false, false)["members"][0]["shown_role"], "view");
        assert_eq!(preview_json(&copy(), "acc_max", true, true)["members"][0]["shown_role"], "manage");
        assert!(j["members"][1].get("shown_role").is_none());
    }
}
