use std::sync::Arc;

use super::*;
use crate::vault::KdfParams;

const DAY: i64 = 24 * 60 * 60 * 1000;
const T0: i64 = 1_800_000_000_000;

fn fast_kdf() -> KdfParams {
    KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
        ..Default::default()
    }
}

fn vault() -> Arc<Vault> {
    Vault::create_with_kdf("pw", "laptop", fast_kdf()).unwrap()
}

fn login(vault: &Vault, title: &str, password: &str) -> Item {
    vault
        .upsert(Item {
            title: title.into(),
            password: password.into(),
            ..Default::default()
        })
        .unwrap()
}

fn set_password(vault: &Vault, item: &Item, password: &str) -> Item {
    let mut item = vault.get(item.id.clone()).unwrap();
    item.password = password.into();
    vault.upsert(item).unwrap()
}

fn prefix(password: &str) -> String {
    crate::health::hibp_prefix(password.into()).prefix
}

/// A padded range answer in which `found` passwords (of this prefix) appear `count` times.
fn answer(found: &[(&str, u64)]) -> String {
    let mut lines: Vec<String> = (0..20)
        .map(|i| format!("{:035X}:0", i * 7919 + 1))
        .collect();
    for (password, count) in found {
        let suffix = crate::health::hibp_prefix(password.to_string()).suffix;
        lines.push(format!("{suffix}:{count}"));
    }
    lines.join("\r\n")
}

/// Answers every planned request at `now`, with `breached` passwords found 42 times.
fn run(vault: &Vault, now: i64, breached: &[&str]) -> u32 {
    let mut alerts = 0;
    for check in vault.breach_watch_plan(now, 100) {
        let found: Vec<(&str, u64)> = breached
            .iter()
            .filter(|p| prefix(p) == check.prefix)
            .map(|p| (*p, 42))
            .collect();
        alerts += vault
            .breach_watch_record(check.prefix, answer(&found), now)
            .unwrap();
    }
    alerts
}

fn planned_ids(vault: &Vault, now: i64) -> Vec<String> {
    let mut ids: Vec<String> = vault
        .breach_watch_plan(now, 100)
        .into_iter()
        .flat_map(|c| c.item_ids)
        .collect();
    ids.sort();
    ids
}

fn sorted(mut ids: Vec<String>) -> Vec<String> {
    ids.sort();
    ids
}

#[test]
fn setting_is_off_by_default_and_kept_on_this_device() {
    let v = vault();
    login(&v, "GitHub", "hunter2");
    assert!(!v.breach_watch_enabled());
    assert!(v.breach_watch_plan(T0, 10).is_empty());
    assert_eq!(v.breach_watch_next_due(T0), None);
    // Reading never makes a state, so a vault that never used it has none in its file.
    let file: serde_json::Value = serde_json::from_slice(&v.serialize().unwrap()).unwrap();
    assert!(file.get("breach_watch").is_none());

    v.set_breach_watch_enabled(true);
    assert!(v.is_dirty());
    let reopened = Vault::unlock(v.serialize().unwrap(), "pw".into(), "laptop".into()).unwrap();
    assert!(reopened.breach_watch_enabled());
    assert_eq!(reopened.breach_watch_plan(T0, 10).len(), 1);

    reopened.set_breach_watch_enabled(false);
    let reopened =
        Vault::unlock(reopened.serialize().unwrap(), "pw".into(), "laptop".into()).unwrap();
    assert!(!reopened.breach_watch_enabled());
    assert!(reopened.breach_watch_plan(T0, 10).is_empty());
}

#[test]
fn due_logic_never_checked_then_weekly() {
    let v = vault();
    v.set_breach_watch_enabled(true);
    let a = login(&v, "A", "correct horse battery staple");
    let b = login(&v, "B", "Tr0ub4dor&3");
    // Not checked: no password, not a login, in the trash.
    login(&v, "No password", "");
    v.upsert(Item {
        kind: ItemKind::Note,
        title: "Note".into(),
        password: "note secret".into(),
        ..Default::default()
    })
    .unwrap();
    v.upsert(Item {
        title: "Trashed".into(),
        password: "trashed secret".into(),
        trashed_at: Some(T0),
        ..Default::default()
    })
    .unwrap();

    assert_eq!(planned_ids(&v, T0), sorted(vec![a.id.clone(), b.id.clone()]));
    assert_eq!(v.breach_watch_next_due(T0), Some(T0));
    // `max_requests` caps the requests.
    assert_eq!(v.breach_watch_plan(T0, 1).len(), 1);
    assert!(v.breach_watch_plan(T0, 0).is_empty());

    assert_eq!(run(&v, T0, &[]), 0);
    assert!(planned_ids(&v, T0 + 1).is_empty());
    assert_eq!(v.breach_watch_next_due(T0 + 1), Some(T0 + BREACH_RECHECK_MS));
    assert!(planned_ids(&v, T0 + BREACH_RECHECK_MS - 1).is_empty());
    assert_eq!(planned_ids(&v, T0 + BREACH_RECHECK_MS).len(), 2);

    // The one checked longest ago goes first.
    v.breach_watch_record(prefix("Tr0ub4dor&3"), answer(&[]), T0 + DAY)
        .unwrap();
    let plan = v.breach_watch_plan(T0 + 8 * DAY, 1);
    assert_eq!(plan[0].item_ids, [a.id.clone()]);
    // A never-checked password goes before all of them.
    let c = login(&v, "C", "a brand new password");
    let plan = v.breach_watch_plan(T0 + 8 * DAY, 1);
    assert_eq!(plan[0].item_ids, [c.id]);

    // A check dated in the future (the clock went back) is due again.
    let v2 = vault();
    v2.set_breach_watch_enabled(true);
    login(&v2, "A", "pw1");
    run(&v2, T0, &[]);
    assert_eq!(planned_ids(&v2, T0 - DAY).len(), 1);
}

#[test]
fn a_changed_password_is_due_again_and_alerts_again() {
    let v = vault();
    v.set_breach_watch_enabled(true);
    let a = login(&v, "A", "first password");
    assert_eq!(run(&v, T0, &["first password"]), 1);
    v.breach_watch_mark_notified(vec![a.id.clone()]);
    assert!(planned_ids(&v, T0 + 1).is_empty());

    set_password(&v, &a, "123456");
    assert_eq!(planned_ids(&v, T0 + 2), [a.id.clone()]);
    assert_eq!(run(&v, T0 + 2, &["123456"]), 1);
    let alerts = v.breach_watch_alerts();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].count, 42);
    assert_eq!(alerts[0].checked_at, T0 + 2);
    // The old password's entry is gone.
    let entries = v.with_breach_watch(|s, _, _| s.as_ref().unwrap().entries.len());
    assert_eq!(entries, 1);

    // Back to the old password: a new check, and it alerts again (the user is reusing a
    // breached password).
    set_password(&v, &a, "first password");
    assert_eq!(planned_ids(&v, T0 + 3), [a.id]);
}

/// Being told is not the same as having looked: the desktop's dot stays until Password health was open, also over a
/// restart, and a new breached password brings it back.
#[test]
fn found_passwords_stay_unread_until_looked_at() {
    let v = vault();
    assert!(!v.breach_watch_mark_read(), "nothing found, nothing to save");
    assert!(v.with_breach_watch(|s, _, _| s.is_none()), "and no state made");
    v.set_breach_watch_enabled(true);
    let a = login(&v, "A", "first password");
    login(&v, "B", "fine");
    run(&v, T0, &["first password"]);
    assert_eq!(v.breach_watch_unread(), 1);
    v.breach_watch_mark_notified(vec![a.id.clone()]);
    assert_eq!(v.breach_watch_unread(), 1, "told, not read");

    let state = v.with_breach_watch(|s, _, _| serde_json::to_string(s.as_ref().unwrap()).unwrap());
    let back: BreachWatchState = serde_json::from_str(&state).unwrap();
    v.with_breach_watch(|s, _, _| *s = Some(back));
    assert_eq!(v.breach_watch_unread(), 1);

    v.set_breach_watch_enabled(false);
    assert_eq!(v.breach_watch_unread(), 0, "switched off");
    v.set_breach_watch_enabled(true);
    assert!(v.breach_watch_mark_read());
    assert_eq!(v.breach_watch_unread(), 0);
    assert!(!v.breach_watch_mark_read());
    assert_eq!(v.breach_watch_found().len(), 1, "still listed");

    set_password(&v, &a, "123456");
    run(&v, T0 + 1, &["123456"]);
    assert_eq!(v.breach_watch_unread(), 1);
    // Read before any notification could be shown: there is nothing left to tell.
    assert!(v.breach_watch_mark_read());
    assert!(v.breach_watch_alerts().is_empty());
}

#[test]
fn errors_back_off_and_never_alert() {
    let v = vault();
    v.set_breach_watch_enabled(true);
    let a = login(&v, "A", "breached");
    let p = prefix("breached");
    v.breach_watch_record_error(p.clone(), T0);
    assert!(v.breach_watch_alerts().is_empty());
    assert!(planned_ids(&v, T0 + BREACH_RETRY_MS - 1).is_empty());
    assert_eq!(v.breach_watch_next_due(T0), Some(T0 + BREACH_RETRY_MS));
    assert_eq!(planned_ids(&v, T0 + BREACH_RETRY_MS), [a.id.clone()]);

    // An answer that isn't a range answer is an error too: nothing is marked checked.
    let t1 = T0 + BREACH_RETRY_MS;
    for bad in ["", "<html>Sign in to the Wi-Fi</html>", "ABC:1", "not a range"] {
        assert!(v.breach_watch_record(p.clone(), bad.into(), t1).is_err());
    }
    assert!(v.breach_watch_alerts().is_empty());
    assert!(planned_ids(&v, t1 + 1).is_empty());
    assert_eq!(planned_ids(&v, t1 + BREACH_RETRY_MS), [a.id.clone()]);
    // A bad prefix is refused and records nothing.
    assert!(v
        .breach_watch_record("XYZ".into(), answer(&[]), t1)
        .is_err());

    // An earlier find stays found through later errors, and doesn't alert twice.
    let t2 = t1 + BREACH_RETRY_MS;
    assert_eq!(run(&v, t2, &["breached"]), 1);
    v.breach_watch_mark_notified(vec![a.id.clone()]);
    let t3 = t2 + BREACH_RECHECK_MS;
    v.breach_watch_record_error(p, t3);
    assert!(v.breach_watch_alerts().is_empty());
    assert_eq!(v.breach_watch_found().len(), 1);
    assert!(planned_ids(&v, t3 + 1).is_empty());
    assert_eq!(planned_ids(&v, t3 + BREACH_RETRY_MS).len(), 1);
}

#[test]
fn one_alert_per_item_and_password_grouped_by_prefix() {
    let v = vault();
    v.set_breach_watch_enabled(true);
    let a = login(&v, "Bank", "password1");
    let b = login(&v, "alpha", "password1");
    let c = login(&v, "Shop", "a strong unique one");
    // The same password shares one request.
    let plan = v.breach_watch_plan(T0, 100);
    assert_eq!(plan.len(), 2);
    let shared = plan.iter().find(|c| c.prefix == prefix("password1")).unwrap();
    assert_eq!(sorted(shared.item_ids.clone()), sorted(vec![a.id.clone(), b.id.clone()]));

    assert_eq!(run(&v, T0, &["password1"]), 2);
    // One alert per item, by title.
    let alerts = v.breach_watch_alerts();
    let titles: Vec<&str> = alerts.iter().map(|a| a.title.as_str()).collect();
    assert_eq!(titles, ["alpha", "Bank"]);
    // Checking again doesn't add alerts.
    assert_eq!(run(&v, T0 + BREACH_RECHECK_MS, &["password1"]), 0);
    assert_eq!(v.breach_watch_alerts().len(), 2);

    v.breach_watch_mark_notified(vec![b.id.clone(), c.id.clone()]);
    assert_eq!(v.breach_watch_alerts()[0].item_id, a.id);
    v.breach_watch_mark_notified(vec![a.id.clone()]);
    assert!(v.breach_watch_alerts().is_empty());
    assert_eq!(run(&v, T0 + 2 * BREACH_RECHECK_MS, &["password1"]), 0);
    assert!(v.breach_watch_alerts().is_empty());
    assert_eq!(v.breach_watch_found().len(), 2);
    // Marking a password that wasn't found keeps it able to alert later.
    assert_eq!(
        run(&v, T0 + 3 * BREACH_RECHECK_MS, &["password1", "a strong unique one"]),
        1
    );
    assert_eq!(v.breach_watch_alerts()[0].item_id, c.id);

    // Alerts wait while the setting is off and come back with it.
    v.set_breach_watch_enabled(false);
    assert!(v.breach_watch_alerts().is_empty());
    v.set_breach_watch_enabled(true);
    assert_eq!(v.breach_watch_alerts().len(), 1);
}

#[test]
fn stored_state_holds_no_password_or_hash() {
    let v = vault();
    v.set_breach_watch_enabled(true);
    let passwords = ["hunter2", "correct horse battery staple", "password1"];
    let mut items = Vec::new();
    for (i, p) in passwords.iter().enumerate() {
        items.push(login(&v, &format!("Site {i}"), p));
    }
    run(&v, T0, &["password1"]);
    v.breach_watch_record_error(prefix("hunter2"), T0 + BREACH_RECHECK_MS);
    let state = v.with_breach_watch(|s, _, _| serde_json::to_string(s.as_ref().unwrap()).unwrap());
    let state_upper = state.to_ascii_uppercase();
    for p in passwords {
        let sha1 = crate::health::hibp_prefix(p.into());
        let full = format!("{}{}", sha1.prefix, sha1.suffix);
        let sha256 = crate::encoding::hex(&crate::sha256(p.as_bytes().to_vec()));
        for secret in [p.to_string(), full, sha1.suffix.clone(), sha256] {
            assert!(
                !state_upper.contains(&secret.to_ascii_uppercase()),
                "{secret} in {state}"
            );
        }
        // Not even the prefix that is sent.
        assert!(!state.contains(&format!("\"{}\"", sha1.prefix)));
    }
    for item in &items {
        assert!(!state.contains(&item.id), "item id in {state}");
        assert!(!state.contains(&item.title));
    }
    assert!(state.contains("\"checked_at\":"));
    assert!(state.contains("\"count\":42"));

    // In the file it is sealed.
    let file = v.serialize().unwrap();
    let text = String::from_utf8(file.clone()).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&file).unwrap();
    let sealed = &json["breach_watch"];
    assert!(sealed["nonce"].is_string() && sealed["ct"].is_string());
    for word in ["checked_at", "notified", "\"count\"", "enabled", "hunter2"] {
        assert!(!text.contains(word), "{word} in the file");
    }
}

#[test]
fn state_stays_on_this_device() {
    let laptop = vault();
    laptop.set_breach_watch_enabled(true);
    let a = login(&laptop, "A", "password1");
    run(&laptop, T0, &["password1"]);
    let local: serde_json::Value = serde_json::from_slice(&laptop.serialize().unwrap()).unwrap();
    assert!(local.get("breach_watch").is_some());

    // The copy other devices get.
    #[cfg(feature = "sync-core")]
    {
        let (upload, _) = laptop.snapshot().unwrap();
        let upload: serde_json::Value = serde_json::from_slice(&upload).unwrap();
        assert!(upload.get("breach_watch").is_none());
    }
    // Exports.
    let json = crate::export_json(laptop.clone());
    let csv = crate::export_csv(laptop.clone());
    for text in [&json, &csv] {
        assert!(!text.contains("breach_watch") && !text.contains("checked_at"));
    }

    // Another device (opened from the copy without the state) that merges this device's whole
    // local file gets none of it.
    let mut upload = local.clone();
    upload.as_object_mut().unwrap().remove("breach_watch");
    let phone = Vault::unlock(
        serde_json::to_vec(&upload).unwrap(),
        "pw".into(),
        "phone".into(),
    )
    .unwrap();
    phone.merge_remote(laptop.serialize().unwrap()).unwrap();
    assert!(!phone.breach_watch_enabled());
    assert!(phone.breach_watch_found().is_empty());
    assert!(phone.with_breach_watch(|s, _, _| s.is_none()));
    let phone_file: serde_json::Value =
        serde_json::from_slice(&phone.serialize().unwrap()).unwrap();
    assert!(phone_file.get("breach_watch").is_none());

    // A state sealed for another vault isn't read.
    let mut moved = local.clone();
    let stranger = vault();
    stranger.set_breach_watch_enabled(true);
    let stranger_file: serde_json::Value =
        serde_json::from_slice(&stranger.serialize().unwrap()).unwrap();
    moved["breach_watch"] = stranger_file["breach_watch"].clone();
    let opened = Vault::unlock(
        serde_json::to_vec(&moved).unwrap(),
        "pw".into(),
        "laptop".into(),
    )
    .unwrap();
    assert!(!opened.breach_watch_enabled());
    assert!(opened.breach_watch_found().is_empty());
    assert_eq!(opened.get(a.id).unwrap().password, "password1");
}

#[test]
fn a_new_vault_key_keeps_what_was_found() {
    let v = vault();
    v.set_breach_watch_enabled(true);
    let a = login(&v, "A", "password1");
    assert_eq!(run(&v, T0, &["password1"]), 1);
    v.breach_watch_mark_notified(vec![a.id]);
    v.change_master_password_with_kdf("new pw", fast_kdf()).unwrap();
    let reopened = Vault::unlock(v.serialize().unwrap(), "new pw".into(), "laptop".into()).unwrap();
    assert!(reopened.breach_watch_enabled());
    assert!(reopened.breach_watch_plan(T0 + 1, 10).is_empty());
    assert!(reopened.breach_watch_alerts().is_empty());
    assert_eq!(reopened.breach_watch_found().len(), 1);
}

#[test]
fn range_answers_are_recognized() {
    assert!(is_range_answer(&answer(&[("x", 1)])));
    assert!(is_range_answer("0018A45C4D1DEF81644B54AB7F969B88D65:1\n"));
    assert!(!is_range_answer(""));
    assert!(!is_range_answer("\n\n"));
    assert!(!is_range_answer("0018A45C4D1DEF81644B54AB7F969B88D65:x"));
    assert!(!is_range_answer("0018A45C4D1DEF81644B54AB7F969B88D6:1"));
    assert!(!is_range_answer("<html></html>"));
}
