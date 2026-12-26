//! Settings → Account → Devices: where the Passyble account is signed in (`GET /v1/sessions` of the account
//! service), each with "Sign out" (`DELETE /v1/sessions/{id}`).
//!
//! What a sign-out does: the service ends that session's tokens and its Passyble Cloud device at once, so the device
//! gets no shared vaults, no account data and no Passyble Cloud sync any more. What it doesn't do: a vault file that is
//! already on the device stays there and still opens with what that device knows (its password, Windows Hello), and a
//! sync that isn't Passyble's (Google Drive, WebDAV) goes on. The page says both.
//!
//! Not to be confused with the devices of a Passyble Server account (devices.rs).

use serde::Deserialize;
use serde_json::{json, Value};
use tauri::AppHandle;

use crate::account;
use crate::commands::blocking;
use crate::teams_api::{segment, AccountApi, ApiError};

type Res<T> = Result<T, String>;

/// A session as the service lists it. `platform`: `windows` (every desktop app), `android`, `ios`, `extension`, `web`
/// (a browser on the account website) or something newer.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Session {
    id: String,
    platform: String,
    name: String,
    created_at: i64,
    last_seen_at: i64,
    current: bool,
}

/// The kinds the window has a name for; anything else is just a device.
fn kind(platform: &str) -> &'static str {
    match platform {
        "windows" => "computer",
        "android" => "android",
        "ios" => "ios",
        "extension" => "extension",
        "web" => "web",
        _ => "other",
    }
}

fn sessions(api: &AccountApi<'_>) -> Result<Vec<Session>, ApiError> {
    let mut answer = api.call("GET", "/sessions", None)?;
    let list = answer.get_mut("sessions").map(Value::take).filter(Value::is_array);
    let list: Vec<Session> = list
        .and_then(|l| serde_json::from_value(l).ok())
        .ok_or_else(|| ApiError::Unexpected(crate::i18n::tr!("errors.teams_unexpected_answer")))?;
    Ok(list.into_iter().filter(|s| !s.id.is_empty()).collect())
}

/// This device first, then the ones used last.
fn listed(mut list: Vec<Session>) -> Vec<Value> {
    list.sort_by_key(|s| (!s.current, std::cmp::Reverse(s.last_seen_at)));
    list.into_iter()
        .map(|s| {
            json!({
                "id": s.id,
                "name": s.name,
                "kind": kind(&s.platform),
                "created_at": s.created_at,
                "last_used_at": s.last_seen_at,
                "current": s.current,
            })
        })
        .collect()
}

/// Ends session `id`. One that is gone already counts as signed out.
fn end(api: &AccountApi<'_>, id: &str) -> Result<(), ApiError> {
    match api.call("DELETE", &format!("/sessions/{}", segment(id)), None) {
        Err(e) if e.status() == 404 => Ok(()),
        other => other.map(|_| ()),
    }
}

/// `{ signed_out: false, devices: [{ id, name, kind, created_at, last_used_at, current }] }` (times in unix ms), or
/// `{ signed_out: true }` when this app has no sign-in (any more).
#[tauri::command]
pub async fn account_devices(app: AppHandle) -> Res<Value> {
    blocking(move || {
        if account::signed_in(&app).is_none() {
            return Ok(json!({ "signed_out": true }));
        }
        match account::with_api(&app, |api, _| sessions(api)) {
            Ok(list) => Ok(json!({ "signed_out": false, "devices": listed(list) })),
            // The service had signed this app out meanwhile.
            Err(_) if account::signed_in(&app).is_none() => Ok(json!({ "signed_out": true })),
            Err(e) => Err(e),
        }
    })
    .await
}

/// Signs one of the account's other devices out. This one has "Sign out" in Settings → Account, which also tidies up here.
#[tauri::command]
pub async fn account_device_sign_out(app: AppHandle, id: String) -> Res<Value> {
    blocking(move || {
        let id = id.trim().to_string();
        if id.is_empty() {
            return Err(crate::i18n::tr!("errors.device_already_signed_out"));
        }
        account::with_api(&app, |api, _| end(api, &id))?;
        Ok(json!({}))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::teams_api::tests::Fake;

    #[test]
    fn the_list_has_this_device_first_and_names_each_kind() {
        let fake = Fake::with(vec![(
            200,
            r#"{ "sessions": [
                { "id": "aps_1", "kind": "app", "platform": "android", "name": "Pixel", "created_at": 5, "last_seen_at": 90, "current": false },
                { "id": "ses_2", "kind": "web", "platform": "web", "name": "Chrome on Windows", "created_at": 4, "last_seen_at": 95, "current": false },
                { "id": "aps_3", "kind": "app", "platform": "windows", "name": "Passyble on DESK", "created_at": 1, "last_seen_at": 10, "current": true },
                { "id": "aps_4", "kind": "app", "platform": "fridge", "name": "", "created_at": 1, "last_seen_at": 1, "current": false },
                { "id": "" }
            ] }"#,
        )]);
        let list = listed(sessions(&AccountApi::new("https://a", "t", &fake)).unwrap());
        let got: Vec<_> = list.iter().map(|d| (d["id"].as_str().unwrap(), d["kind"].as_str().unwrap())).collect();
        assert_eq!(got, [("aps_3", "computer"), ("ses_2", "web"), ("aps_1", "android"), ("aps_4", "other")]);
        assert_eq!(list[0]["current"], true);
        assert_eq!(list[1]["last_used_at"], 95);
        let request = &fake.requests()[0];
        assert_eq!((request.method, request.url.as_str()), ("GET", "https://a/v1/sessions"));
    }

    #[test]
    fn an_answer_that_is_no_list_is_an_error_not_an_empty_list() {
        let fake = Fake::with(vec![(200, "[]"), (200, r#"{ "sessions": "no" }"#)]);
        let api = AccountApi::new("https://a", "t", &fake);
        assert!(sessions(&api).is_err());
        assert!(sessions(&api).is_err());
    }

    #[test]
    fn signing_out_names_one_session_and_one_that_is_gone_is_done() {
        let fake = Fake::with(vec![(204, ""), (404, r#"{ "error": "no_such_session" }"#), (500, "")]);
        let api = AccountApi::new("https://a", "t", &fake);
        assert!(end(&api, "aps_1").is_ok());
        assert!(end(&api, "../me").is_ok());
        assert!(end(&api, "aps_1").is_err());
        assert!(matches!(end(&api, "aps_1"), Err(ApiError::Network(_))));
        let urls: Vec<_> = fake.requests().iter().map(|r| format!("{} {}", r.method, r.url)).collect();
        assert_eq!(urls[0], "DELETE https://a/v1/sessions/aps_1");
        assert_eq!(urls[1], "DELETE https://a/v1/sessions/..%2Fme");
    }
}
