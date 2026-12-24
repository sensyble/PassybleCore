//! Unsaved edits of shared vaults that were taken away: which vaults a backend no longer lists. Only
//! what the same backend listed for the same account and home vault before can be gone. A backend that
//! wasn't asked (no token here), didn't answer or refused says nothing, nor does another account.

use std::collections::BTreeMap;

use pass_agent::{Agent, LinkedVaultConfig};

use crate::state::AppState;
use crate::teams::Backend;
use crate::teams_api::OrgSummary;

/// Vault key to vault id, empty while the id isn't known.
pub type Listed = BTreeMap<String, String>;

/// What one backend answered.
pub struct Answer {
    base: String,
    account: String,
    keys: Vec<String>,
}

impl Answer {
    pub fn new(backend: &Backend, keys: Vec<String>) -> Answer {
        Answer {
            base: backend.base().trim_end_matches('/').to_string(),
            account: backend.account_id().to_string(),
            keys,
        }
    }

    fn has(&self, c: &LinkedVaultConfig) -> bool {
        let url = c.webdav.as_ref().map(|w| w.url.as_str());
        c.account == self.account
            && url
                .and_then(|u| u.strip_prefix(self.base.as_str()))
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// Whether a backend's answer names every shared vault. The cloud leaves out those of an organisation whose
/// sign-in rules this device doesn't meet: they are held back, not gone. `held`: some were when this
/// device was made.
pub fn names_all(backend: &Backend, orgs: Option<&[OrgSummary]>, held: bool) -> bool {
    match backend {
        Backend::Server { .. } => true,
        Backend::Cloud { .. } => !held && orgs.is_some_and(|o| o.iter().all(|o| o.sign_in_ok)),
    }
}

/// Takes over what the backends answered and gives the ids of the vaults that are gone. While locked
/// (`open` false) nothing is gone yet: the next answer after the unlock finds it.
fn note(
    listed: &mut BTreeMap<String, Listed>,
    home: &str,
    answers: &[Answer],
    ids: &[(LinkedVaultConfig, String)],
    open: bool,
) -> Vec<String> {
    let mut gone = Vec::new();
    for answer in answers {
        let before = listed
            .entry(format!("{home}|{}|{}", answer.base, answer.account))
            .or_default();
        for key in &answer.keys {
            before.entry(key.clone()).or_default();
        }
        for (key, id) in before.iter_mut() {
            if let Some((_, now)) = ids.iter().find(|(c, _)| c.key == *key && answer.has(c)) {
                id.clone_from(now);
            }
        }
        if open {
            before.retain(|key, id| {
                let here = answer.keys.contains(key);
                if !here && !id.is_empty() {
                    gone.push(id.clone());
                }
                here
            });
        }
    }
    listed.retain(|_, vaults| !vaults.is_empty());
    gone
}

/// After a refresh linked what the backends answered. `home`: the vault entry that was active when they
/// were asked. `before`: [`Agent::linked_ids`] from before it.
pub fn drop_gone(
    state: &AppState,
    agent: &Agent,
    home: Option<&str>,
    answers: &[Answer],
    before: Vec<(LinkedVaultConfig, String)>,
) {
    let settings = state.settings();
    let Some(home) = home.filter(|h| settings.active_vault.as_deref() == Some(*h)) else {
        return;
    };
    let now = agent.linked_ids();
    let ids = [now.clone(), before].concat();
    let mut listed = settings.teams.map(|t| t.listed).unwrap_or_default();
    let was = listed.clone();
    let mut gone = note(&mut listed, home, answers, &ids, !agent.is_locked());
    // Still here through another backend, or under another name.
    gone.retain(|id| now.iter().all(|(_, other)| other != id));
    if !gone.is_empty() {
        agent.drafts_drop_vaults(gone);
    }
    if listed != was {
        let _ = state.update_settings(|s| {
            s.teams.get_or_insert_with(Default::default).listed = listed;
            Ok(())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLOUD: &str = "https://cloud.example";
    const OWN: &str = "https://pass.example";

    fn answer(base: &str, account: &str, keys: &[&str]) -> Answer {
        Answer {
            base: base.into(),
            account: account.into(),
            keys: keys.iter().map(|k| k.to_string()).collect(),
        }
    }

    fn linked(base: &str, account: &str, key: &str, id: &str) -> (LinkedVaultConfig, String) {
        let mut config = LinkedVaultConfig::local(key, key, account, format!("{key}.vault").into());
        config.webdav = Some(pass_core::WebDavConfig {
            url: format!("{base}/dav/{key}.vault"),
            username: account.into(),
            password: String::new(),
            pins: Vec::new(),
        });
        (config, id.into())
    }

    #[test]
    fn only_what_the_same_backend_listed_before_is_gone() {
        let mut listed = BTreeMap::new();
        let ids = [
            linked(CLOUD, "acc_mia", "acme/eng", "id-eng"),
            linked(CLOUD, "acc_mia", "acme/ops", "id-ops"),
            linked(OWN, "mia", "own/lab", "id-lab"),
        ];
        let both = [
            answer(CLOUD, "acc_mia", &["acme/eng", "acme/ops"]),
            answer(OWN, "mia", &["own/lab"]),
        ];
        assert!(note(&mut listed, "home", &both, &ids, true).is_empty());

        // The self-hosted server wasn't asked: its token can't be read. The cloud lists one less.
        let cloud = [answer(CLOUD, "acc_mia", &["acme/eng"])];
        assert_eq!(note(&mut listed, "home", &cloud, &[], true), ["id-ops"]);
        assert!(note(&mut listed, "home", &cloud, &[], true).is_empty(), "once");
        // Nobody was asked.
        assert!(note(&mut listed, "home", &[], &[], true).is_empty());
        // Another account, and another home vault, that never listed them.
        let other = [answer(CLOUD, "acc_bob", &[])];
        assert!(note(&mut listed, "home", &other, &[], true).is_empty());
        assert!(note(&mut listed, "second", &[answer(CLOUD, "acc_mia", &[])], &[], true).is_empty());
        // The server answers again, and has nothing for this account any more.
        assert_eq!(note(&mut listed, "home", &[answer(OWN, "mia", &[])], &[], true), ["id-lab"]);
        assert_eq!(listed.len(), 1);
    }

    #[test]
    fn vaults_held_back_by_sign_in_rules_are_not_gone() {
        let cloud = Backend::Cloud {
            base: CLOUD.into(),
            user: "mia".into(),
            token: String::new(),
            account: "acc_mia".into(),
        };
        let org = |sign_in_ok| OrgSummary { sign_in_ok, ..Default::default() };
        assert!(names_all(&cloud, Some(&[org(true)]), false));
        assert!(!names_all(&cloud, Some(&[org(true)]), true));
        assert!(names_all(&cloud, Some(&[]), false), "left the last organisation");
        assert!(!names_all(&cloud, Some(&[org(true), org(false)]), false));
        assert!(!names_all(&cloud, None, false), "the account service didn't answer");
        let server = Backend::Server {
            base: OWN.into(),
            user: "mia".into(),
            token: String::new(),
            pins: Vec::new(),
        };
        assert!(names_all(&server, None, false));
    }

    #[test]
    fn a_vault_taken_away_while_locked_is_gone_after_the_unlock() {
        let mut listed = BTreeMap::new();
        let ids = [linked(CLOUD, "acc_mia", "acme/eng", "id-eng")];
        // Listed before its id was known.
        note(&mut listed, "home", &[answer(CLOUD, "acc_mia", &["acme/eng"])], &[], true);
        let none = [answer(CLOUD, "acc_mia", &[])];
        assert!(note(&mut listed, "home", &none, &ids, false).is_empty());
        assert_eq!(note(&mut listed, "home", &none, &[], true), ["id-eng"]);
        // Given back in between: not gone.
        note(&mut listed, "home", &[answer(CLOUD, "acc_mia", &["acme/eng"])], &ids, true);
        note(&mut listed, "home", &none, &[], false);
        let back = [answer(CLOUD, "acc_mia", &["acme/eng"])];
        assert!(note(&mut listed, "home", &back, &[], true).is_empty());
    }
}
