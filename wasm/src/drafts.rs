//! Unsaved edits and recently generated passwords of the browser vault (pass-core `drafts.rs`): a
//! sealed file beside the vault file, which the extension stores like it. An item of a shared vault
//! is reached through its open [`SharedVault`]; without one a call means the browser's own vault.

use std::sync::Arc;

use pass_agent::{ErrorCode, RpcError};
use pass_core::{Draft, DraftInput, Vault};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::host::{BrowserHost, HostResult};
use crate::teams::SharedVault;

fn object(text: &str) -> Result<Value, RpcError> {
    serde_json::from_str(text).map_err(|e| RpcError::new(ErrorCode::InvalidParams, e.to_string()))
}

/// `draftMerge(draft, current)`: `{ "item", "conflicts" }` ([`pass_core::draft_merge`]).
pub fn draft_merge(draft: &str, current: &str) -> HostResult {
    let draft = Draft::from_json(object(draft)?)?;
    let merged = pass_core::draft_merge(draft, current.to_string())?;
    let item = Zeroizing::new(merged.item_json);
    Ok(json!({ "item": object(&item)?, "conflicts": merged.conflicts }))
}

impl BrowserHost {
    /// The home vault and the vault the draft's item is in.
    fn draft_vaults(&self, shared: Option<&SharedVault>) -> Result<(Arc<Vault>, Arc<Vault>), RpcError> {
        let home = self.quiet_vault()?;
        let of = shared.map_or_else(|| home.clone(), |s| s.vault().clone());
        Ok((home, of))
    }

    /// Keeps an unsaved edit (`input`: `DraftInput` as JSON): `{ "id" }`, `null` if nothing differs.
    pub fn draft_put(&self, input: &str, shared: Option<&SharedVault>) -> HostResult {
        let input = DraftInput::from_json(object(input)?)?;
        let (home, of) = self.draft_vaults(shared)?;
        let id = home.draft_put(of, input)?;
        self.agent().flush_drafts();
        self.agent().note_activity();
        Ok(json!({ "id": id }))
    }

    /// The vault's drafts without their values, newest first: `{ "drafts": [DraftSummary] }`.
    pub fn drafts(&self, shared: Option<&SharedVault>) -> HostResult {
        let (home, of) = self.draft_vaults(shared)?;
        let drafts = home.drafts_of(of);
        self.agent().flush_drafts();
        Ok(json!({ "drafts": drafts }))
    }

    /// Deletes the drafts of shared vaults not in `ids` (a JSON array of vault ids). Only with a
    /// list the account service really answered.
    pub fn drafts_keep_vaults(&self, ids: &str) -> HostResult {
        let ids: Vec<String> = serde_json::from_str(ids)
            .map_err(|e| RpcError::new(ErrorCode::InvalidParams, e.to_string()))?;
        self.quiet_vault()?.drafts_keep_vaults(ids);
        self.agent().flush_drafts();
        Ok(json!({}))
    }

    /// Deletes the drafts of the shared vaults `ids` (a JSON array), which this account had and lost.
    pub fn drafts_drop_vaults(&self, ids: &str) -> HostResult {
        let ids: Vec<String> = serde_json::from_str(ids)
            .map_err(|e| RpcError::new(ErrorCode::InvalidParams, e.to_string()))?;
        self.quiet_vault()?;
        self.agent().drafts_drop_vaults(ids);
        Ok(json!({}))
    }

    /// `{ "summary", "base_updated_at", "base", "mine" }`; `verification_required` without a `grant`
    /// when each use is confirmed: the values are an item's secrets.
    pub fn draft_open(
        &self,
        id: &str,
        shared: Option<&SharedVault>,
        grant: Option<&str>,
    ) -> HostResult {
        let (home, of) = self.draft_vaults(shared)?;
        self.check_grant(grant)?;
        let draft = home.draft_open(of, id.to_string())?;
        self.agent().note_activity();
        Ok(draft.to_json())
    }

    /// Deletes a draft: discarded, or its edit was saved.
    pub fn draft_discard(&self, id: &str) -> HostResult {
        self.quiet_vault()?;
        self.agent().draft_discard(id)?;
        Ok(json!({}))
    }

    /// `{ "generated": [{ "id", "at", "length", "source", "site", "saved_in" }] }`, newest first,
    /// never the passwords. `saved_in` looks in the browser's own vault
    /// ([`BrowserHost::generated_saved`] in a shared one).
    pub fn generated_list(&self) -> HostResult {
        self.quiet_vault()?;
        let list = self.agent().generated_list()?;
        let rows: Vec<Value> = list
            .into_iter()
            .map(|(entry, saved)| entry.to_json(saved.as_ref()))
            .collect();
        Ok(json!({ "generated": rows }))
    }

    /// Which of them the vault's items have: `{ "saved": [{ "id", "vault_id", "item_id", "title" }] }`.
    pub fn generated_saved(&self, shared: Option<&SharedVault>) -> HostResult {
        let (home, of) = self.draft_vaults(shared)?;
        Ok(json!({ "saved": home.generated_saved(of) }))
    }

    /// `{ "password" }` of one entry; `verification_required` without a `grant` when each use is
    /// confirmed.
    pub fn generated_password(&self, id: &str, grant: Option<&str>) -> HostResult {
        self.quiet_vault()?;
        self.check_grant(grant)?;
        let password = self.agent().generated_password(id)?;
        Ok(json!({ "password": password.as_str() }))
    }

    pub fn generated_delete(&self, id: &str) -> HostResult {
        self.quiet_vault()?;
        self.agent().generated_delete(id)?;
        Ok(json!({}))
    }

    pub fn generated_clear(&self) -> HostResult {
        self.quiet_vault()?;
        self.agent().generated_clear()?;
        Ok(json!({}))
    }
}
