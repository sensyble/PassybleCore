//! The browser vault's editor for logins and its trash: what the popup and the Settings page of the
//! extension do with the user's own vault, whatever page is open. Only the extension's background
//! calls these, for its own pages. A page's requests go through [`BrowserHost::handle`], where a
//! login is changed only from a page it belongs to.

use pass_agent::{ErrorCode, RpcError};
use pass_core::{ItemSummary, Vault, TRASH_RETENTION_MS};
use serde_json::{json, Value};

use crate::host::{BrowserHost, HostResult};
use crate::teams::SharedVault;
use crate::ui::RequestGrants;

/// What a row of the trash says about an item besides its title: a login's username or site, a
/// card's last digits, an identity's name, a typed item's public line. Never a secret.
fn detail(s: &ItemSummary) -> String {
    if !s.detail.is_empty() {
        return s.detail.clone();
    }
    if let Some(card) = s.card.as_ref().filter(|c| !c.last4.is_empty()) {
        return format!("•••• {}", card.last4);
    }
    if let Some(identity) = &s.identity {
        return identity.full_name.clone();
    }
    if s.username.is_empty() {
        s.domain.clone()
    } else {
        s.username.clone()
    }
}

/// `{ "items": [{ "id", "kind", "title", "detail", "trashed_at", "purge_at" }], "retention_ms" }`,
/// most recently deleted first. `purge_at`: when it goes for good, as on every other device.
fn trash_json(vault: &Vault) -> Value {
    let items: Vec<Value> = vault
        .trash_summaries()
        .iter()
        .map(|s| {
            let at = s.trashed_at.unwrap_or_default();
            json!({
                "id": s.id, "kind": s.kind.as_str(), "title": s.title, "detail": detail(s),
                "trashed_at": at, "purge_at": at + TRASH_RETENTION_MS,
            })
        })
        .collect();
    json!({ "items": items, "retention_ms": TRASH_RETENTION_MS })
}

fn restored(vault: &Vault, id: &str) -> HostResult {
    let item = vault.restore(id.to_string()).map_err(RpcError::from)?;
    Ok(json!({ "restored": true, "id": item.id, "kind": item.kind.as_str(), "title": item.title }))
}

impl BrowserHost {
    /// Runs `f` as a request that came with `grant` ([`BrowserHost::verify_password`]), so the
    /// agent's own checks ("Confirm it's you before each fill") decide as they do for a page.
    fn with_grant(&self, grant: Option<&str>, f: impl FnOnce() -> HostResult) -> HostResult {
        // The errors of a missing and of a locked vault, before a grant is used up.
        self.used_vault()?;
        let verified = grant.is_some_and(|token| self.redeem_grant(token));
        self.ui().begin_request(RequestGrants {
            verified,
            confirmed: false,
        });
        let answer = f();
        self.ui().end_request();
        answer
    }

    /// Login `id` whole for the editor, of whatever site or none: the answer of
    /// `logins.get_for_edit`. `verification_required` without a grant when each use is confirmed.
    pub fn login_item(&self, id: &str, grant: Option<&str>) -> HostResult {
        self.with_grant(grant, || self.agent().any_login_for_edit(id))
    }

    /// The current 2FA code of login `id` in the open editor: `{ "code", "remaining_secs", … }`.
    pub fn login_code(&self, id: &str, grant: Option<&str>) -> HostResult {
        self.with_grant(grant, || self.agent().any_login_code(id))
    }

    /// The `otpauth://` link of login `id`, secret included, to draw as a QR code: `{ "text" }`.
    pub fn login_totp_qr(&self, id: &str, grant: Option<&str>) -> HostResult {
        self.with_grant(grant, || self.agent().any_login_totp_qr(id))
    }

    /// Changes login `id` and saves; `fields`: JSON, as in `logins.update`. What it doesn't name
    /// (passkeys, custom fields, tags, files, linked apps) stays.
    pub fn login_save(&self, id: &str, fields: &str, grant: Option<&str>) -> HostResult {
        let fields: Value = serde_json::from_str(fields)
            .map_err(|e| RpcError::new(ErrorCode::InvalidParams, e.to_string()))?;
        self.with_grant(grant, || self.agent().any_login_update(id, fields))
    }

    /// Moves login `id` to the trash and saves: `{ "deleted": true }`.
    pub fn login_delete(&self, id: &str, grant: Option<&str>) -> HostResult {
        self.with_grant(grant, || self.agent().any_login_delete(id))
    }

    /// Checks a 2FA link or secret typed in the editor: its settings and current code.
    pub fn totp_preview(&self, text: &str) -> HostResult {
        self.with_grant(None, || self.agent().totp_preview(text))
    }

    /// The trash of this browser's vault ([`trash_json`]), without secrets.
    pub fn trash(&self) -> HostResult {
        Ok(trash_json(&*self.used_vault()?))
    }

    /// Takes item `id` out of the trash and saves: `{ "restored": true, "id", "kind", "title" }`.
    pub fn trash_restore(&self, id: &str) -> HostResult {
        let answer = restored(&*self.used_vault()?, id)?;
        self.edited()?;
        Ok(answer)
    }

    /// Deletes item `id` in the trash for good, on every device once synced, and saves:
    /// `{ "purged": true }`. `not_found` for an item that isn't in the trash,
    /// `verification_required` without a grant when each use is confirmed.
    pub fn trash_purge(&self, id: &str, grant: Option<&str>) -> HostResult {
        let vault = self.used_vault()?;
        if !vault.trash_summaries().iter().any(|s| s.id == id) {
            return Err(RpcError::new(ErrorCode::NotFound, "not in the trash"));
        }
        self.check_grant(grant)?;
        vault.purge(id.to_string()).map_err(RpcError::from)?;
        self.edited()?;
        Ok(json!({ "purged": true }))
    }
}

/// The same trash for a shared vault. The vault itself refuses a member who may not change it.
impl SharedVault {
    pub fn trash(&self) -> HostResult {
        Ok(trash_json(self.vault()))
    }

    /// Then `save()` and upload, as after `upsert`.
    pub fn trash_restore(&self, id: &str) -> HostResult {
        restored(self.vault(), id)
    }

    pub fn trash_purge(&self, id: &str) -> HostResult {
        self.vault().purge(id.to_string()).map_err(RpcError::from)?;
        Ok(json!({ "purged": true }))
    }
}
