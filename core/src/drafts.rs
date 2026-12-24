//! Unsaved edits ("drafts") and recently generated passwords, kept on this device only: never in
//! the vault file and never synced. The apps store one small file per home vault, sealed with a key
//! derived from that vault's key, so it opens only while the vault is unlocked. This module has the
//! types, the limits and the file format; `vault/drafts.rs` has the [`crate::Vault`] methods.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{self, Key};
use crate::encoding::{b64_decode, b64_encode, b64url_encode};
use crate::i18n::tr;
use crate::{PassError, Result};

/// Most drafts kept; the oldest goes first.
pub const MAX_DRAFTS: usize = 10;
/// Most bytes of one draft: its loaded and its edited values together, as JSON.
pub const MAX_DRAFT_BYTES: usize = 512 * 1024;
/// A draft goes this long after its last change.
pub const DRAFT_KEEP_MS: i64 = 7 * DAY_MS;
/// Most generated passwords kept; the oldest goes first.
pub const MAX_GENERATED: usize = 50;
/// A generated password goes this long after its last use.
pub const GENERATED_KEEP_MS: i64 = 30 * DAY_MS;
/// Most characters of a generated password (the longest passphrase is far below).
const MAX_GENERATED_CHARS: usize = 1024;
/// Up to this many digits and nothing else is a PIN, which is never recorded.
const MAX_PIN_DIGITS: usize = 12;
/// Most characters of a draft's title and of a generated password's site.
const MAX_LABEL_CHARS: usize = 300;
/// A larger file is not read.
pub const MAX_DRAFTS_FILE_BYTES: usize = 8 * 1024 * 1024;

const DAY_MS: i64 = 24 * 60 * 60 * 1000;
const FORMAT: &str = "passyble-drafts";
const VERSION: u32 = 1;
const KEY_INFO: &[u8] = b"pass/drafts-key/v1";

/// What an editor hands over ([`crate::Vault::draft_put`]).
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct DraftInput {
    /// Empty the first time, afterwards what `draft_put` answered.
    pub id: String,
    /// The vault the item is in or will be saved in; empty: the home vault.
    pub vault_id: String,
    /// Empty for a new item.
    pub item_id: String,
    /// The item's kind (`login`, `card`...).
    pub kind: String,
    /// The form's title, for the list. May be empty.
    pub title: String,
    /// The loaded item's `updated_at`; 0 for a new item.
    pub base_updated_at: i64,
    /// The form as it was loaded, a JSON object; for a new item the form before anything was typed
    /// (`{}`: every value is an edit). Empty texts and lists count as missing.
    pub base_json: String,
    /// The form now, in the same shape.
    pub mine_json: String,
}

/// A draft in a list, without its values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct DraftSummary {
    pub id: String,
    pub vault_id: String,
    /// Empty for a new item.
    pub item_id: String,
    pub kind: String,
    pub title: String,
    /// The item's title today; empty for a new item.
    pub item_title: String,
    /// The draft's last change (Unix ms).
    pub changed_at: i64,
    /// The item was changed since the draft was started: its values must not simply go over it.
    pub base_changed: bool,
}

/// A draft with its values ([`crate::Vault::draft_open`]).
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct Draft {
    pub summary: DraftSummary,
    pub base_updated_at: i64,
    /// The loaded values of the edited parts only, shaped like the form.
    pub base_json: String,
    /// The edited values of the same parts.
    pub mine_json: String,
}

/// What [`draft_merge`] made.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct DraftMerge {
    /// Today's form with the draft's edits that collide with nothing.
    pub item_json: String,
    /// Parts changed on both sides (`password`, `card.number`): they have today's value in
    /// `item_json`, the draft's is in its `mine_json`. The app asks.
    pub conflicts: Vec<String>,
}

/// Where a password was generated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum GeneratedSource {
    /// The app's generator page.
    Generator,
    Tray,
    Shortcut,
    /// The browser extension's popup.
    Extension,
    /// Filled into a web page.
    Page,
    /// The generator in an item's editor.
    Editor,
    #[serde(other)]
    Other,
}

impl GeneratedSource {
    pub fn as_str(self) -> &'static str {
        match self {
            GeneratedSource::Generator => "generator",
            GeneratedSource::Tray => "tray",
            GeneratedSource::Shortcut => "shortcut",
            GeneratedSource::Extension => "extension",
            GeneratedSource::Page => "page",
            GeneratedSource::Editor => "editor",
            GeneratedSource::Other => "other",
        }
    }
}

/// A recently generated password in a list, without the password.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct Generated {
    pub id: String,
    /// When it was last copied or filled (Unix ms).
    pub at: i64,
    /// Its length in characters.
    pub length: u32,
    pub source: GeneratedSource,
    /// The site's host name, empty if there is none.
    pub site: String,
}

/// The item that has a generated password ([`crate::Vault::generated_saved`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct GeneratedSaved {
    /// [`Generated::id`].
    pub id: String,
    pub vault_id: String,
    pub item_id: String,
    pub title: String,
}

/// The file to store ([`crate::Vault::drafts_file`]).
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct DraftsFile {
    /// The sealed file. Empty: nothing is left, delete the stored file.
    pub bytes: Vec<u8>,
    /// For [`crate::Vault::drafts_stored`], once the bytes are stored.
    pub mark: u64,
}

// For the apps that talk JSON (the desktop window, the extension): `base` and `mine` are objects.

#[derive(Deserialize)]
struct InputJson {
    #[serde(default)]
    id: String,
    #[serde(default)]
    vault_id: String,
    #[serde(default)]
    item_id: String,
    kind: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    base_updated_at: i64,
    #[serde(default)]
    base: Map<String, Value>,
    mine: Map<String, Value>,
}

impl DraftInput {
    pub fn from_json(value: Value) -> Result<DraftInput> {
        let i: InputJson = serde_json::from_value(value).map_err(|_| invalid())?;
        Ok(DraftInput {
            id: i.id,
            vault_id: i.vault_id,
            item_id: i.item_id,
            kind: i.kind,
            title: i.title,
            base_updated_at: i.base_updated_at,
            base_json: Value::Object(i.base).to_string(),
            mine_json: Value::Object(i.mine).to_string(),
        })
    }
}

#[derive(Serialize, Deserialize)]
struct DraftJson {
    summary: DraftSummary,
    base_updated_at: i64,
    base: Map<String, Value>,
    mine: Map<String, Value>,
}

impl Draft {
    /// `{ "summary", "base_updated_at", "base", "mine" }`.
    pub fn to_json(&self) -> Value {
        let part = |text: &str| object(text).unwrap_or_default();
        serde_json::to_value(DraftJson {
            summary: self.summary.clone(),
            base_updated_at: self.base_updated_at,
            base: part(&self.base_json),
            mine: part(&self.mine_json),
        })
        .unwrap_or(Value::Null)
    }

    pub fn from_json(value: Value) -> Result<Draft> {
        let d: DraftJson = serde_json::from_value(value).map_err(|_| invalid())?;
        Ok(Draft {
            summary: d.summary,
            base_updated_at: d.base_updated_at,
            base_json: Value::Object(d.base).to_string(),
            mine_json: Value::Object(d.mine).to_string(),
        })
    }
}

impl Generated {
    /// The entry with `"saved_in": { "vault_id", "item_id", "title" }` or `null`.
    pub fn to_json(&self, saved: Option<&GeneratedSaved>) -> Value {
        let mut row = serde_json::to_value(self).unwrap_or(Value::Null);
        row["saved_in"] = saved.map_or(Value::Null, |s| {
            serde_json::json!({ "vault_id": s.vault_id, "item_id": s.item_id, "title": s.title })
        });
        row
    }
}

// None of these print a value.
macro_rules! quiet_debug {
    ($($name:ident { $($field:ident),+ })+) => {$(
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name))
                    $(.field(stringify!($field), &self.$field))+
                    .finish_non_exhaustive()
            }
        }
    )+};
}
quiet_debug! {
    DraftInput { id, vault_id, item_id, kind }
    Draft { base_updated_at }
    DraftMerge { conflicts }
    DraftsFile { mark }
}

/// A draft as stored. `base` and `mine` are JSON objects as text, cleared when dropped.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct StoredDraft {
    pub id: String,
    pub vault_id: String,
    #[serde(default)]
    pub item_id: String,
    pub kind: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub base_updated_at: i64,
    pub changed_at: i64,
    pub base: String,
    pub mine: String,
}

impl Drop for StoredDraft {
    fn drop(&mut self) {
        self.base.zeroize();
        self.mine.zeroize();
    }
}

/// A generated password as stored.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct StoredGenerated {
    pub id: String,
    pub password: String,
    pub at: i64,
    pub source: GeneratedSource,
    #[serde(default)]
    pub site: String,
}

impl Drop for StoredGenerated {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Contents {
    #[serde(default)]
    drafts: Vec<StoredDraft>,
    #[serde(default)]
    generated: Vec<StoredGenerated>,
}

#[derive(Serialize, Deserialize)]
struct Wrapper {
    format: String,
    version: u32,
    vault_id: String,
    nonce: String,
    ct: String,
}

/// The drafts and generated passwords of an open home vault.
#[derive(Default)]
pub(crate) struct DraftsState {
    /// Newest first.
    pub drafts: Vec<StoredDraft>,
    /// Newest first.
    pub generated: Vec<StoredGenerated>,
    /// The stored file (or that there is none) was handed in; until then nothing is written, so an
    /// unread file is never replaced.
    loaded: bool,
    /// There is a stored file, and the key it is sealed with.
    stored_key: Option<Key>,
    /// Moves with every change; `stored`: the one the stored file has.
    generation: u64,
    stored: u64,
    /// What [`DraftsState::file`] handed out last.
    pending: Option<Pending>,
    marks: u64,
}

struct Pending {
    mark: u64,
    generation: u64,
    /// `None`: the file was to be deleted.
    key: Option<Key>,
}

/// Whether a generated password is one to record: not empty, not a PIN (up to 12 digits and nothing
/// else), not absurdly long.
pub fn generated_recordable(password: &str) -> bool {
    let chars = password.chars().count();
    let pin = chars <= MAX_PIN_DIGITS && password.chars().all(|c| c.is_ascii_digit());
    !pin && chars <= MAX_GENERATED_CHARS
}

/// The file's key for a vault key.
fn file_key(vault_key: &Key) -> Key {
    Key::from_array(*crate::server_auth::hkdf_sha256(vault_key.as_slice(), KEY_INFO))
}

fn aad(vault_id: &str) -> Vec<u8> {
    format!("pass/drafts/v{VERSION}:{vault_id}").into_bytes()
}

fn new_id() -> String {
    b64url_encode(crypto::random_bytes::<12>().to_vec())
}

fn label(text: &str) -> String {
    text.trim().chars().take(MAX_LABEL_CHARS).collect()
}

/// Whether something last touched at `at` is gone at `now`.
fn expired(at: i64, now: i64, keep: i64) -> bool {
    now.saturating_sub(at) >= keep
}

fn invalid() -> PassError {
    PassError::InvalidInput(tr!("drafts.invalid"))
}

pub(crate) fn gone() -> PassError {
    PassError::NotFound(tr!("drafts.gone"))
}

impl DraftsState {
    pub fn touch(&mut self) {
        self.generation += 1;
    }

    /// Forgets everything in memory. What is stored is deleted by the host.
    pub fn reset(&mut self) {
        let marks = self.marks;
        *self = DraftsState {
            loaded: true,
            marks,
            ..Default::default()
        };
    }

    /// Reads the stored file, under the vault's key or an earlier one. What was added before stays
    /// on top. `false`: not readable, the host sets it aside.
    pub fn load(
        &mut self,
        file: Option<&[u8]>,
        vault_id: &str,
        key: &Key,
        earlier: &[Key],
        now: i64,
    ) -> bool {
        self.loaded = true;
        self.pending = None;
        let Some(file) = file else {
            self.stored_key = None;
            return true;
        };
        let opened = [key]
            .into_iter()
            .chain(earlier.iter().rev())
            .map(file_key)
            .find_map(|k| Some((open_file(file, vault_id, &k)?, k)));
        let Some((contents, stored_key)) = opened else {
            self.stored_key = None;
            return false;
        };
        self.stored_key = Some(stored_key);
        self.stored = self.generation;
        let added = !self.drafts.is_empty() || !self.generated.is_empty();
        let drafts = std::mem::replace(&mut self.drafts, contents.drafts);
        let generated = std::mem::replace(&mut self.generated, contents.generated);
        for d in drafts.into_iter().rev() {
            self.insert_draft(d);
        }
        for g in generated.into_iter().rev() {
            self.insert_generated(g);
        }
        if added {
            self.touch();
        }
        // A clock that was ahead must not keep an entry for ever.
        for at in self
            .drafts
            .iter_mut()
            .map(|d| &mut d.changed_at)
            .chain(self.generated.iter_mut().map(|g| &mut g.at))
        {
            *at = (*at).min(now);
        }
        self.prune(now);
        true
    }

    /// Drops what is too old or too many.
    pub fn prune(&mut self, now: i64) {
        let before = (self.drafts.len(), self.generated.len());
        self.drafts
            .retain(|d| !expired(d.changed_at, now, DRAFT_KEEP_MS));
        self.generated
            .retain(|g| !expired(g.at, now, GENERATED_KEEP_MS));
        self.drafts.truncate(MAX_DRAFTS);
        self.generated.truncate(MAX_GENERATED);
        if before != (self.drafts.len(), self.generated.len()) {
            self.touch();
        }
    }

    /// The file to store, if something changed since the stored one or the vault has a new key.
    pub fn file(&mut self, vault_id: &str, key: &Key, now: i64) -> Result<Option<DraftsFile>> {
        self.prune(now);
        if !self.loaded {
            return Ok(None);
        }
        let empty = self.drafts.is_empty() && self.generated.is_empty();
        let key = file_key(key);
        let same_key = self
            .stored_key
            .as_ref()
            .is_some_and(|k| crypto::ct_eq(k.as_slice(), key.as_slice()));
        let current = if empty {
            self.stored_key.is_none()
        } else {
            same_key && self.generation == self.stored
        };
        if current {
            return Ok(None);
        }
        let bytes = if empty {
            Vec::new()
        } else {
            let contents = Contents {
                drafts: self.drafts.clone(),
                generated: self.generated.clone(),
            };
            let plain = Zeroizing::new(serde_json::to_vec(&contents).map_err(|_| invalid())?);
            let (nonce, ct) = crypto::seal(&key, &plain, &aad(vault_id))?;
            serde_json::to_vec(&Wrapper {
                format: FORMAT.into(),
                version: VERSION,
                vault_id: vault_id.into(),
                nonce: b64_encode(&nonce),
                ct: b64_encode(&ct),
            })
            .map_err(|_| invalid())?
        };
        self.marks += 1;
        self.pending = Some(Pending {
            mark: self.marks,
            generation: self.generation,
            key: (!empty).then_some(key),
        });
        Ok(Some(DraftsFile {
            bytes,
            mark: self.marks,
        }))
    }

    /// The bytes of `mark` are stored.
    pub fn stored(&mut self, mark: u64) {
        if let Some(p) = self.pending.take_if(|p| p.mark == mark) {
            self.stored = p.generation;
            self.stored_key = p.key;
        }
    }

    /// Adds or replaces the draft with its id or, for an existing item, of its item.
    fn insert_draft(&mut self, draft: StoredDraft) {
        self.drafts.retain(|d| {
            d.id != draft.id
                && (draft.item_id.is_empty()
                    || d.item_id != draft.item_id
                    || d.vault_id != draft.vault_id)
        });
        self.drafts.insert(0, draft);
        self.drafts.truncate(MAX_DRAFTS);
    }

    /// Keeps what `input` changed. `None`: it changed nothing, and there is no draft of it now.
    pub fn put(&mut self, input: DraftInput, now: i64) -> Result<Option<String>> {
        let base = Zeroizing::new(input.base_json);
        let mine = Zeroizing::new(input.mine_json);
        let (base, mine) = diff(&object(&base)?, &object(&mine)?);
        // The item's draft, else the one with this id (never another item's).
        let known = self
            .drafts
            .iter()
            .find(|d| {
                d.vault_id == input.vault_id
                    && d.item_id == input.item_id
                    && (!d.item_id.is_empty() || d.id == input.id)
            })
            .map(|d| d.id.clone());
        if base.is_empty() && mine.is_empty() {
            if let Some(id) = known {
                self.discard(&id);
            }
            return Ok(None);
        }
        let draft = StoredDraft {
            id: known.unwrap_or_else(new_id),
            vault_id: input.vault_id,
            item_id: input.item_id,
            kind: label(&input.kind),
            title: label(&input.title),
            base_updated_at: input.base_updated_at,
            changed_at: now,
            base: Value::Object(base).to_string(),
            mine: Value::Object(mine).to_string(),
        };
        if draft.base.len() + draft.mine.len() > MAX_DRAFT_BYTES {
            return Err(PassError::InvalidInput(tr!("drafts.too_large")));
        }
        let id = draft.id.clone();
        self.insert_draft(draft);
        self.touch();
        Ok(Some(id))
    }

    pub fn discard(&mut self, id: &str) {
        self.retain_drafts(|d| d.id != id);
    }

    pub fn retain_drafts(&mut self, keep: impl Fn(&StoredDraft) -> bool) {
        let before = self.drafts.len();
        self.drafts.retain(keep);
        if self.drafts.len() != before {
            self.touch();
        }
    }

    /// Adds a password on top; the same one again only moves up (and keeps its site if the new
    /// use has none).
    fn insert_generated(&mut self, mut entry: StoredGenerated) {
        if let Some(i) = self
            .generated
            .iter()
            .position(|g| g.password == entry.password)
        {
            let old = self.generated.remove(i);
            entry.id = old.id.clone();
            if entry.site.is_empty() && !old.site.is_empty() {
                entry.site = old.site.clone();
                entry.source = old.source;
            }
        }
        self.generated.insert(0, entry);
        self.generated.truncate(MAX_GENERATED);
    }

    /// Records a password that was copied or filled. `false`: a PIN, empty or absurdly long.
    pub fn record(&mut self, password: &str, source: GeneratedSource, site: &str, now: i64) -> bool {
        if !generated_recordable(password) {
            return false;
        }
        self.insert_generated(StoredGenerated {
            id: new_id(),
            password: password.to_string(),
            at: now,
            source,
            site: label(site),
        });
        self.touch();
        true
    }

    pub fn delete_generated(&mut self, id: &str) {
        let before = self.generated.len();
        self.generated.retain(|g| g.id != id);
        if self.generated.len() != before {
            self.touch();
        }
    }

    pub fn clear_generated(&mut self) {
        if !self.generated.is_empty() {
            self.generated.clear();
            self.touch();
        }
    }
}

/// The contents of `file` if it is vault `vault_id`'s, sealed with `key` and whole.
fn open_file(file: &[u8], vault_id: &str, key: &Key) -> Option<Contents> {
    if file.len() > MAX_DRAFTS_FILE_BYTES {
        return None;
    }
    let w: Wrapper = serde_json::from_slice(file).ok()?;
    if w.format != FORMAT || w.version != VERSION || w.vault_id != vault_id {
        return None;
    }
    let plain = crypto::open(
        key,
        &b64_decode(&w.nonce).ok()?,
        &b64_decode(&w.ct).ok()?,
        &aad(vault_id),
    )?;
    serde_json::from_slice(&plain).ok()
}

fn object(json: &str) -> Result<Map<String, Value>> {
    match serde_json::from_str(json) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(invalid()),
    }
}

fn keep(map: &mut Map<String, Value>, key: &str, value: Option<&Value>) {
    if let Some(v) = value {
        map.insert(key.to_string(), v.clone());
    }
}

/// Nothing entered: a missing part, an empty text or list, or an object of nothing else. Not `false`:
/// that is a choice.
fn blank(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.is_empty(),
        Some(Value::Array(a)) => a.is_empty(),
        Some(Value::Object(o)) => o.values().all(|v| blank(Some(v))),
        Some(_) => false,
    }
}

fn same(a: Option<&Value>, b: Option<&Value>) -> bool {
    a == b || blank(a) && blank(b)
}

/// The parts of two forms that differ, each side's values. Objects on both sides (`card`) are
/// compared one level down and stand on both sides of the result; everything else as a whole.
fn diff(base: &Map<String, Value>, mine: &Map<String, Value>) -> (Map<String, Value>, Map<String, Value>) {
    let (mut old, mut new) = (Map::new(), Map::new());
    for key in base.keys().chain(mine.keys().filter(|k| !base.contains_key(*k))) {
        let (b, m) = (base.get(key), mine.get(key));
        if same(b, m) {
            continue;
        }
        if let (Some(Value::Object(b)), Some(Value::Object(m))) = (b, m) {
            let (mut inner_old, mut inner_new) = (Map::new(), Map::new());
            for k in b.keys().chain(m.keys().filter(|k| !b.contains_key(*k))) {
                let (b, m) = (b.get(k), m.get(k));
                if !same(b, m) {
                    keep(&mut inner_old, k, b);
                    keep(&mut inner_new, k, m);
                }
            }
            old.insert(key.clone(), Value::Object(inner_old));
            new.insert(key.clone(), Value::Object(inner_new));
            continue;
        }
        keep(&mut old, key, b);
        keep(&mut new, key, m);
    }
    (old, new)
}

/// Puts one part of a draft on `now`. `false`: both sides changed it.
fn merge_part(now: &mut Map<String, Value>, key: &str, base: Option<&Value>, mine: Option<&Value>) -> bool {
    let today = now.get(key);
    if same(today, mine) {
        return true;
    }
    if !same(today, base) {
        return false;
    }
    match mine {
        Some(v) => now.insert(key.to_string(), v.clone()),
        None => now.remove(key),
    };
    true
}

/// Puts `draft` on today's form `current_json`, for apps without a merge of their own. What only
/// the draft changed is taken over; what changed on both sides keeps today's value and is named in
/// [`DraftMerge::conflicts`].
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn draft_merge(draft: Draft, current_json: String) -> Result<DraftMerge> {
    let current_json = Zeroizing::new(current_json);
    let mut now = object(&current_json)?;
    let (base, mine) = (object(&draft.base_json)?, object(&draft.mine_json)?);
    let mut conflicts = Vec::new();
    for key in base.keys().chain(mine.keys().filter(|k| !base.contains_key(*k))) {
        let (b, m) = (base.get(key), mine.get(key));
        if let (Some(Value::Object(b)), Some(Value::Object(m)), Some(Value::Object(today))) =
            (b, m, now.get_mut(key))
        {
            for k in b.keys().chain(m.keys().filter(|k| !b.contains_key(*k))) {
                if !merge_part(today, k, b.get(k), m.get(k)) {
                    conflicts.push(format!("{key}.{k}"));
                }
            }
        } else if !merge_part(&mut now, key, b, m) {
            conflicts.push(key.clone());
        }
    }
    Ok(DraftMerge {
        item_json: Value::Object(now).to_string(),
        conflicts,
    })
}
