//! CSV exports. All of them are "one row per login" with different column names, so one reader
//! maps columns by name and each format only adds its quirks.

use std::collections::HashMap;

use super::apply::same_text;
use super::typed::{self, Raw};
use super::{invalid, json_formats, parse_expiry, split_tags, Collector, Draft, ImportFormat};
use crate::i18n::tr;
use crate::model::{CardData, FieldKind, IdentityData, ItemKind};
use crate::Result;

fn reader(text: &str) -> csv::Reader<&[u8]> {
    csv::ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .trim(csv::Trim::Headers)
        .from_reader(text.as_bytes())
}

fn header_map(text: &str) -> Option<HashMap<String, usize>> {
    let mut r = reader(text);
    let headers = r.headers().ok()?;
    let mut map = HashMap::new();
    for (i, h) in headers.iter().enumerate() {
        map.entry(h.trim().trim_matches('"').to_ascii_lowercase())
            .or_insert(i);
    }
    Some(map)
}

/// The columns of Dashlane's `ids.csv`.
const DASHLANE_IDS: &[&str] = &[
    "type",
    "number",
    "issue_date",
    "expiration_date",
    "place_of_issue",
];

/// Recognises a CSV export from its header row.
pub(crate) fn detect(text: &str) -> Option<ImportFormat> {
    let h = header_map(text)?;
    let has = |k: &str| h.contains_key(k);
    let all = |ks: &[&str]| ks.iter().all(|k| has(k));
    Some(if all(&["login_uri", "login_password"]) {
        ImportFormat::BitwardenCsv
    } else if all(&["httprealm", "formactionorigin"]) {
        ImportFormat::FirefoxCsv
    } else if all(&["type", "name", "email", "password", "totp", "vault"]) {
        ImportFormat::ProtonPassCsv
    } else if all(&["group", "title", "username", "password", "url", "notes"]) {
        ImportFormat::KeepassxcCsv
    } else if all(&["url", "password", "extra", "grouping"]) {
        ImportFormat::LastpassCsv
    } else if has("username2")
        || all(&["title", "password", "note", "category"])
        || all(&["cc_number", "account_holder"])
        || all(&["item_name", "first_name", "last_name", "place_of_birth"])
        || all(DASHLANE_IDS)
    {
        ImportFormat::DashlaneCsv
    } else if all(&["cardholdername", "cardnumber", "cvc"]) {
        ImportFormat::NordpassCsv
    } else if has("otpauth") && (has("archived") || has("tags") || has("favorite")) {
        ImportFormat::OnePasswordCsv
    } else if all(&["title", "url", "username", "password"]) && has("otpauth") {
        ImportFormat::AppleCsv
    } else if all(&["name", "url", "username", "password"]) {
        ImportFormat::ChromeCsv
    } else if has("password") && (has("url") || has("title") || has("name") || has("username"))
        || has("title") && (has("notes") || has("note"))
    {
        ImportFormat::GenericCsv
    } else {
        return None;
    })
}

struct Columns {
    map: HashMap<String, usize>,
}

impl Columns {
    fn find(&self, names: &[&str]) -> Option<usize> {
        names.iter().find_map(|n| self.map.get(*n).copied())
    }
}

fn cell(record: &csv::StringRecord, idx: Option<usize>) -> String {
    idx.and_then(|i| record.get(i))
        .unwrap_or_default()
        .trim_matches('\u{feff}')
        .to_string()
}

fn truthy(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "y" | "x" | "*"
    )
}

/// Several exports pack multiple URLs into one cell, separated by commas (and spaces).
fn split_urls(s: &str) -> Vec<String> {
    let parts: Vec<&str> = s
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    if parts.len() > 1 && parts.iter().all(|p| !p.contains(' ')) {
        parts.into_iter().map(str::to_string).collect()
    } else {
        vec![s.trim().to_string()]
    }
}

pub(crate) fn parse(text: &str, format: ImportFormat, c: &mut Collector) -> Result<()> {
    let map = header_map(text).ok_or_else(|| invalid(tr!("import.csv_no_header")))?;
    let cols = Columns { map };
    if format == ImportFormat::DashlaneCsv {
        if cols.map.contains_key("cc_number") {
            return parse_dashlane_payments(text, &cols, c);
        }
        if cols.map.contains_key("first_name") && cols.map.contains_key("item_name") {
            return parse_dashlane_personal(text, &cols, c);
        }
        if DASHLANE_IDS.iter().all(|k| cols.map.contains_key(*k)) {
            return parse_dashlane_ids(text, &cols, c);
        }
    }
    if format == ImportFormat::NordpassCsv {
        return parse_nordpass(text, &cols, c);
    }
    let title = cols.find(&["name", "title"]);
    let url = cols.find(&[
        "url",
        "login_uri",
        "website",
        "uri",
        "web site",
        "urls",
        "login url",
    ]);
    let username = cols.find(&["username", "login_username", "login", "user name", "user"]);
    let email = cols.find(&["email", "e-mail"]);
    let password = cols.find(&["password", "login_password"]);
    let notes = cols.find(&["notes", "note", "extra", "comments", "comment"]);
    let totp = cols.find(&[
        "totp",
        "otpauth",
        "login_totp",
        "otpurl",
        "otpsecret",
        "otp",
        "one-time password",
    ]);
    let kind_col = cols.find(&["type"]);
    let favorite = cols.find(&["favorite", "fav"]);
    let group = cols.find(&["group", "grouping", "folder", "collections"]);
    let tags_col = cols.find(&["tags", "category"]);
    let fields = cols.find(&["fields"]);
    let archived = cols.find(&["archived"]);
    let alt_users = [cols.find(&["username2"]), cols.find(&["username3"])];
    if password.is_none() && notes.is_none() && totp.is_none() {
        return Err(invalid(tr!("import.csv_no_columns")));
    }
    // The other columns of a format become custom fields, but for the app's own bookkeeping.
    let read = [
        title,
        url,
        username,
        email,
        password,
        notes,
        totp,
        favorite,
        group,
        tags_col,
        fields,
        archived,
        alt_users[0],
        alt_users[1],
    ];
    let reads_type = matches!(
        format,
        ImportFormat::BitwardenCsv | ImportFormat::ProtonPassCsv
    );
    let names = header_names(text);
    let rest: Vec<(usize, String)> = names
        .into_iter()
        .enumerate()
        .filter(|(i, name)| {
            !name.trim().is_empty()
                && !read.contains(&Some(*i))
                && !(reads_type && kind_col == Some(*i))
                && !BOOKKEEPING.contains(&name.trim().to_ascii_lowercase().as_str())
        })
        .collect();

    let mut r = reader(text);
    for (row, record) in r.records().enumerate() {
        if c.full() {
            break;
        }
        let record = match record {
            Ok(r) => r,
            Err(_) => {
                c.skip(
                    tr!("import.row_number", number = row + 2),
                    tr!("import.skip.unreadable_row"),
                );
                continue;
            }
        };
        if record.iter().all(|f| f.trim().is_empty()) {
            continue;
        }
        let mut d = Draft {
            title: cell(&record, title),
            username: cell(&record, username),
            email: cell(&record, email),
            password: cell(&record, password),
            notes: cell(&record, notes),
            totp: cell(&record, totp),
            favorite: truthy(&cell(&record, favorite)),
            ..Default::default()
        };
        let url_cell = cell(&record, url);
        d.urls = match format {
            ImportFormat::BitwardenCsv | ImportFormat::ProtonPassCsv => split_urls(&url_cell),
            _ => vec![url_cell.trim().to_string()],
        };
        let label = c.label(if d.title.is_empty() {
            &url_cell
        } else {
            &d.title
        });
        let kind = cell(&record, kind_col).to_ascii_lowercase();
        let group_name = cell(&record, group);
        d.tags = group_tags(format, &group_name);
        d.tags.extend(split_tags(&cell(&record, tags_col)));

        match format {
            ImportFormat::BitwardenCsv => {
                match kind.as_str() {
                    "" | "login" => {}
                    "note" => d.kind = ItemKind::Note,
                    // The CSV has no columns for the other types: only a name is nothing to keep.
                    other
                        if d.notes.trim().is_empty() && cell(&record, fields).trim().is_empty() =>
                    {
                        c.skip(label, tr!("import.skip.unsupported_type", kind = other));
                        continue;
                    }
                    _ => d.kind = ItemKind::Note,
                }
                // Custom fields: "name: value" lines (hidden ones aren't marked).
                let custom = cell(&record, fields);
                for line in custom.lines().filter(|l| !l.trim().is_empty()) {
                    match line.split_once(':') {
                        Some((k, v)) => typed::place_fields(&mut d, vec![Raw::new("", k, v, None)]),
                        None => d.field("", line, FieldKind::Text),
                    }
                }
            }
            ImportFormat::ProtonPassCsv => match kind.as_str() {
                "" | "login" => {}
                "note" => d.kind = ItemKind::Note,
                other => {
                    // The note column holds the item's content as JSON, its own note included; for a
                    // type with a content of text only, just that text.
                    if other == "alias" || d.notes.trim().is_empty() {
                        c.skip(label, tr!("import.skip.unsupported_type", kind = other));
                        continue;
                    }
                    let content = serde_json::from_str::<serde_json::Value>(&d.notes)
                        .ok()
                        .filter(serde_json::Value::is_object);
                    match content {
                        Some(mut content) => {
                            d.notes = content
                                .as_object_mut()
                                .and_then(|o| o.remove("note"))
                                .and_then(|n| n.as_str().map(str::to_string))
                                .unwrap_or_default();
                            let kind = proton_type(other);
                            json_formats::proton_content(kind, &content, &label, &mut d, c);
                        }
                        None => d.kind = ItemKind::Note,
                    }
                }
            },
            ImportFormat::FirefoxCsv if url_cell.starts_with("chrome://") => {
                c.skip(label, tr!("import.skip.firefox_account"));
                continue;
            }
            ImportFormat::LastpassCsv if url_cell.trim().eq_ignore_ascii_case("http://sn") => {
                d.kind = ItemKind::Note;
                d.urls.clear();
                lastpass_note_type(&mut d, &label, c);
            }
            ImportFormat::KeepassxcCsv
                if group_name.to_ascii_lowercase().contains("recycle bin") =>
            {
                c.skip(label, tr!("import.skip.keepass_recycle_bin"));
                continue;
            }
            ImportFormat::DashlaneCsv => {
                for alt in alt_users {
                    let v = cell(&record, alt);
                    if !v.trim().is_empty() {
                        d.field(
                            &tr!("import.field.alternative_username"),
                            &v,
                            FieldKind::Text,
                        );
                    }
                }
            }
            ImportFormat::OnePasswordCsv if truthy(&cell(&record, archived)) => {
                c.skip(label, tr!("import.skip.one_password_archived"));
                continue;
            }
            _ => {}
        }
        if d.kind == ItemKind::Login
            && password.is_none()
            && url.is_none()
            && username.is_none()
            && totp.is_none()
        {
            d.kind = ItemKind::Note;
        }
        // A type column of a file no format is known for (or of 1Password's CSV).
        let named = match format {
            ImportFormat::GenericCsv | ImportFormat::OnePasswordCsv => typed::kind_named(&kind),
            _ => None,
        };
        let raws: Vec<Raw> = rest
            .iter()
            .filter(|(i, _)| named.is_none() || kind_col != Some(*i))
            .map(|(i, name)| Raw::new("", name, cell(&record, Some(*i)), None))
            .filter(|r| !r.value.trim().is_empty())
            .collect();
        match named {
            None | Some(ItemKind::Login) => typed::place_fields(&mut d, raws),
            Some(kind) => typed::place_any(&mut d, kind, raws, &label, c),
        }
        c.add(d);
    }
    Ok(())
}

/// Columns with an app's own state, not the person's data.
const BOOKKEEPING: &[&str] = &[
    "reprompt",
    "archiveddate",
    "createtime",
    "modifytime",
    "icon",
    "last modified",
    "created",
    "formactionorigin",
    "guid",
    "timecreated",
    "timelastused",
    "timepasswordchanged",
];

fn header_names(text: &str) -> Vec<String> {
    reader(text)
        .headers()
        .map(|h| {
            h.iter()
                .map(|n| {
                    n.trim_matches('\u{feff}')
                        .trim()
                        .trim_matches('"')
                        .to_string()
                })
                .collect()
        })
        .unwrap_or_default()
}

/// A Proton Pass type as its JSON export spells it, from a lowercased one.
fn proton_type(kind: &str) -> &str {
    match kind {
        "creditcard" => "creditCard",
        "sshkey" => "sshKey",
        other => other,
    }
}

/// The tags of a folder / group cell. KeePassXC's root group (`Root/…`) is dropped and LastPass
/// nests folders with `\`.
fn group_tags(format: ImportFormat, group: &str) -> Vec<String> {
    let group = group.trim();
    if group.is_empty() {
        return Vec::new();
    }
    let tag = match format {
        ImportFormat::KeepassxcCsv => {
            let mut parts: Vec<&str> = group.split('/').collect();
            if parts
                .first()
                .is_some_and(|p| p.trim().eq_ignore_ascii_case("root"))
            {
                parts.remove(0);
            }
            parts.join("/")
        }
        ImportFormat::LastpassCsv => group.replace('\\', "/"),
        _ => group.to_string(),
    };
    if tag.trim().is_empty() {
        Vec::new()
    } else {
        vec![tag]
    }
}

/// LastPass secure notes with a type (`NoteType:` in the first line, then `Name:value` lines, a
/// value going on over the lines after it, and `Notes:` last) become items of that kind. A type
/// Passyble has no kind for stays a note, its lines as custom fields.
fn lastpass_note_type(d: &mut Draft, label: &str, c: &mut Collector) {
    let text = d.notes.replace("\r\n", "\n");
    let Some(rest) = text.strip_prefix("NoteType:") else {
        return;
    };
    let mut lines = rest.lines();
    let note_type = lines.next().unwrap_or_default().trim().to_string();
    let mut raws: Vec<Raw> = Vec::new();
    let mut notes = String::new();
    let mut in_notes = false;
    let mut in_key = false;
    for line in lines {
        if in_notes {
            notes.push('\n');
            notes.push_str(line);
            continue;
        }
        match line.split_once(':').filter(|_| !in_key) {
            Some(("Notes", v)) => {
                in_notes = true;
                notes = v.to_string();
            }
            Some((k, v)) => raws.push(Raw::new("", k, v.trim(), None)),
            None => match raws.last_mut() {
                Some(last) => {
                    last.value.push('\n');
                    last.value.push_str(line);
                }
                None => notes.push_str(line),
            },
        }
        if line.contains("-----BEGIN ") {
            in_key = true;
        }
        if line.contains("-----END ") {
            in_key = false;
        }
    }
    // The language of the form, not something the person wrote.
    raws.retain(|r| r.label != "Language");
    for r in &mut raws {
        r.value = lastpass_value(&r.value);
    }
    d.notes = notes.trim().to_string();
    let kind = typed::kind_named(&note_type).unwrap_or(ItemKind::Note);
    if kind == ItemKind::Note {
        raws.insert(0, Raw::new("", "NoteType", note_type, None));
    }
    typed::place_any(d, kind, raws, label, c);
}

/// A phone is JSON (`{"num":"…","ext":"","cc3l":"USA"}`) in newer exports, a date `June,5,2030`.
fn lastpass_value(v: &str) -> String {
    let phone = serde_json::from_str::<serde_json::Value>(v)
        .ok()
        .and_then(|p| {
            let num = p.get("num")?.as_str()?.to_string();
            match p
                .get("ext")
                .and_then(|e| e.as_str())
                .filter(|e| !e.is_empty())
            {
                Some(ext) => Some(format!("{num} ext. {ext}")),
                None => Some(num),
            }
        });
    phone.unwrap_or_else(|| typed::date(v))
}

/// NordPass: a `type` column (`password`, `credit_card`, `identity`, `note`, `folder`, ...) and one
/// set of columns for all of them; the person's own fields are JSON in `custom_fields`.
fn parse_nordpass(text: &str, cols: &Columns, c: &mut Collector) -> Result<()> {
    let names = header_names(text);
    let mut r = reader(text);
    for (row, record) in r.records().enumerate() {
        if c.full() {
            break;
        }
        let Ok(record) = record else {
            c.skip(
                tr!("import.row_number", number = row + 2),
                tr!("import.skip.unreadable_row"),
            );
            continue;
        };
        let get = |n: &str| cell(&record, cols.find(&[n]));
        let kind_name = get("type").trim().to_ascii_lowercase();
        // A row per folder; the items name theirs.
        if kind_name == "folder" || record.iter().all(|f| f.trim().is_empty()) {
            continue;
        }
        let mut d = Draft {
            title: get("name"),
            notes: get("note"),
            totp: [get("totp"), get("otp")]
                .into_iter()
                .find(|t| !t.trim().is_empty())
                .unwrap_or_default(),
            tags: vec![get("folder")],
            ..Default::default()
        };
        let kind = match typed::kind_named(&kind_name) {
            Some(kind) => kind,
            // Older exports have no type.
            None if !kind_name.is_empty() => ItemKind::Note,
            None if !get("cardnumber").trim().is_empty() => ItemKind::Card,
            None if !(get("url") + &get("username") + &get("password"))
                .trim()
                .is_empty() =>
            {
                ItemKind::Login
            }
            None if !(get("full_name") + &get("address1")).trim().is_empty() => ItemKind::Identity,
            None => ItemKind::Note,
        };
        let mut raws: Vec<Raw> = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let value = cell(&record, Some(i));
            let lower = name.to_ascii_lowercase();
            if value.trim().is_empty() {
                continue;
            }
            match lower.as_str() {
                "name" | "note" | "totp" | "otp" | "folder" | "type" | "shared_folder" => {}
                "username" if d.username.is_empty() => d.username = value,
                "password" if d.password.is_empty() => d.password = value,
                "url" => d.urls.push(value),
                "additional_urls" => match serde_json::from_str::<Vec<String>>(&value) {
                    Ok(more) => d.urls.extend(more),
                    Err(_) => d.urls.extend(split_urls(&value)),
                },
                "custom_fields" => raws.extend(nordpass_fields(&value)),
                _ => raws.push(Raw::new(&lower, "", value, None)),
            }
        }
        match kind {
            ItemKind::Login => {
                raws.retain(|r| {
                    let email = r.key == "email";
                    if email {
                        d.email = r.value.clone();
                    }
                    !email
                });
                typed::place_fields(&mut d, raws);
            }
            kind => {
                let label = c.label(&d.title);
                typed::place_any(&mut d, kind, raws, &label, c);
            }
        }
        c.add(d);
    }
    Ok(())
}

/// NordPass's `custom_fields`: `[{"type": "hidden", "label": "PIN", "value": "1234"}]`.
fn nordpass_fields(json: &str) -> Vec<Raw> {
    let Ok(serde_json::Value::Array(list)) = serde_json::from_str(json) else {
        return vec![Raw::new("custom_fields", "", json, None)];
    };
    list.iter()
        .map(|f| {
            let s = |k: &str| f.get(k).and_then(|v| v.as_str()).unwrap_or_default();
            let kind = match s("type") {
                "hidden" | "password" => FieldKind::Hidden,
                _ => FieldKind::Text,
            };
            Raw::new("", s("label"), s("value"), Some(kind))
        })
        .collect()
}

/// Dashlane `payments.csv`: payment cards and bank accounts.
fn parse_dashlane_payments(text: &str, cols: &Columns, c: &mut Collector) -> Result<()> {
    let col = |n: &str| cols.find(&[n]);
    let names = header_names(text);
    let mut r = reader(text);
    for (row, record) in r.records().enumerate() {
        if c.full() {
            break;
        }
        let Ok(record) = record else {
            c.skip(
                tr!("import.row_number", number = row + 2),
                tr!("import.skip.unreadable_row"),
            );
            continue;
        };
        if record.iter().all(|f| f.trim().is_empty()) {
            continue;
        }
        let get = |n: &str| cell(&record, col(n));
        let mut d = Draft {
            title: match get("name") {
                n if n.trim().is_empty() => get("account_name"),
                n => n,
            },
            notes: get("note"),
            ..Default::default()
        };
        match get("type").to_ascii_lowercase().as_str() {
            "payment_card" | "" => {
                d.kind = ItemKind::Card;
                let month: u32 = get("expiration_month").trim().parse().unwrap_or(0);
                d.card = Some(CardData {
                    cardholder_name: get("account_holder"),
                    number: get("cc_number"),
                    expiry_month: if (1..=12).contains(&month) { month } else { 0 },
                    expiry_year: parse_expiry(&format!("01/{}", get("expiration_year"))).1,
                    security_code: get("code"),
                    ..Default::default()
                });
            }
            "bank" => d.kind = ItemKind::BankAccount,
            _ => d.kind = ItemKind::Note,
        }
        let used: &[&str] = match d.kind {
            ItemKind::Card => &[
                "type",
                "name",
                "account_name",
                "note",
                "account_holder",
                "cc_number",
                "code",
                "expiration_month",
                "expiration_year",
            ],
            ItemKind::BankAccount => &["type", "name", "account_name", "note"],
            _ => &["name", "note"],
        };
        let kind = d.kind;
        // A bank has no field for its country, a card none for its bank: they stay custom fields.
        let raws = others(&names, &record, used);
        if kind == ItemKind::Card {
            typed::place_fields(&mut d, raws);
        } else {
            typed::place(&mut d, kind, raws);
        }
        if !same_text(&d.title, &get("account_name")) && kind != ItemKind::Note {
            typed::place_fields(
                &mut d,
                vec![Raw::new("account_name", "", get("account_name"), None)],
            );
        }
        c.add(d);
    }
    Ok(())
}

/// The non-empty cells of a row but the columns `used`, by the header's name.
fn others(names: &[String], record: &csv::StringRecord, used: &[&str]) -> Vec<Raw> {
    names
        .iter()
        .enumerate()
        .filter(|(_, name)| !used.contains(&name.to_ascii_lowercase().as_str()))
        .map(|(i, name)| Raw::new(name, "", cell(record, Some(i)), None))
        .filter(|r| !r.value.trim().is_empty())
        .collect()
}

/// Dashlane `ids.csv`: passports, driver's licences, and ID cards, social security and tax numbers
/// as notes (their number hidden).
fn parse_dashlane_ids(text: &str, cols: &Columns, c: &mut Collector) -> Result<()> {
    let names = header_names(text);
    let mut r = reader(text);
    for (row, record) in r.records().enumerate() {
        if c.full() {
            break;
        }
        let Ok(record) = record else {
            c.skip(
                tr!("import.row_number", number = row + 2),
                tr!("import.skip.unreadable_row"),
            );
            continue;
        };
        if record.iter().all(|f| f.trim().is_empty()) {
            continue;
        }
        let doc_type = cell(&record, cols.find(&["type"]))
            .trim()
            .to_ascii_lowercase();
        let mut raws = others(&names, &record, &["type"]);
        let kind = match doc_type.as_str() {
            "passport" => ItemKind::Passport,
            "license" | "licence" | "driver_license" => ItemKind::DriverLicence,
            _ => ItemKind::Note,
        };
        let mut d = Draft::default();
        d.title = match kind {
            ItemKind::Note => match doc_type.as_str() {
                "card" => tr!("import.title.id_card"),
                "social_security" => tr!("import.field.ssn"),
                "tax_number" => tr!("import.title.tax_number"),
                _ => String::new(),
            },
            kind => crate::item_kind_label(kind),
        };
        if kind == ItemKind::Note {
            for r in raws
                .iter_mut()
                .filter(|r| r.key.eq_ignore_ascii_case("number"))
            {
                r.kind = Some(FieldKind::Hidden);
            }
            if d.title.is_empty() {
                raws.insert(0, Raw::new("type", "", doc_type, None));
            }
        }
        typed::place(&mut d, kind, raws);
        c.add(d);
    }
    Ok(())
}

/// Dashlane `personalInfo.csv`: one row per name, email, phone, address or website. They become
/// one identity; values beyond the first of each kind go to custom fields.
fn parse_dashlane_personal(text: &str, cols: &Columns, c: &mut Collector) -> Result<()> {
    let col = |n: &str| cols.find(&[n]);
    let mut d = Draft {
        kind: ItemKind::Identity,
        title: tr!("import.title.dashlane_personal"),
        ..Default::default()
    };
    let mut id = IdentityData::default();
    let mut r = reader(text);
    let set = |slot: &mut String, value: String, name: &str, d: &mut Draft| {
        if value.trim().is_empty() {
            return;
        }
        if slot.trim().is_empty() {
            *slot = value;
        } else if *slot != value {
            d.field(name, &value, FieldKind::Text);
        }
    };
    let names = header_names(text);
    for record in r.records() {
        let Ok(record) = record else {
            continue;
        };
        let get = |n: &str| cell(&record, col(n));
        let row_type = get("type").to_ascii_lowercase();
        // The columns read below; what another one holds is a custom field of its own.
        let used: &[&str] = match row_type.as_str() {
            "name" => &[
                "title",
                "first_name",
                "middle_name",
                "last_name",
                "date_of_birth",
                "place_of_birth",
            ],
            "email" => &["email", "email_type", "item_name"],
            "number" => &["phone_number", "item_name"],
            "address" => &[
                "address",
                "address_building",
                "address_apartment",
                "address_floor",
                "city",
                "state",
                "zip",
                "country",
                "item_name",
            ],
            "website" => &["url", "item_name"],
            "company" => &["item_name"],
            _ => &[],
        };
        for raw in others(&names, &record, used) {
            if !matches!(raw.key.to_ascii_lowercase().as_str(), "type" | "job_title") {
                let kind = raw.field_kind();
                d.field(&raw.label, &raw.value, kind);
            }
        }
        match row_type.as_str() {
            "name" => {
                set(
                    &mut id.honorific,
                    get("title"),
                    &tr!("import.field.title"),
                    &mut d,
                );
                set(
                    &mut id.first_name,
                    get("first_name"),
                    &tr!("import.field.first_name"),
                    &mut d,
                );
                set(
                    &mut id.middle_name,
                    get("middle_name"),
                    &tr!("import.field.middle_name"),
                    &mut d,
                );
                set(
                    &mut id.last_name,
                    get("last_name"),
                    &tr!("import.field.last_name"),
                    &mut d,
                );
                set(
                    &mut id.birth_date,
                    get("date_of_birth"),
                    &tr!("import.field.birth_date"),
                    &mut d,
                );
                d.field(
                    &tr!("import.field.place_of_birth"),
                    &get("place_of_birth"),
                    FieldKind::Text,
                );
            }
            "email" => set(
                &mut id.email,
                get("email"),
                &tr!("import.field.email"),
                &mut d,
            ),
            "number" => set(
                &mut id.phone,
                get("phone_number"),
                &tr!("import.field.phone"),
                &mut d,
            ),
            "address" => {
                set(
                    &mut id.address1,
                    get("address"),
                    &tr!("import.field.address"),
                    &mut d,
                );
                let extra: Vec<String> = ["address_building", "address_apartment", "address_floor"]
                    .iter()
                    .map(|k| get(k))
                    .filter(|v| !v.trim().is_empty())
                    .collect();
                set(
                    &mut id.address2,
                    extra.join(", "),
                    &tr!("import.field.address"),
                    &mut d,
                );
                set(&mut id.city, get("city"), &tr!("import.field.city"), &mut d);
                set(
                    &mut id.region,
                    get("state"),
                    &tr!("import.field.state"),
                    &mut d,
                );
                set(
                    &mut id.postal_code,
                    get("zip"),
                    &tr!("import.field.postal_code"),
                    &mut d,
                );
                set(
                    &mut id.country,
                    get("country"),
                    &tr!("import.field.country"),
                    &mut d,
                );
            }
            "website" => d.field(&tr!("import.field.website"), &get("url"), FieldKind::Url),
            "company" => set(
                &mut id.company,
                get("item_name"),
                &tr!("import.field.company"),
                &mut d,
            ),
            _ => {}
        }
        if !get("job_title").trim().is_empty() {
            d.field(
                &tr!("import.field.job_title"),
                &get("job_title"),
                FieldKind::Text,
            );
        }
    }
    d.identity = Some(id);
    c.add(d);
    Ok(())
}
