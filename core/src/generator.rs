use rand::seq::SliceRandom;
use rand::Rng;

use crate::{PassError, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PasswordOptions {
    pub length: u32,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    /// Leaves out characters that are easy to confuse (`Il1O0o`).
    pub avoid_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: true,
        }
    }
}

const AMBIGUOUS: &str = "Il1O0o";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.?/~";

/// Random password with at least one character from every enabled class.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn generate_password(options: PasswordOptions) -> Result<String> {
    generate_password_with(options, SYMBOLS)
}

/// [`generate_password`] with `symbols` as the special characters: a website's own rule may take
/// only some. At least one of them is in the password when `options.symbols` is on.
pub fn generate_password_with(options: PasswordOptions, symbols: &str) -> Result<String> {
    let classes: Vec<Vec<char>> = [
        (options.lowercase, "abcdefghijklmnopqrstuvwxyz"),
        (options.uppercase, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
        (options.digits, "0123456789"),
        (options.symbols && !symbols.is_empty(), symbols),
    ]
    .into_iter()
    .filter(|(enabled, _)| *enabled)
    .map(|(_, set)| {
        set.chars()
            .filter(|c| !options.avoid_ambiguous || !AMBIGUOUS.contains(*c))
            .collect()
    })
    .collect();
    if classes.is_empty() {
        return Err(PassError::InvalidInput(crate::i18n::tr!(
            "generator.no_classes"
        )));
    }
    let length = options.length as usize;
    if length < classes.len() || length > 1024 {
        return Err(PassError::InvalidInput(crate::i18n::tr!(
            "generator.bad_length",
            min = classes.len(),
            max = 1024
        )));
    }
    let mut rng = rand::rngs::OsRng;
    let all: Vec<char> = classes.iter().flatten().copied().collect();
    let mut chars: Vec<char> = classes
        .iter()
        .map(|set| *set.choose(&mut rng).expect("non-empty"))
        .collect();
    while chars.len() < length {
        chars.push(*all.choose(&mut rng).expect("non-empty"));
    }
    chars.shuffle(&mut rng);
    Ok(chars.into_iter().collect())
}

/// The EFF large wordlist (7776 common English words, CC BY 3.0 US, https://www.eff.org/dice),
/// one per line. See `THIRD_PARTY_NOTICES.md`.
const PASSPHRASE_WORDS: &str = include_str!("wordlist/eff_large.txt");

/// Fewest words a passphrase has; fewer are raised to this.
pub const PASSPHRASE_MIN_WORDS: u32 = 4;
/// Words the apps start with.
pub const PASSPHRASE_DEFAULT_WORDS: u32 = 6;
/// Most words a passphrase has; more are lowered to this.
pub const PASSPHRASE_MAX_WORDS: u32 = 20;

/// Passphrase of real English words from the EFF large wordlist, each picked uniformly (about
/// 12.9 bits per word), plus one digit at the end of a random word. 6 words are about 78 bits plus
/// the digit.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn generate_passphrase(words: u32, separator: String) -> String {
    passphrase(words, &separator, str::to_string)
}

/// A passphrase for a field that takes letters and digits only: no separator, each word starts
/// with a capital letter and loses its hyphen (`yo-yo` becomes `Yoyo`).
pub fn generate_passphrase_plain(words: u32) -> String {
    passphrase(words, "", |word| capitalized(&word.replace('-', ""), true))
}

fn passphrase(words: u32, separator: &str, shape: impl Fn(&str) -> String) -> String {
    let list: Vec<&str> = PASSPHRASE_WORDS.lines().collect();
    let mut rng = rand::rngs::OsRng;
    let words = words.clamp(PASSPHRASE_MIN_WORDS, PASSPHRASE_MAX_WORDS) as usize;
    let digit_word = rng.gen_range(0..words);
    (0..words)
        .map(|i| {
            let mut word = shape(list.choose(&mut rng).expect("non-empty"));
            if i == digit_word {
                word.push(char::from(b'0' + rng.gen_range(0..10)));
            }
            word
        })
        .collect::<Vec<_>>()
        .join(separator)
}

/// What kind of username [`generate_username`] makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum UsernameKind {
    /// An adjective and a noun: `Swift-Otter` (with the number: `Swift-Otter4821`).
    #[default]
    Words,
    /// One word and four digits: `Otter4821`.
    WordNumber,
    /// Random lowercase letters and digits, starting with a letter: `k3vq9tmz2c`.
    Characters,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct UsernameOptions {
    pub kind: UsernameKind,
    /// Words start with a capital letter (`Words`, `WordNumber`).
    pub capitalize: bool,
    /// Four random digits after the words (`Words`; `WordNumber` always has them).
    pub include_number: bool,
    /// Between the words (`Words`): one of [`USERNAME_SEPARATORS`].
    pub separator: String,
    /// `Characters`: 4..=64.
    pub length: u32,
}

impl Default for UsernameOptions {
    fn default() -> Self {
        Self {
            kind: UsernameKind::Words,
            capitalize: true,
            include_number: false,
            separator: "-".into(),
            length: 12,
        }
    }
}

/// Separators a generated username may use (accepted by the sign-up forms we know of).
pub const USERNAME_SEPARATORS: &[&str] = &["", "-", "_", "."];

fn capitalized(word: &str, capitalize: bool) -> String {
    let mut chars = word.chars();
    match (capitalize, chars.next()) {
        (true, Some(first)) => first.to_ascii_uppercase().to_string() + chars.as_str(),
        _ => word.to_string(),
    }
}

fn four_digits(rng: &mut rand::rngs::OsRng) -> String {
    format!("{:04}", rng.gen_range(0..10_000u32))
}

/// `n` random characters from `set` (OS CSPRNG).
fn random_from(set: &[u8], n: usize, rng: &mut rand::rngs::OsRng) -> String {
    (0..n)
        .map(|_| *set.choose(rng).expect("non-empty") as char)
        .collect()
}

const LOWER_DIGITS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

/// `n` random lowercase letters and digits, the first a letter.
fn random_tag(n: usize, rng: &mut rand::rngs::OsRng) -> String {
    random_from(&LOWER_DIGITS[..26], 1, rng) + &random_from(LOWER_DIGITS, n.saturating_sub(1), rng)
}

/// A random username from the bundled word lists or random characters. Not a secret.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn generate_username(options: UsernameOptions) -> Result<String> {
    use crate::words::{ADJECTIVES, NOUNS};
    let mut rng = rand::rngs::OsRng;
    match options.kind {
        UsernameKind::Words => {
            if !USERNAME_SEPARATORS.contains(&options.separator.as_str()) {
                return Err(PassError::InvalidInput(crate::i18n::tr!(
                    "generator.bad_separator"
                )));
            }
            let adjective = ADJECTIVES.choose(&mut rng).expect("non-empty");
            let noun = NOUNS.choose(&mut rng).expect("non-empty");
            let mut name = format!(
                "{}{}{}",
                capitalized(adjective, options.capitalize),
                options.separator,
                capitalized(noun, options.capitalize)
            );
            if options.include_number {
                name.push_str(&four_digits(&mut rng));
            }
            Ok(name)
        }
        UsernameKind::WordNumber => {
            let pool = if rng.gen_bool(0.5) { ADJECTIVES } else { NOUNS };
            let word = pool.choose(&mut rng).expect("non-empty");
            Ok(capitalized(word, options.capitalize) + &four_digits(&mut rng))
        }
        UsernameKind::Characters => {
            let length = options.length as usize;
            if !(4..=64).contains(&length) {
                return Err(PassError::InvalidInput(crate::i18n::tr!(
                    "generator.bad_length",
                    min = 4,
                    max = 64
                )));
            }
            Ok(random_tag(length, &mut rng))
        }
    }
}

/// What kind of e-mail address [`generate_email`] makes from the user's own address or domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum EmailKind {
    /// Plus addressing: `alex+k3vq9tmz@example.com` from `alex@example.com` (most providers
    /// deliver it to `alex@`).
    #[default]
    PlusAddress,
    /// A catch-all domain the user owns: `k3vq9tmz@mydomain.com`.
    CatchAll,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct EmailOptions {
    pub kind: EmailKind,
    /// `PlusAddress`: the user's own address.
    #[cfg_attr(feature = "uniffi", uniffi(default = ""))]
    pub address: String,
    /// `CatchAll`: the user's domain (`mydomain.com`; a leading `@` is fine).
    #[cfg_attr(feature = "uniffi", uniffi(default = ""))]
    pub domain: String,
    /// A website whose name becomes the tag instead of random characters.
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    pub website: Option<String>,
}

/// Length of the random tag of a generated e-mail address.
const EMAIL_TAG_LEN: usize = 8;

/// The site's name for a tag: the first label of its registrable domain (`github` for
/// `https://www.github.com/login`), or `None` if nothing usable is left.
pub(crate) fn website_label(website: &str) -> Option<String> {
    let domain = crate::matching::registrable_domain(website.trim().to_string())?;
    if domain.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let label: String = domain
        .split('.')
        .next()?
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(32)
        .collect::<String>()
        .to_ascii_lowercase();
    let label = label.trim_matches('-').to_string();
    (!label.is_empty() && !label.bytes().all(|b| b.is_ascii_digit())).then_some(label)
}

/// A domain name typed by the user: lowercase, a leading `@` and outer dots trimmed, labels of
/// `[a-z0-9-]`, at least two labels. `None` if it isn't one.
pub(crate) fn clean_domain(domain: &str) -> Option<String> {
    let d = domain
        .trim()
        .trim_start_matches('@')
        .trim_matches('.')
        .to_ascii_lowercase();
    let ok = d.len() <= 253
        && d.contains('.')
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    ok.then_some(d)
}

/// An e-mail address from the user's own address (plus addressing) or domain (catch-all), with a
/// random tag or the website's name.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn generate_email(options: EmailOptions) -> Result<String> {
    let mut rng = rand::rngs::OsRng;
    let tag = options
        .website
        .as_deref()
        .and_then(website_label)
        .unwrap_or_else(|| random_tag(EMAIL_TAG_LEN, &mut rng));
    match options.kind {
        EmailKind::PlusAddress => {
            let bad = || PassError::InvalidInput(crate::i18n::tr!("generator.bad_email"));
            let (local, domain) = options.address.trim().rsplit_once('@').ok_or_else(bad)?;
            let domain = clean_domain(domain).ok_or_else(bad)?;
            // An address that already has a tag: replace it.
            let base = local.split('+').next().unwrap_or_default();
            if base.is_empty()
                || base.chars().any(|c| {
                    c.is_whitespace() || c.is_control() || matches!(c, '"' | '@' | '<' | '>')
                })
            {
                return Err(bad());
            }
            Ok(format!("{base}+{tag}@{domain}"))
        }
        EmailKind::CatchAll => {
            let domain = clean_domain(&options.domain)
                .ok_or_else(|| PassError::InvalidInput(crate::i18n::tr!("generator.bad_domain")))?;
            Ok(format!("{tag}@{domain}"))
        }
    }
}

/// Fewest digits a PIN has.
pub const PIN_MIN_LENGTH: u32 = 4;
/// Digits the apps start with.
pub const PIN_DEFAULT_LENGTH: u32 = 6;
/// Most digits a PIN has.
pub const PIN_MAX_LENGTH: u32 = 12;

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PinOptions {
    /// [`PIN_MIN_LENGTH`]..=[`PIN_MAX_LENGTH`] digits.
    #[cfg_attr(feature = "uniffi", uniffi(default = 6))]
    pub length: u32,
    /// Never a PIN [`pin_is_weak`] rejects (repeats, runs, years, the most common PINs).
    #[cfg_attr(feature = "uniffi", uniffi(default = true))]
    pub avoid_weak: bool,
}

impl Default for PinOptions {
    fn default() -> Self {
        Self {
            length: PIN_DEFAULT_LENGTH,
            avoid_weak: true,
        }
    }
}

/// The most common PINs in published PIN studies and leaked lists, plus keypad lines. Shorter
/// patterns (repeats, runs, years) are caught by the rules in [`pin_is_weak`].
const COMMON_PINS: &[&str] = &[
    // 4 digits.
    "1004", "1122", "1313", "2580", "0852", "1470", "0741", "3690", "0963", "1379", "7913",
    "1397", "1590", "1478", "3214", "1235", "6969", "4200", "1010", "1001", "1100", "1230",
    "2468", "1357", "8520", "0007", "1337", "5683", "2583", "4545",
    // 6 digits.
    "112233", "123321", "159753", "147258", "258369", "159357", "147369", "789456", "456123",
    "102030", "520520", "123654", "666999", "696969", "112358", "142536", "123789", "741852",
    "852963", "135790", "246810", "007007", "131313", "100200",
    // 8 and more.
    "11223344", "12341234", "13579246", "14725836", "147258369", "159753456", "123698745",
    "1234567890", "0987654321", "1122334455", "123412341234",
];

/// Whether `pin` follows a pattern people pick or guess first: one digit repeated three times in a
/// row, a run of four or more digits going up or down by one (`1234`, `98765`), the PIN being one
/// short group repeated (`1212`, `123123`), a year from 1900 to 2099 as a 4-digit PIN, or one of
/// the most common PINs. Digits only; anything else is weak.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn pin_is_weak(pin: String) -> bool {
    let d: Vec<u8> = pin.bytes().collect();
    if d.is_empty() || !d.iter().all(u8::is_ascii_digit) {
        return true;
    }
    let n = d.len();
    // The same digit three times in a row.
    if d.windows(3).any(|w| w[0] == w[1] && w[1] == w[2]) {
        return true;
    }
    // A run of 4 (or the whole PIN, if shorter) going up or down by one.
    let run = n.min(4);
    let step = |w: &[u8], up: bool| {
        w.windows(2).all(|p| {
            if up {
                p[1] == p[0] + 1
            } else {
                p[0] == p[1] + 1
            }
        })
    };
    if d.windows(run).any(|w| step(w, true) || step(w, false)) {
        return true;
    }
    // One group repeated: 1212, 123123, 12341234.
    if (1..=n / 2).any(|p| n % p == 0 && d.chunks(p).all(|c| c == &d[..p])) {
        return true;
    }
    // Two pairs of doubled digits: 1122, 7788.
    if n == 4 && d[0] == d[1] && d[2] == d[3] {
        return true;
    }
    // A year.
    if n == 4 && (pin.starts_with("19") || pin.starts_with("20")) {
        return true;
    }
    COMMON_PINS.contains(&pin.as_str())
}

/// A random PIN of `options.length` digits, each picked uniformly (OS CSPRNG). With `avoid_weak`,
/// PINs that [`pin_is_weak`] flags are drawn again (a few percent of 4-digit PINs, fewer for
/// longer ones). `InvalidInput` for a length outside 4..=12.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn generate_pin(options: PinOptions) -> Result<String> {
    if !(PIN_MIN_LENGTH..=PIN_MAX_LENGTH).contains(&options.length) {
        return Err(PassError::InvalidInput(crate::i18n::tr!(
            "generator.bad_length",
            min = PIN_MIN_LENGTH,
            max = PIN_MAX_LENGTH
        )));
    }
    let mut rng = rand::rngs::OsRng;
    loop {
        let pin: String = (0..options.length)
            .map(|_| char::from(b'0' + rng.gen_range(0..10u8)))
            .collect();
        if !options.avoid_weak || !pin_is_weak(pin.clone()) {
            return Ok(pin);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_words_shape() {
        for _ in 0..200 {
            let name = generate_username(UsernameOptions::default()).unwrap();
            let (a, n) = name.split_once('-').unwrap();
            assert!(a.as_bytes()[0].is_ascii_uppercase(), "{name}");
            assert!(n.as_bytes()[0].is_ascii_uppercase(), "{name}");
            assert!(crate::words::ADJECTIVES.contains(&a.to_ascii_lowercase().as_str()));
            assert!(crate::words::NOUNS.contains(&n.to_ascii_lowercase().as_str()));
        }
        let name = generate_username(UsernameOptions {
            capitalize: false,
            include_number: true,
            separator: "_".into(),
            ..Default::default()
        })
        .unwrap();
        let (a, rest) = name.split_once('_').unwrap();
        assert!(a.bytes().all(|b| b.is_ascii_lowercase()));
        let (noun, digits) = rest.split_at(rest.len() - 4);
        assert!(digits.bytes().all(|b| b.is_ascii_digit()), "{name}");
        assert!(crate::words::NOUNS.contains(&noun));
        let joined = generate_username(UsernameOptions {
            separator: "".into(),
            ..Default::default()
        })
        .unwrap();
        assert!(joined.bytes().all(|b| b.is_ascii_alphabetic()));
        for bad in [" ", "/", "--", "@"] {
            assert!(generate_username(UsernameOptions {
                separator: bad.into(),
                ..Default::default()
            })
            .is_err());
        }
    }

    #[test]
    fn username_word_number_and_characters() {
        for _ in 0..100 {
            let name = generate_username(UsernameOptions {
                kind: UsernameKind::WordNumber,
                ..Default::default()
            })
            .unwrap();
            let (word, digits) = name.split_at(name.len() - 4);
            assert!(digits.bytes().all(|b| b.is_ascii_digit()));
            assert!(word.bytes().all(|b| b.is_ascii_alphabetic()) && word.len() >= 3);
            assert!(word.as_bytes()[0].is_ascii_uppercase());
        }
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..100 {
            let name = generate_username(UsernameOptions {
                kind: UsernameKind::Characters,
                length: 10,
                ..Default::default()
            })
            .unwrap();
            assert_eq!(name.len(), 10);
            assert!(name.as_bytes()[0].is_ascii_lowercase());
            assert!(name.bytes().all(|b| LOWER_DIGITS.contains(&b)));
            seen.insert(name);
        }
        // 26 * 36^9 possibilities: 100 draws don't repeat.
        assert_eq!(seen.len(), 100);
        for length in [3, 65] {
            assert!(generate_username(UsernameOptions {
                kind: UsernameKind::Characters,
                length,
                ..Default::default()
            })
            .is_err());
        }
    }

    #[test]
    fn plus_address_and_catch_all() {
        let plus = generate_email(EmailOptions {
            address: " Alex.Doe@Example.COM ".into(),
            ..Default::default()
        })
        .unwrap();
        let (local, domain) = plus.split_once('@').unwrap();
        assert_eq!(domain, "example.com");
        let (base, tag) = local.split_once('+').unwrap();
        assert_eq!(base, "Alex.Doe");
        assert_eq!(tag.len(), EMAIL_TAG_LEN);
        assert!(tag.bytes().all(|b| LOWER_DIGITS.contains(&b)));
        // An existing tag is replaced; the website names the tag.
        assert_eq!(
            generate_email(EmailOptions {
                address: "alex+old@example.com".into(),
                website: Some("https://accounts.github.com/login".into()),
                ..Default::default()
            })
            .unwrap(),
            "alex+github@example.com"
        );
        for bad in [
            "",
            "alex",
            "@example.com",
            "alex@",
            "alex@localhost",
            "a b@x.com",
            "+x@x.com",
            "a@b@x.com",
        ] {
            assert!(
                generate_email(EmailOptions {
                    address: bad.into(),
                    ..Default::default()
                })
                .is_err(),
                "{bad}"
            );
        }
        let catch_all = generate_email(EmailOptions {
            kind: EmailKind::CatchAll,
            domain: "@MyDomain.com".into(),
            ..Default::default()
        })
        .unwrap();
        let (tag, domain) = catch_all.split_once('@').unwrap();
        assert_eq!(domain, "mydomain.com");
        assert_eq!(tag.len(), EMAIL_TAG_LEN);
        assert_eq!(
            generate_email(EmailOptions {
                kind: EmailKind::CatchAll,
                domain: "mydomain.com".into(),
                website: Some("shop.example.co.uk".into()),
                ..Default::default()
            })
            .unwrap(),
            "example@mydomain.com"
        );
        // No usable site name: random.
        let ip = generate_email(EmailOptions {
            kind: EmailKind::CatchAll,
            domain: "mydomain.com".into(),
            website: Some("http://192.168.1.1".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(ip.split_once('@').unwrap().0.len(), EMAIL_TAG_LEN);
        for bad in ["", "localhost", "a..b", "-a.com", "a b.com", "x@y.com"] {
            assert!(
                generate_email(EmailOptions {
                    kind: EmailKind::CatchAll,
                    domain: bad.into(),
                    ..Default::default()
                })
                .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn password_has_every_class() {
        for _ in 0..50 {
            let p = generate_password(PasswordOptions {
                length: 8,
                ..Default::default()
            })
            .unwrap();
            assert_eq!(p.chars().count(), 8);
            assert!(p.chars().any(|c| c.is_ascii_lowercase()));
            assert!(p.chars().any(|c| c.is_ascii_uppercase()));
            assert!(p.chars().any(|c| c.is_ascii_digit()));
            assert!(p.chars().any(|c| !c.is_ascii_alphanumeric()));
            assert!(!p.chars().any(|c| AMBIGUOUS.contains(c)));
        }
        let digits = generate_password(PasswordOptions {
            length: 6,
            lowercase: false,
            uppercase: false,
            digits: true,
            symbols: false,
            avoid_ambiguous: false,
        })
        .unwrap();
        assert!(digits.chars().all(|c| c.is_ascii_digit()));
        assert!(generate_password(PasswordOptions {
            length: 2,
            ..Default::default()
        })
        .is_err());
    }

    fn passphrase_list() -> std::collections::HashSet<&'static str> {
        PASSPHRASE_WORDS.lines().collect()
    }

    #[test]
    fn passphrase_wordlist_is_the_eff_large_list() {
        assert_eq!(PASSPHRASE_WORDS.lines().count(), 7776);
        assert_eq!(passphrase_list().len(), 7776);
        assert!(PASSPHRASE_WORDS
            .lines()
            .all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')));
    }

    #[test]
    fn passphrase_shape() {
        let list = passphrase_list();
        for _ in 0..200 {
            let p = generate_passphrase(6, "|".into());
            let parts: Vec<&str> = p.split('|').collect();
            assert_eq!(parts.len(), 6, "{p}");
            assert_eq!(p.chars().filter(|c| c.is_ascii_digit()).count(), 1, "{p}");
            let mut digit_words = 0;
            for part in parts {
                let word = part.trim_end_matches(|c: char| c.is_ascii_digit());
                digit_words += usize::from(word.len() != part.len());
                assert!(list.contains(word), "{word} is not on the list");
            }
            assert_eq!(digit_words, 1, "{p}");
        }
    }

    #[test]
    fn passphrase_word_count_is_kept_in_range() {
        assert_eq!(generate_passphrase(1, "|".into()).split('|').count(), 4);
        assert_eq!(generate_passphrase(99, "|".into()).split('|').count(), 20);
        assert!(!generate_passphrase(5, "".into()).contains('|'));
    }

    #[test]
    fn passphrase_picks_spread_over_the_whole_list() {
        let mut seen = std::collections::HashSet::new();
        let mut digit_slots = [0u32; 4];
        for _ in 0..5000 {
            let p = generate_passphrase(4, "|".into());
            for (i, part) in p.split('|').enumerate() {
                seen.insert(part.trim_end_matches(|c: char| c.is_ascii_digit()).to_string());
                if part.ends_with(|c: char| c.is_ascii_digit()) {
                    digit_slots[i] += 1;
                }
            }
        }
        // 20000 picks from 7776 words cover about 92 percent of the list.
        assert!(seen.len() > 6000, "only {} different words", seen.len());
        // The digit lands in each position about a quarter of the time (1250 of 5000).
        assert!(digit_slots.iter().all(|&n| (900..1600).contains(&n)), "{digit_slots:?}");
    }

    #[test]
    fn pin_rules() {
        for weak in [
            "0000", "1111", "1234", "4321", "0123", "9876", "1212", "3434", "1122", "1900", "1987",
            "2024", "2099", "2580", "6969", "123456", "654321", "111111", "121212", "123123",
            "112233", "147258", "120007", "903456", "765432", "12341234", "1234567890", "", "12a4",
            "12 34",
        ] {
            assert!(pin_is_weak(weak.into()), "{weak} should be weak");
        }
        for fine in [
            "7302", "1839", "8461", "2190", "0519", "1800", "2100", "583920", "106482", "1205",
            "90817263", "386120795412",
        ] {
            assert!(!pin_is_weak(fine.into()), "{fine} should be fine");
        }
        // Every common PIN is weak and digits only.
        for pin in COMMON_PINS {
            assert!(pin.bytes().all(|b| b.is_ascii_digit()), "{pin}");
            assert!(pin_is_weak(pin.to_string()));
        }
    }

    #[test]
    fn pin_length_bounds() {
        assert_eq!(PinOptions::default().length, 6);
        assert!(PinOptions::default().avoid_weak);
        for length in PIN_MIN_LENGTH..=PIN_MAX_LENGTH {
            for avoid_weak in [true, false] {
                let pin = generate_pin(PinOptions { length, avoid_weak }).unwrap();
                assert_eq!(pin.len(), length as usize);
                assert!(pin.bytes().all(|b| b.is_ascii_digit()), "{pin}");
            }
        }
        for length in [0, 3, 13, 100] {
            assert!(generate_pin(PinOptions {
                length,
                avoid_weak: true
            })
            .is_err());
        }
    }

    #[test]
    fn generated_pins_avoid_weak_ones() {
        for length in [4, 6, 8] {
            for _ in 0..2000 {
                let pin = generate_pin(PinOptions {
                    length,
                    avoid_weak: true,
                })
                .unwrap();
                assert!(!pin_is_weak(pin.clone()), "{pin}");
            }
        }
    }

    #[test]
    fn pin_digits_spread_evenly() {
        // 6000 PINs of 6 digits: each digit about 600 times per position.
        for avoid_weak in [false, true] {
            let mut counts = [[0u32; 10]; 6];
            let mut seen = std::collections::HashSet::new();
            for _ in 0..6000 {
                let pin = generate_pin(PinOptions {
                    length: 6,
                    avoid_weak,
                })
                .unwrap();
                for (i, b) in pin.bytes().enumerate() {
                    counts[i][(b - b'0') as usize] += 1;
                }
                seen.insert(pin);
            }
            for position in counts {
                assert!(
                    position.iter().all(|&n| (450..760).contains(&n)),
                    "{avoid_weak}: {position:?}"
                );
            }
            // 6000 draws from a million: very few repeats.
            assert!(seen.len() > 5950, "{}", seen.len());
        }
        // Weak 4-digit PINs are a small share, so avoiding them keeps nearly all of the space.
        let weak = (0..10_000)
            .filter(|n| pin_is_weak(format!("{n:04}")))
            .count();
        assert!((250..800).contains(&weak), "{weak} weak 4-digit PINs");
    }
}
