//! Sharing a Wi-Fi network as a QR code (the `WIFI:` format phone cameras join from), and the QR
//! code's modules for every app to draw. Apps show the code only after a tap, on a screen that
//! blocks screenshots where the platform allows it: it holds the password in clear.

use crate::model::Item;

/// Backslash before each character the `WIFI:` format reserves (`\ ; , : "`).
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | ';' | ',' | ':' | '"') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The `WIFI:` text of a network: `WIFI:T:WPA;S:<ssid>;P:<password>;H:true;;`. `T` is `WPA` for
/// any WPA (WPA3 included: phones pick the version themselves), `WEP`, or `nopass`; a network with
/// an unknown security is `WPA` with a password and `nopass` without one. `P` is left out
/// without a password and `H` unless the network is hidden.
pub fn wifi_qr_text(ssid: &str, password: &str, security: &str, hidden: bool) -> String {
    let t = match security.trim().to_ascii_lowercase().as_str() {
        "wep" => "WEP",
        "none" | "nopass" | "open" => "nopass",
        "wpa" | "wpa2" | "wpa3" => "WPA",
        _ if password.is_empty() => "nopass",
        _ => "WPA",
    };
    let mut out = format!("WIFI:T:{t};S:{};", escape(ssid));
    if t != "nopass" && !password.is_empty() {
        out.push_str(&format!("P:{};", escape(password)));
    }
    if hidden {
        out.push_str("H:true;");
    }
    out.push(';');
    out
}

/// The `WIFI:` text of a Wi-Fi item ([`wifi_qr_text`] of its network and password); `None` for
/// an item without a network name.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn wifi_qr_payload(item: Item) -> Option<String> {
    let wifi = item.wifi.as_ref()?;
    if wifi.ssid.is_empty() {
        return None;
    }
    Some(wifi_qr_text(
        &wifi.ssid,
        &item.password,
        &wifi.security,
        wifi.hidden,
    ))
}

/// A QR code's modules, row by row: `size` rows of `size` modules, `true` for dark. Draw it with
/// a light quiet zone of 4 modules around it.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct QrMatrix {
    pub size: u32,
    /// `size * size` modules, row after row.
    pub modules: Vec<bool>,
}

/// The QR code of `text` (byte mode, error correction level M, the smallest version that fits).
/// `None` if the text is too long for a QR code.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn qr_matrix(text: String) -> Option<QrMatrix> {
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M).ok()?;
    let size = code.width();
    let modules = code
        .to_colors()
        .into_iter()
        .map(|c| c == qrcode::Color::Dark)
        .collect();
    Some(QrMatrix {
        size: u32::try_from(size).ok()?,
        modules,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ItemKind, WifiData};

    #[test]
    fn wifi_text_escapes_reserved_characters() {
        assert_eq!(
            wifi_qr_text("Home", "secret", "wpa2", false),
            "WIFI:T:WPA;S:Home;P:secret;;"
        );
        assert_eq!(
            wifi_qr_text(r#"My;Net,"1":\"#, r#"p;a,s:s"\"#, "wpa3", true),
            r#"WIFI:T:WPA;S:My\;Net\,\"1\"\:\\;P:p\;a\,s\:s\"\\;H:true;;"#
        );
        assert_eq!(wifi_qr_text("Cafe", "", "none", false), "WIFI:T:nopass;S:Cafe;;");
        assert_eq!(wifi_qr_text("Cafe", "x", "none", false), "WIFI:T:nopass;S:Cafe;;");
        assert_eq!(wifi_qr_text("Old", "k", "WEP", false), "WIFI:T:WEP;S:Old;P:k;;");
        assert_eq!(wifi_qr_text("N", "", "", false), "WIFI:T:nopass;S:N;;");
        assert_eq!(wifi_qr_text("N", "p", "", false), "WIFI:T:WPA;S:N;P:p;;");
        // Non-ASCII stays as it is (UTF-8 in the QR code).
        assert_eq!(wifi_qr_text("Café ☕", "ü", "wpa", false), "WIFI:T:WPA;S:Café ☕;P:ü;;");
    }

    #[test]
    fn wifi_payload_of_an_item() {
        let item = Item {
            kind: ItemKind::Wifi,
            password: "pw".into(),
            wifi: Some(WifiData {
                ssid: "Home".into(),
                security: "wpa2".into(),
                hidden: false,
            }),
            ..Default::default()
        };
        assert_eq!(
            wifi_qr_payload(item.clone()).as_deref(),
            Some("WIFI:T:WPA;S:Home;P:pw;;")
        );
        assert_eq!(wifi_qr_payload(Item::default()), None);
        let mut nameless = item;
        nameless.wifi.as_mut().unwrap().ssid.clear();
        assert_eq!(wifi_qr_payload(nameless), None);
    }

    #[test]
    fn qr_matrix_has_the_finder_patterns() {
        let m = qr_matrix("WIFI:T:WPA;S:Home;P:pw;;".into()).unwrap();
        let size = m.size as usize;
        assert!(size >= 21 && (size - 21) % 4 == 0, "{size}");
        assert_eq!(m.modules.len(), size * size);
        let dark = |x: usize, y: usize| m.modules[y * size + x];
        // The top-left finder: a dark 7x7 ring around a light ring around a dark 3x3 square.
        for i in 0..7 {
            assert!(dark(i, 0) && dark(0, i) && dark(i, 6) && dark(6, i));
        }
        assert!(!dark(1, 1) && dark(3, 3));
        assert!(dark(size - 1, 0) && dark(0, size - 1));
        assert!(qr_matrix("x".repeat(8000)).is_none());
    }
}
