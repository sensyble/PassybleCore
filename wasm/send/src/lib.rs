//! What the page behind a secure send link needs, and nothing else: a recipient downloads this
//! instead of the whole browser vault. The format is pass-core's (`send.rs`).

use pass_core::SendKind;
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

fn js_error(e: pass_core::PassError) -> JsError {
    JsError::new(&e.to_string())
}

/// `{"max_views", "has_password", ...}` as JSON, from a send's metadata. Throws on metadata this
/// version can't read.
#[wasm_bindgen(js_name = sendInfo)]
pub fn send_info(meta: String) -> Result<String, JsError> {
    let info = pass_core::send_info(meta).map_err(js_error)?;
    Ok(serde_json::to_string(&info)?)
}

/// The password proof the service asks for before it hands out the content.
#[wasm_bindgen(js_name = sendPasswordAuth)]
pub fn send_password_auth(meta: String, password: String) -> Result<String, JsError> {
    pass_core::send_password_auth(meta, password).map_err(js_error)
}

/// An opened send.
#[wasm_bindgen]
pub struct Content {
    text: bool,
    name: String,
    data: Zeroizing<Vec<u8>>,
}

#[wasm_bindgen]
impl Content {
    /// A text, not a file.
    #[wasm_bindgen(getter, js_name = isText)]
    pub fn is_text(&self) -> bool {
        self.text
    }

    /// The file name; empty for a text.
    #[wasm_bindgen(getter)]
    pub fn name(&self) -> String {
        self.name.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn data(&self) -> Vec<u8> {
        self.data.to_vec()
    }
}

/// Opens a send with the link key (the address's fragment) and its password, if it has one.
#[wasm_bindgen(js_name = sendOpen)]
pub fn send_open(
    ciphertext: Vec<u8>,
    meta: String,
    mut key: String,
    password: Option<String>,
) -> Result<Content, JsError> {
    let opened = pass_core::send_open(ciphertext, meta, key.clone(), password);
    key.zeroize();
    let content = opened.map_err(js_error)?;
    Ok(Content {
        text: content.kind == SendKind::Text,
        name: content.name,
        data: Zeroizing::new(content.data),
    })
}

#[cfg(test)]
mod tests {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
    use serde_json::Value;

    /// pass-core's own vectors open through this API: texts, files, with and without a password.
    #[test]
    fn opens_the_core_vectors() {
        let vectors: Vec<Value> = serde_json::from_str(include_str!(
            "../../../core/tests/send_vectors.json"
        ))
        .unwrap();
        assert!(!vectors.is_empty());
        for v in vectors {
            let s = |k: &str| v[k].as_str().map(str::to_owned);
            let meta = s("meta").unwrap();
            let info: Value =
                serde_json::from_str(&super::send_info(meta.clone()).ok().unwrap()).unwrap();
            assert_eq!(info["max_views"], v["max_views"]);
            assert_eq!(info["has_password"], !v["password"].is_null());
            if let Some(password) = s("password") {
                let auth = super::send_password_auth(meta.clone(), password).ok();
                assert_eq!(auth, s("password_auth"));
            }
            let content = super::send_open(
                B64.decode(s("ciphertext").unwrap()).unwrap(),
                meta,
                s("link_key").unwrap(),
                s("password"),
            )
            .ok()
            .unwrap();
            assert_eq!(content.is_text(), v["kind"] == "text");
            assert_eq!(content.name(), s("name").unwrap());
            assert_eq!(content.data(), B64.decode(s("data").unwrap()).unwrap());
        }
    }
}
