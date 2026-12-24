//! The integration tests in one binary, one module per area: `cargo test -p pass-wasm --test it host::`.
//! `tests/kdf.rs` has a binary of its own (the Argon2id runner it swaps is global).

mod account;
mod drafts;
#[cfg(not(target_arch = "wasm32"))]
mod drive;
mod edit;
mod host;
mod teams;
mod typed;
#[cfg(target_arch = "wasm32")]
mod web;
