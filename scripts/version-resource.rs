// Windows version information for the small executables that ship next to Pass.exe
// (pass-native-host.exe, passyble-mcp.exe). Pass.exe gets the same fields from tauri-build
// (desktop-app/src-tauri/tauri.conf.json: productName, bundle.publisher, bundle.copyright).
// Code signing (docs/RELEASING.md in Passyble-Windows) checks ProductName and the versions of every
// signed file, and Windows shows them under the file's Properties, Details.
//
// Included by the crates' build.rs files: `include!("../scripts/version-resource.rs");`, then
// `embed_version_resource("<what the program is>", "<file>.exe");` from `main`.

/// Writes `version.rc` into OUT_DIR and links it into the crate's binaries. Does nothing when the
/// target isn't Windows.
#[allow(dead_code)]
fn embed_version_resource(file_description: &str, original_filename: &str) {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../scripts/version-resource.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let version = std::env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION");
    // 0.2.0 and 0.2.0-beta.1 both become 0,2,0,0.
    let mut numbers = version
        .split(['-', '+'])
        .next()
        .unwrap_or("")
        .split('.')
        .map(|n| n.parse::<u16>().unwrap_or(0));
    let mut next = || numbers.next().unwrap_or(0);
    let (major, minor, patch) = (next(), next(), next());
    let text = |s: &str| s.replace('"', "\"\"");
    let rc = format!(
        r#"#pragma code_page(65001)
1 VERSIONINFO
FILEVERSION {major},{minor},{patch},0
PRODUCTVERSION {major},{minor},{patch},0
FILEFLAGSMASK 0x3f
FILEFLAGS 0x0
FILEOS 0x40004
FILETYPE 0x1
FILESUBTYPE 0x0
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "Sensyble"
      VALUE "FileDescription", "{description}"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "{internal}"
      VALUE "LegalCopyright", "Copyright (C) 2026 Sensyble LLC"
      VALUE "OriginalFilename", "{original}"
      VALUE "ProductName", "Passyble"
      VALUE "ProductVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#,
        description = text(file_description),
        version = text(&version),
        internal = text(original_filename.trim_end_matches(".exe")),
        original = text(original_filename),
    );
    let out = std::path::Path::new(&std::env::var("OUT_DIR").expect("OUT_DIR")).join("version.rc");
    std::fs::write(&out, rc).expect("write version.rc");
    embed_resource::compile(&out, embed_resource::NONE)
        .manifest_optional()
        .expect("compile version.rc");
}
