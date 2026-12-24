// What an import left out, the vault it goes into, files dropped with an item open, and 2FA QR codes from a picture.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const read = (name) => readFileSync(new URL(name, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const part = (code, from, to) => {
  assert.ok(code.includes(from), from);
  return code.slice(code.indexOf(from), code.indexOf(to, code.indexOf(from)));
};
const rust = (name) => read(`../../src-tauri/src/${name}`);

test("an import that left entries out stays on a page that names them", () => {
  const imp = read("../views/import.js");
  const commit = part(imp, "\n  commit(button) {", "\n  }\n");
  assert.match(commit, /if \(this\.leftOut\.length && !this\.destroyed\) \{\s+this\.renderResult\(text, this\.leftOut\);\s+return;/);
  const page = part(imp, "\n  renderResult(text, leftOut) {", "\n  }\n");
  assert.match(page, /leftOutList\(leftOut\)/);
  assert.doesNotMatch(page, /h\("details"/, "the list is open by default");
  assert.match(page, /import\.left_out_copy/);
  assert.match(page, /import_left_out_save/);
  assert.match(page, /import\.delete_exports|import\.left_out_hint/);
});

test("the preview says which vault the import goes into", () => {
  assert.match(part(read("../views/import.js"), "\n  renderPreview(", "\n  commit("), /t\("import\.into", \{ vault: into \}\)/);
  assert.match(part(read("../views/vault.js"), "new ImportView(", "options);"), /vaultName: \(\) =>[^\n]*active_vault_name/);
});

test("files dropped with an item open can be attached, and ignored ones are named", () => {
  const vault = read("../views/vault.js");
  // `listen` hands over the payload itself.
  assert.match(read("../main.js"), /listen\("import-dropped", \((\w+)\) => \{[^}]*importDropped\(\(\1 && \1\.files\) \|\| null\)/);
  const drop = part(vault, "\n  async importDropped(", "\n  }\n");
  assert.match(drop, /if \(files && !files\.length\) \{\s+toast\(t\("main\.drop_folder"\)\)/);
  assert.match(drop, /const section = files && this\.dropSection\(\)/, "an export read from the screen is never attached");
  assert.match(drop, /section\.add\("attachment_add_dropped"\)/);
  assert.match(drop, /files\.length > 1\) toast\(t\("main\.drop_ignored"/);
  const ask = part(vault, "function askDropped(", "\n}\n");
  assert.match(ask, /if \(dropAsked\) dropAsked\.close\(\);/, "the answer is about the files last dropped");
  assert.ok(ask.indexOf('t("common.cancel")') < ask.indexOf('t("import.import")'));
  assert.ok(ask.indexOf('t("import.import")') < ask.lastIndexOf("attach));"));
});

test("the window never names a path, and a dropped file is taken once", () => {
  assert.match(rust("attachments.rs"), /pub async fn attachment_add_dropped\(app: AppHandle, id: String\)/);
  assert.match(rust("attachments.rs"), /let paths = crate::import::take_dropped\(\);/);
  assert.match(rust("import.rs"), /"files": names/);
});

test("where the screen can't be read, a picture or the clipboard gives the 2FA code", () => {
  const editor = read("../views/editor.js");
  const buttons = part(editor, "this.totpScanBtns = onWindows()", "this.totpChoices");
  assert.match(buttons, /"totp_qr_from_file"[^\n]*server\.qr_from_picture/);
  assert.match(buttons, /"totp_qr_from_clipboard"[^\n]*server\.qr_from_clipboard"/);
  const scan = part(editor, "\n  async scanTotp(cmd) {", "\n  }\n");
  assert.match(scan, /if \(!found\) \{\s+this\.checkTotp\(\);/, "a cancelled dialog isn't an error");
  const help = read("../views/help.js");
  assert.match(help, /onWindows\(\)\s+\? t\("help\.totp_scan", \{ button: t\("editor\.scan_qr"\) \}\)\s+: t\("help\.totp_picture"/);
});

test("no text sends a Mac to a Windows shortcut for the clipboard", () => {
  for (const lang of ["en", "de", "es", "fr", "hi", "id", "ja", "ko", "zh-CN"]) {
    const texts = JSON.parse(read(`../i18n/${lang}.json`));
    for (const key of ["errors.no_clipboard_picture_other", "server.qr_from_clipboard_other", "signin.qr_clipboard_other", "help.totp_picture"]) {
      assert.ok(texts[key], `${lang} ${key}`);
      assert.doesNotMatch(texts[key], /\bWin\b/, `${lang} ${key}`);
    }
  }
});
