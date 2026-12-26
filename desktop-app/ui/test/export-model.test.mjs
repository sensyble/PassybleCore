// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// The pure part of Export: the formats in order, what each needs, and what to say once the file is written.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { exportFormats, exportMessages, exportNeeds } from "../views/export-model.js";

test("formats: encrypted first, then with files, JSON, CSV and CXF", () => {
  assert.deepEqual(exportFormats().map(([key]) => key), ["encrypted", "archive", "json", "csv", "cxf"]);
  assert.ok(exportFormats().every(([, label, text]) => label && text && !label.includes(".") ));
});

test("which formats anybody can read is said before one is picked", () => {
  const names = (protect) => Object.fromEntries(exportFormats(protect).map(([key, label]) => [key, label]));
  assert.equal(names(true).archive, "Encrypted, with files");
  assert.equal(names(false).archive, "With files", "its password turned off");
  const view = readFileSync(new URL("../views/export.js", import.meta.url), "utf8");
  assert.match(view, /exportNeeds\(key, protect\) === "plain" \? h\("span", \{ class: "chip", text: t\("export\.not_encrypted"\) \}\)/);
  assert.match(view, /protect = box\.checked;\n\s+renderChoices\(\);/);
});

test("what each format needs: a file password, or the master password and the plain warnings", () => {
  assert.equal(exportNeeds("encrypted"), "encrypted");
  assert.equal(exportNeeds("archive"), "encrypted");
  assert.equal(exportNeeds("archive", true), "encrypted");
  assert.equal(exportNeeds("archive", false), "plain");
  assert.equal(exportNeeds("encrypted", false), "encrypted");
  for (const f of ["json", "csv", "cxf"]) assert.equal(exportNeeds(f), "plain", f);
});

test("after the export: items, files, files left out, CXF entries left out, the delete reminder", () => {
  assert.deepEqual(exportMessages("json", null), []);
  assert.deepEqual(exportMessages("encrypted", { items: 2, path: "C:/a.pass", encrypted: true }).map((m) => m.text), ["Exported 2 items to C:/a.pass"]);
  const plain = exportMessages("csv", { items: 1, path: "a.csv", encrypted: false });
  assert.deepEqual(plain.map((m) => m.text), ["Exported 1 item to a.csv", "Delete the export (and empty the recycle bin) once you no longer need it."]);

  const archive = exportMessages("archive", { items: 3, path: "a.zip", encrypted: true, files: 4, missing: 1 });
  assert.deepEqual(archive.map((m) => m.kind), ["", "", "warn"]);
  assert.equal(archive[1].text, "The export includes 4 files.");
  assert.equal(archive[2].text, "1 file isn't on this device yet and was left out. Open it once, then export again.");
  assert.equal(exportMessages("archive", { items: 1, path: "a.zip", encrypted: true, files: 0, missing: ["x", "y"] })[1].text,
    "2 files aren't on this device yet and were left out. Open them once, then export again.");
  assert.equal(exportMessages("archive", { items: 1, path: "a.zip", encrypted: false }).at(-1).text,
    "Delete the export (and empty the recycle bin) once you no longer need it.");

  const cxf = exportMessages("cxf", { items: 5, path: "a.json", encrypted: false, skipped: 2 });
  assert.deepEqual(cxf.map((m) => m.kind), ["", "warn", ""]);
  assert.equal(cxf[1].text, "2 entries couldn't be written as CXF and were left out.");
  assert.equal(exportMessages("cxf", { items: 5, path: "a.json", skipped: 0 }).length, 2);
});
