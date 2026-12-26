// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// A Team's policies apply only with Save: the bar says so, and comes along to the Team's other pages. A shared vault's
// page changes access in the same table as the Team's page.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const source = read("../views/teams-admin.js");
const method = (name) => {
  const start = source.search(new RegExp(`^  ${name}\\(`, "m"));
  assert.ok(start > 0, name);
  return source.slice(start, source.indexOf("\n  }\n", start) + 4);
};
function bar() {
  const el = () => ({ hidden: true });
  const toasts = [];
  const v = new Function("t", "toast", `return { ${["unsaved", "paintPolicyBar", "async savePolicies"].map(method).join(",\n")} };`)((k) => k, (x) => toasts.push(x));
  return Object.assign(v, { sectionKey: "policies", change: {}, policyEdit: () => v.change, policyFoot: el(), policyNote: el(), policyDiscard: el(), policySave: el(), toasts, sent: [] });
}

test("quiet on the policies' page, loud with a change, and on every page of the Team then", () => {
  const v = bar();
  v.paintPolicyBar();
  assert.deepEqual([v.policyFoot.hidden, v.policySave.disabled, v.policyDiscard.hidden, v.policyNote.textContent], [false, true, true, ""]);
  v.change = { export_allowed: false };
  v.paintPolicyBar();
  assert.deepEqual([v.policyFoot.hidden, v.policySave.disabled, v.policyDiscard.hidden, v.policyNote.textContent], [false, false, false, "admin.policy_unsaved"]);
  v.sectionKey = "members";
  v.paintPolicyBar();
  assert.deepEqual([v.policyFoot.hidden, v.policyNote.textContent], [false, "admin.policy_unsaved_there"]);
  v.change = {};
  v.paintPolicyBar();
  assert.equal(v.policyFoot.hidden, true, "nothing unsaved: not on the other pages");
  // Not loaded, or a member who can't change them: no bar at all.
  Object.assign(v, { sectionKey: "policies", policyEdit: null });
  v.paintPolicyBar();
  assert.equal(v.policyFoot.hidden, true);
});

test("Save sends the changes once; when it fails they stay unsaved", async () => {
  const v = bar();
  v.change = { send_allowed: false };
  let ok = false;
  v.run = async (cmd, args, done) => { v.sent.push([cmd, args]); assert.equal(v.policySave.disabled, true, "not twice"); if (ok) done(); };
  await Promise.all([v.savePolicies(), v.savePolicies()]);
  assert.deepEqual(v.sent, [["org_policies_set", { change: { send_allowed: false } }]]);
  assert.deepEqual([v.policyFoot.hidden, v.policySave.disabled, v.toasts], [false, false, []]);
  ok = true;
  await v.savePolicies();
  assert.deepEqual([v.toasts, v.unsaved()], [["admin.policy_saved"], false]);
});

test("the note about single sign-on is the last row", () => {
  assert.match(method("policiesGroup"), /later\.push\(settingsRow\("key", t\("admin\.policy_sso_not_ready"\)[\s\S]*\[\.\.\.rows, \.\.\.later\]/);
});

test("Change access on a shared vault's page: only who may, in the Team's own table", async () => {
  const teams = read("../views/teams.js");
  assert.match(teams, /if \(info\.can_manage && org && isOrgManager\(org\.role\)\) \{\n[^\n]*t\("teams\.change_access"\)/);
  assert.match(teams, /new OrgAdminView\(h\("div"\), org, \{[\s\S]*?\}, \{ dialogOnly: true \}\)/);
  const v = new Function("t", "vaultId", `return { ${method("async changeAccess")} };`)((k) => k, (x) => x.id);
  const shown = [];
  Object.assign(v, { load: async () => ({ vaults: [{ id: "a", access: [] }, { id: "b" }] }), accessMatrix: async (x) => shown.push(x) });
  await v.changeAccess("a");
  assert.deepEqual(shown, [[{ id: "a", access: [] }]]);
  // Without the list of who has access there is nothing safe to edit.
  await assert.rejects(v.changeAccess("b"));
});
