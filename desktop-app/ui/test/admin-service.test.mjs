// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// The Team page against what the account service answers (Accounts src/org_api.rs, org_rules.rs). Demo data only.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  accessSummary, activityActor, activityText, csvForService, csvInviteRows, csvPreview, offboardSummary, orgActivity, orgDepartments, orgPeople, orgVaults, peopleNames,
} from "../views/admin-model.js";
import { savedRequest, saveRequest } from "../views/teams-model.js";

const read = (name) => readFileSync(fileURLToPath(new URL(`../${name}`, import.meta.url)), "utf8").replace(/\r\n/g, "\n");

const MEMBERS = {
  members: [
    { member_id: "mem_1", account_id: "acc_ann", email: "ann@example.com", role: "owner", status: "active", joined_at: 1, keys: "confirmed", fingerprint: "aa11", departments: ["dep_1"] },
    { member_id: "mem_2", account_id: "acc_bob", email: "bob@example.com", role: "member", status: "active", keys: "pending", fingerprint: "bb22", departments: [] },
    { member_id: "mem_3", account_id: "acc_cy", email: "cy@example.com", role: "member", status: "active", keys: "none", fingerprint: null, departments: [] },
    { member_id: "mem_4", account_id: null, email: "dee@example.com", role: "admin", status: "invited", invite_expires_at: 99 },
  ],
};

test("members and invitations come in one list, the keys' state as a word", () => {
  const { members, invites } = orgPeople(MEMBERS);
  assert.deepEqual(members.map((m) => [m.account_id, m.keys.confirmed, m.keys.published]), [["acc_ann", true, true], ["acc_bob", false, true], ["acc_cy", false, false]]);
  assert.equal(members[1].keys.fingerprint, "bb22");
  assert.deepEqual(invites, [{ invite_id: "mem_4", email: "dee@example.com", role: "admin", sent_at: null, expires_at: 99 }]);
  assert.deepEqual(peopleNames(MEMBERS), { acc_ann: "ann@example.com", acc_bob: "bob@example.com", acc_cy: "cy@example.com" });
  // The older form keeps working.
  const old = orgPeople({ members: [{ account_id: "a", keys: { confirmed: true, published: true, fingerprint: "x" } }], invites: [{ invite_id: "i" }] });
  assert.equal(old.members[0].keys.fingerprint, "x");
  assert.equal(old.invites.length, 1);
  assert.deepEqual(orgPeople(null), { members: [], invites: [] });
});

test("departments and who has access to a vault", () => {
  const departments = [{ id: "dep_1", name: "Design", members: ["acc_ann"] }];
  assert.deepEqual(orgDepartments({ departments }), departments);
  assert.deepEqual(orgDepartments(departments), departments);
  assert.deepEqual(orgDepartments(null), []);
  const [known, unknown] = orgVaults({ vaults: [{ id: "shv_1", label: "Design", grants: [{ department: "dep_1", role: "edit" }] }, { id: "shv_2", label: "Ops", grants: null }] });
  assert.ok(accessSummary(known.access, "team"));
  assert.equal(unknown.access, null, "not told: nothing to edit, saving would replace it");
  assert.match(read("views/teams-admin.js"), /v\.access \? rowButton\(t\("admin\.access"\)/);
});

test("activity reads as sentences, anything else as a title, and never as a code", () => {
  const vaults = [{ id: "shv_1", label: "Design" }];
  const departments = [{ id: "dep_1", name: "Studio" }];
  const { events } = orgActivity({ events: [
    { ts: 5, event: "org_vault_created", actor: "ann@example.com", vault: "shv_1", detail: {} },
    { ts: 4, event: "group_role_changed", actor: "ann@example.com", target: "bob@example.com", detail: { role: "admin" } },
    { ts: 3, event: "org_department_member_added", actor: "ann@example.com", target: "cy@example.com", detail: { department: "dep_1" } },
    { ts: 2, event: "org_vault_deleted", actor: "ann@example.com", vault: "shv_gone", detail: null },
    { ts: 1, event: "org_something_new", actor: "ann@example.com" },
  ] }, { vaults, departments });
  const texts = events.map(activityText);
  assert.ok(texts[0].includes("ann@example.com") && texts[0].includes("Design"));
  assert.ok(texts[1].includes("bob@example.com"));
  assert.ok(texts[2].includes("cy@example.com"));
  assert.equal(activityActor(events[2]), "ann@example.com");
  assert.equal(activityActor(events[0]), "", "the sentence names them already");
  assert.ok(texts[3] && !texts[3].includes("shv_"));
  for (const text of texts) assert.doesNotMatch(text, /org_|group_|undefined|null/);
  assert.equal(events[0].at, 5);
});

test("activity as the app passes it on: an event without a sentence says what it was, who and whom", () => {
  const { events } = orgActivity({ events: [
    { ts: 9, at: 9, event: "org_vault_renamed", action: "org_vault_renamed", actor: "ann@example.com", vault: "shv_1", target: null, data: { label: "Studio" } },
    { ts: 8, at: 8, event: "group_invite_resent", action: "group_invite_resent", actor: "ann@example.com", target: "dee@example.com", data: null },
    { ts: 7, at: 7, event: "org_keys_uploaded", action: "org_keys_uploaded", actor: "bob@example.com", data: {} },
    { ts: 6, at: 6, event: "org_vault_created", action: "vault.created", actor: "ann@example.com", target: "Design", data: null },
    { ts: 5, at: 5, event: "org_vault_deleted", action: "vault.deleted", actor: "ann@example.com", target: null, data: null },
    { ts: 4, at: 4, event: "org_brand_new", action: "org_brand_new", actor: "ann@example.com" },
  ] });
  const texts = events.map(activityText);
  assert.ok(texts[0].includes("Studio") && texts[1].includes("dee@example.com") && texts[3].includes("Design"));
  assert.equal(activityActor(events[0]), "ann@example.com");
  assert.equal(activityActor(events[2]), "bob@example.com");
  const other = texts[5];
  for (const text of texts.slice(0, 5)) assert.notEqual(text, other, "only an unknown event is \"other\"");
  for (const text of texts) assert.doesNotMatch(text, /org_|group_|undefined|null|: $/);
});

test("an offboarding keeps what is left to do, and an older answer has nothing left", () => {
  const left = offboardSummary({ rotated: ["Design"], failed: [{ vault: "Ops", vault_id: "v", error: "offline" }], waiting: ["Finance"], needs_compare: [{ account: "acc_bob" }], change_passwords: [] });
  assert.deepEqual([left.failed.length, left.waiting, left.compare.length], [1, ["Finance"], 1]);
  const old = offboardSummary({ rotated: [] });
  assert.deepEqual([old.failed, old.waiting, old.compare], [[], [], []]);
});

test("the text about a copied vault names the folder of its attached files", () => {
  for (const l of ["en", "de", "es", "fr", "hi", "id", "ja", "ko", "zh-CN"]) {
    const text = JSON.parse(read(`i18n/${l}.json`))["settings.note_copied"];
    assert.ok(text.includes("{path}") && text.includes("{old}.files"), l);
  }
});

test("\"Show more\" only while a page came back full", () => {
  const page = (n) => ({ events: Array.from({ length: n }, (_, i) => ({ ts: 1000 - i, event: "sign_in" })) });
  assert.equal(orgActivity(page(3)).next, null);
  assert.equal(orgActivity(page(50)).next, 951);
  assert.equal(orgActivity({ events: [{ action: "member.left" }], next: 7 }).next, 7);
  assert.deepEqual(orgActivity(null), { events: [], next: null });
});

test("the invite file: the service's answer per line, and the file it gets", () => {
  const rows = csvInviteRows("name,role,email,departments\nBo,admin,bo@example.com,Design;Ops\nCy,boss,cy@example.com,\nDee,member,dee@example.com,");
  assert.deepEqual(rows.map((r) => r.problem || null), [null, "bad_role", null]);
  // Columns in the service's order, whatever the file's were; a line refused here isn't sent.
  assert.equal(csvForService(rows), "email,role,departments\nbo@example.com,admin,Design|Ops\ndee@example.com,member,".replace("Design|Ops", '"Design|Ops"'));
  assert.equal(csvForService([]), "");
  const p = csvPreview(rows, { rows: [
    { line: 2, input: "bo@example.com", invite: { email: "bo@example.com" }, problem: "already_member" },
    { line: 3, input: "dee@example.com", invite: { email: "dee@example.com" }, problem: null },
  ], seats_short: 2 });
  assert.deepEqual(p.rows.map((r) => r.state), ["exists", "bad_role", "invite"]);
  assert.equal(p.invite, 1);
  assert.equal(p.short, 2);
  for (const r of p.rows) assert.doesNotMatch(r.text, /_/);
});

test("a recovery request stays until it is done, also after a restart, per account", () => {
  const data = new Map();
  const storage = { getItem: (k) => data.get(k) ?? null, setItem: (k, v) => data.set(k, v), removeItem: (k) => data.delete(k) };
  const day = 86400000;
  saveRequest("vault", "acc_ann", { requestId: "r1", org: "o", code: "12 34" }, storage, 0);
  assert.equal(savedRequest("vault", "acc_ann", storage, day).requestId, "r1");
  assert.equal(savedRequest("vault", "acc_bob", storage, day), null);
  assert.equal(savedRequest("key", "acc_ann", storage, day), null);
  assert.equal(savedRequest("vault", "acc_ann", storage, 31 * day), null);
  saveRequest("vault", "acc_ann", null, storage);
  assert.equal(savedRequest("vault", "acc_ann", storage, day), null);
  assert.equal(savedRequest("vault", "x", { getItem() { throw new Error("off"); } }), null);
  // "New request" forgets the old one only once the new one was sent.
  assert.doesNotMatch(read("views/teams-recovery.js"), /new_request[^\n]*pending = null/);
  assert.doesNotMatch(read("views/account-reset.js"), /new_request[^\n]*pending = null/);
});

test("admin recovery rows read the command's `{ orgs, log }`", () => {
  assert.match(read("views/teams.js"), /\(status && status\.orgs\) \|\| \[\]/);
});

test("a Settings page opened directly loads its content", () => {
  const source = read("views/settings.js");
  assert.match(source, /this\.page = null;\n    this\.showPage\(page\);/);
  const start = source.indexOf("\n  showPage(page) {") + 1;
  const body = source.slice(start, source.indexOf("\n  }\n", start) + 5);
  const loaded = [];
  const part = (name) => ({ load: () => loaded.push(name) });
  const el = () => ({ hidden: true, focus() {}, querySelector: () => null });
  const view = new Function("t", `return { ${body} };`)((key) => key);
  const names = ["main", "security", "devices", "activity", "help", "generator", "ai", "developer"];
  for (const name of ["generator", "activity", "ai", "developer"]) {
    Object.assign(view, {
      page: null, pages: Object.fromEntries(names.map((n) => [n, el()])), pane: el(), title: {}, back: el(), hooks: {}, syncActions() {},
      devices: {}, activity: part("activity"), generator: part("generator"), aiTools: part("ai"), developer: part("developer"),
    });
    view.showPage(name);
    assert.deepEqual(loaded.splice(0), [name]);
    view.showPage(name);
    assert.deepEqual(loaded.splice(0), [], "not again while it is open");
  }
});

test("a Team's page: sections in the sidebar, who waits first, and what the buttons do said before", () => {
  const admin = readFileSync(new URL("../views/teams-admin.js", import.meta.url), "utf8");
  const render = admin.slice(admin.indexOf("  render() {"), admin.indexOf("  waitingGroup(d) {"));
  assert.match(render, /\["overview", [^\n]*\[this\.waitingGroup\(d\), this\.recoveryWaits, this\.orgGroup/);
  assert.match(render, /this\.family \? null : \["departments"/);
  assert.match(render, /this\.hooks\.onSections\(/);
  assert.match(admin, /settingsRow\("users", t\("admin\.access_matrix"\), \{\s+value: t\("admin\.access_matrix_sub"\)/);
  assert.match(admin, /effect: t\("admin\.confirm_effect"/);
  const teams = readFileSync(new URL("../views/teams.js", import.meta.url), "utf8");
  assert.match(teams, /if \(this\.hooks\.onSections\) this\.hooks\.onSections\(null\);/, "leaving gives the item list back");
  const view = readFileSync(new URL("../views/vault.js", import.meta.url), "utf8");
  assert.match(view, /this\.teamsView\.focus\(\);/, "out of the search box");
});
