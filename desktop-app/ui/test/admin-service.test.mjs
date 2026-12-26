// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// The Team page against what the account service answers (Accounts src/org_api.rs, org_rules.rs). Demo data only.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  accessSummary, activityActor, activityText, csvForService, csvInviteRows, csvPreview, offboardSummary, mergeAccess, orgActivity, orgDepartments, orgPeople, orgVaults, peopleNames, saveAccess,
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
  const view = new Function("t", `return { ${body}, drawTitle() {} };`)((key) => key);
  const names = ["main", "devices", "server-devices", "activity", "generator", "ai", "ssh", "cli"];
  for (const name of ["generator", "activity", "ai", "ssh", "cli", "devices"]) {
    Object.assign(view, {
      page: null, pages: Object.fromEntries(names.map((n) => [n, el()])), pane: el(), title: {}, back: el(), hooks: {},
      devices: {}, activity: part("activity"), generator: part("generator"), aiTools: part("ai"), ssh: part("ssh"), cli: part("cli"), accountDevices: part("devices"),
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

const ana = { account: "acc_ana", role: "manage" };
const bob = (role) => ({ account: "acc_bob", role });
const cy = (role) => ({ account: "acc_cy", role });

test("an access list somebody else changed: the picks stay, the rest follows, and what differs is named", () => {
  const base = [ana, bob("edit"), cy("view")];
  // Bob was taken out meanwhile and Cy's role raised; here Cy was picked to edit and a department added.
  const chosen = [ana, bob("edit"), cy("edit"), { department: "dep_1", role: "fill" }];
  const { access, notes } = mergeAccess(base, chosen, [ana, cy("manage"), { everyone: true, role: "fill" }]);
  assert.deepEqual(access, [ana, cy("edit"), { everyone: true, role: "fill" }, { department: "dep_1", role: "fill" }]);
  assert.deepEqual(notes, {
    "account:acc_bob": { was: "edit" },
    "account:acc_cy": { saved: "manage" },
    "department:dep_1": { saved: null },
    everyone: { was: null },
  });
  assert.deepEqual(mergeAccess(base, chosen, chosen), { access: chosen, notes: {} }, "the same change: nothing differs");
  assert.deepEqual(mergeAccess(base, base, base), { access: base, notes: {} });
});

/** The account service's vaults with their versions, and what the page needs of itself. */
function accessService(vaults, { versions = true } = {}) {
  const stale = new Error("access_changed");
  const lists = structuredClone(vaults);
  const versionOf = (id) => (versions ? JSON.stringify(lists[id]) : undefined);
  const puts = [];
  const service = {
    lists,
    puts,
    loads: 0,
    fail: null,
    state: () => ({
      base: structuredClone(lists),
      version: Object.fromEntries(Object.keys(lists).map((id) => [id, versionOf(id)])),
      sent: {},
    }),
    page: {
      isStale: (e) => e === stale,
      load: async () => {
        service.loads += 1;
        return Object.fromEntries(Object.keys(lists).map((id) => [id, { access: structuredClone(lists[id]), version: versionOf(id) }]));
      },
      sendAll: async (steps) => {
        for (const s of steps) {
          s.start();
          puts.push(s.args);
          if (s.args.accessVersion !== undefined && s.args.accessVersion !== versionOf(s.args.vaultId)) throw stale;
          lists[s.args.vaultId] = s.args.access;
          if (service.fail) throw service.fail;
          s.done();
        }
        return [];
      },
    },
  };
  return service;
}

test("access is saved against the list the dialog was opened with", async () => {
  const s = accessService({ v1: [ana, bob("edit")], v2: [ana] });
  const state = s.state();
  const opened = state.version.v1;
  s.lists.v1 = [ana];
  const chosen = { v1: [ana, bob("edit"), cy("view")], v2: [ana, cy("view")] };
  const r = await saveAccess(state, chosen, s.page);
  assert.equal(s.puts[0].accessVersion, opened);
  assert.deepEqual(r.now.v1.access, [ana], "refused: what is saved now comes back");
  assert.deepEqual(s.lists, { v1: [ana], v2: [ana] }, "nothing was saved");

  // The dialog opened again on the new list saves with its version, and Bob stays out.
  const next = s.state();
  const v1 = mergeAccess(state.base.v1, chosen.v1, r.now.v1.access);
  assert.deepEqual(v1.notes, { "account:acc_bob": { was: "edit" }, "account:acc_cy": { saved: null } });
  assert.deepEqual(await saveAccess(next, { v1: v1.access, v2: chosen.v2 }, s.page), { count: 2, left: [] });
  assert.deepEqual(s.lists, { v1: [ana, cy("view")], v2: [ana, cy("view")] });
});

test("a newer list from this dialog's own save is not somebody else's change", async () => {
  const s = accessService({ v1: [ana], v2: [ana] });
  const state = s.state();
  s.fail = new Error("offline");
  await assert.rejects(saveAccess(state, { v1: [ana, bob("edit")], v2: [ana] }, s.page), /offline/);
  assert.equal(s.loads, 0);
  s.fail = null;
  const r = await saveAccess(state, { v1: [ana, bob("view")], v2: [ana] }, s.page);
  assert.deepEqual(r, { count: 1, left: [] });
  assert.deepEqual(s.lists.v1, [ana, bob("view")]);
  assert.equal(s.puts.length, 3, "refused once, then sent with the new version");
});

test("a service without versions saves as before", async () => {
  const s = accessService({ v1: [ana] }, { versions: false });
  const state = s.state();
  s.lists.v1 = [ana, bob("edit")];
  assert.deepEqual(await saveAccess(state, { v1: [ana, cy("view")] }, s.page), { count: 1, left: [] });
  assert.equal(JSON.stringify(s.puts[0]), JSON.stringify({ vaultId: "v1", access: [ana, cy("view")] }));
  assert.equal(s.loads, 0);
});

test("the Team page passes the list's version on, from the dialog and when a new key is made", () => {
  const admin = read("views/teams-admin.js");
  assert.match(admin, /state\.version\[id\] = v\.access_version;/);
  assert.match(admin, /"org_vault_access", \{ vaultId: vaultId\(v\), access: v\.access, accessVersion: v\.access_version \}/);
  assert.match(admin, /isStale: \(e\) => errorText\(e\) === t\("errors\.teams_access_changed"\)/);
  assert.match(admin, /sel\.setAttribute\("aria-describedby", id\)/);
});
