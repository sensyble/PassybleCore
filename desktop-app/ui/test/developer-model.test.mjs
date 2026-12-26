// node --test Core/desktop-app/ui/test/*.test.mjs (Node 22 or later)
// Settings → For developers: the SSH agent's status line, notices, keys line and setup snippets, and
// that the page, the prompt and Settings are wired to each other.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { agentNotices, agentStatus, keysLine, setupSnippets } from "../views/developer-model.js";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");

const windowsHeld = {
  enabled: true, running: true, windows: true, default_held: true, uses_default: false,
  address: "\\\\.\\pipe\\passyble-ssh-agent", default_address: "\\\\.\\pipe\\openssh-ssh-agent",
  locked: false, keys: 2, max_keys: 10,
  setup: { env: "[Environment]::SetEnvironmentVariable(...)", config: "Host *\n    IdentityAgent \"...\"", git: "git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe" },
};

test("the status line follows the switch and the listener", () => {
  assert.deepEqual(agentStatus(null), { key: "developer.ssh_off", params: {}, cls: "" });
  assert.deepEqual(agentStatus({ enabled: false, running: false }), { key: "developer.ssh_off", params: {}, cls: "" });
  assert.equal(agentStatus({ enabled: true, running: false }).key, "developer.ssh_not_running");
  assert.equal(agentStatus({ enabled: true, running: false }).cls, "warn");
  assert.deepEqual(agentStatus(windowsHeld), { key: "developer.ssh_on_at", params: { address: windowsHeld.address }, cls: "ok" });
});

test("notices: the Windows service holding the pipe, no setup needed, or why it didn't start", () => {
  assert.deepEqual(agentNotices({ enabled: false }), []);
  assert.deepEqual(agentNotices(windowsHeld), ["held"]);
  assert.deepEqual(agentNotices({ ...windowsHeld, default_held: false, uses_default: true }), ["uses_default"]);
  assert.deepEqual(agentNotices({ enabled: true, running: false, error: "taken" }), ["error"]);
  assert.deepEqual(agentNotices({ enabled: true, running: false }), []);
  // macOS and Linux have no Windows service.
  assert.deepEqual(agentNotices({ enabled: true, running: true, windows: false, default_held: false }), []);
});

test("the keys line", () => {
  assert.equal(keysLine({ locked: true }).key, "developer.keys_locked");
  assert.equal(keysLine({ locked: false, keys: 0, max_keys: 10 }).key, "developer.keys_none");
  assert.deepEqual(keysLine({ locked: false, keys: 2, max_keys: 10 }), { key: "developer.keys_ready", params: { count: 2 }, plural: true });
  assert.deepEqual(keysLine({ locked: false, keys: 12, max_keys: 10 }), { key: "developer.keys_too_many", params: { count: 12, max: 10 } });
});

test("setup snippets: none needed for Windows OpenSSH on its own pipe, except Git's", () => {
  assert.deepEqual(setupSnippets(windowsHeld).map((s) => s.what), ["env", "config", "git"]);
  assert.equal(setupSnippets(windowsHeld)[0].note, "developer.setup_env_note_windows");
  assert.deepEqual(setupSnippets({ ...windowsHeld, default_held: false, uses_default: true }).map((s) => s.what), ["git"]);
  const unix = setupSnippets({ windows: false, uses_default: false, setup: { env: "export SSH_AUTH_SOCK=x", config: "Host *", git: null } });
  assert.deepEqual(unix.map((s) => s.what), ["env", "config"]);
  assert.equal(unix[0].note, "developer.setup_env_note");
  assert.deepEqual(setupSnippets({}), []);
});

test("every text key the page and prompt use is in en.json", () => {
  const en = JSON.parse(read("../i18n/en.json"));
  const sources = [read("../views/developer.js"), read("../views/developer-model.js"), read("../prompt.js")];
  const keys = new Set();
  for (const src of sources) for (const m of src.matchAll(/"((?:developer|prompt)\.ssh[a-z_]*|developer\.[a-z_]+)"/g)) keys.add(m[1]);
  assert.ok(keys.size > 30, `${keys.size} keys`);
  for (const key of keys) assert.ok(key in en, key);
  assert.deepEqual(Object.keys(en["developer.keys_ready"]), ["one", "other"]);
});

test("Settings opens the SSH agent and command-line pages and the prompt window renders ssh-sign", () => {
  const settings = read("../views/settings.js");
  assert.match(settings, /import \{ DeveloperPage \} from "\.\/developer\.js";/);
  for (const page of ["ssh", "cli"]) {
    assert.match(settings, new RegExp(`${page}: h\\("div", \\{ class: "settings" \\}, \\(this\\.${page} = new DeveloperPage\\("${page}"\\)\\)\\.el\\)`));
    assert.ok(settings.includes(`this.showPage("${page}")`), page);
    assert.ok(settings.includes(`if (page === "${page}" && from !== "${page}") this.${page}.load();`), page);
  }
  const prompt = read("../prompt.js");
  assert.match(prompt, /prompt\.kind === "ssh-sign"\) renderSshSign\(prompt\.data\)/);
  // Esc and closing deny; Deny has the focus.
  assert.match(prompt, /current\.kind === "ssh-sign"\) \{ answer\(\{ decision: "deny" \}\); return; \}/);
  assert.match(prompt, /function renderSshSign[\s\S]*?deny\.focus\(\);\r?\n\}/);
  // "Allow until locked" only for a known program.
  assert.match(prompt, /const untilLock = data\.can_remember/);
  // The Rust side reads the same answers.
  const rust = readFileSync(new URL("../../src-tauri/src/ssh_agent.rs", import.meta.url), "utf8");
  for (const decision of ['"once"', '"until_lock"']) assert.ok(rust.includes(`Some(${decision})`), decision);
});

test("the command-line tool: status line and what the group offers", async () => {
  const { cliActions, cliStatus } = await import("../views/developer-model.js");
  assert.deepEqual(cliStatus(null), { key: "developer.cli_missing", params: {}, cls: "warn" });
  assert.equal(cliStatus({ reach: "path" }).key, "developer.cli_ready");
  assert.deepEqual(cliStatus({ reach: "link", link: "/usr/local/bin/passyble" }), { key: "developer.cli_ready_link", params: { link: "/usr/local/bin/passyble" }, cls: "ok" });
  assert.equal(cliStatus({ reach: "link_missing" }).key, "developer.cli_not_linked");
  assert.equal(cliStatus({ reach: "not_on_path" }).cls, "warn");
  // macOS without the link: Install, and the PATH line instead.
  assert.deepEqual(cliActions({ reach: "link_missing", mac: true, path_line: "export PATH=..." }), { install: true, pathLine: true });
  assert.deepEqual(cliActions({ reach: "link", mac: true, path_line: "export PATH=..." }), { install: false, pathLine: false });
  // Windows when the installer couldn't change PATH: the PowerShell line only.
  assert.deepEqual(cliActions({ reach: "not_on_path", windows: true, path_line: "[Environment]::..." }), { install: false, pathLine: true });
  assert.deepEqual(cliActions({ reach: "missing", mac: true }), { install: false, pathLine: false });
});

test("the cli prompt: Deny by default, the page and prompt keys exist, the Rust side reads the answers", () => {
  const en = JSON.parse(read("../i18n/en.json"));
  const prompt = read("../prompt.js");
  assert.match(prompt, /prompt\.kind === "cli"\) renderCli\(prompt\.data\)/);
  assert.match(prompt, /current\.kind === "cli"\) \{ answer\(\{ decision: "deny" \}\); return; \}/);
  assert.match(prompt, /function renderCli[\s\S]*?deny\.focus\(\);\r?\n\}/);
  // "Allow this terminal until locked" only for a known terminal; adding asks every time.
  assert.match(prompt, /const untilLock = data\.can_remember/);
  const sources = [read("../views/developer.js"), read("../views/developer-model.js"), prompt];
  const keys = new Set();
  for (const src of sources) for (const m of src.matchAll(/"((?:developer|prompt)\.cli[a-z_]*)"/g)) keys.add(m[1]);
  assert.ok(keys.size > 30, `${keys.size} keys`);
  for (const key of keys) assert.ok(key in en, key);
  const rust = readFileSync(new URL("../../src-tauri/src/cli_tool.rs", import.meta.url), "utf8");
  for (const decision of ['"once"', '"until_lock"']) assert.ok(rust.includes(`Some(${decision})`), decision);
  for (const command of ["cli_tool_state", "cli_tool_revoke", "cli_tool_install", "cli_tool_copy"]) {
    assert.ok(read("../views/developer.js").includes(`"${command}"`), command);
  }
});
