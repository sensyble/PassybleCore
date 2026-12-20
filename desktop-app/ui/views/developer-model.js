// Settings → Developer, without the DOM: what the SSH agent row says, which notices show and which
// setup lines are offered, from `ssh_agent_state` (ssh_agent.rs). Tested in ui/test/developer-model.test.mjs.

/** The switch row's line under "SSH agent": `{ key, params, cls }` for t(). */
export function agentStatus(s) {
  if (!s || !s.enabled) return { key: "developer.ssh_off", params: {}, cls: "" };
  if (!s.running) return { key: "developer.ssh_not_running", params: {}, cls: "warn" };
  return { key: "developer.ssh_on_at", params: { address: s.address || "" }, cls: "ok" };
}

/**
 * The notices under the switch, in order: `held` (Windows' service holds the OpenSSH pipe, so
 * Passyble uses its own; with how to stop it and Try again), `uses_default` (Windows OpenSSH
 * needs no setup), `error` (it couldn't start).
 */
export function agentNotices(s) {
  if (!s || !s.enabled) return [];
  const out = [];
  if (!s.running) {
    if (s.error) out.push("error");
    return out;
  }
  if (s.windows && s.default_held) out.push("held");
  if (s.uses_default) out.push("uses_default");
  return out;
}

/** The keys line: `{ key, params }` for t() / tn() (`count` means a plural). */
export function keysLine(s) {
  if (!s || s.locked) return { key: "developer.keys_locked", params: {} };
  if (!s.keys) return { key: "developer.keys_none", params: {} };
  if (s.keys > s.max_keys) return { key: "developer.keys_too_many", params: { count: s.keys, max: s.max_keys } };
  return { key: "developer.keys_ready", params: { count: s.keys }, plural: true };
}

/**
 * The setup snippets to show: `{ what, title, note, text }` (keys of t()). On Windows with the
 * OpenSSH pipe in use, the environment variable and config lines aren't needed: only Git's.
 */
export function setupSnippets(s) {
  if (!s || !s.setup) return [];
  const out = [];
  if (!s.uses_default) {
    out.push({ what: "env", title: "developer.setup_env", note: s.windows ? "developer.setup_env_note_windows" : "developer.setup_env_note", text: s.setup.env });
    out.push({ what: "config", title: "developer.setup_config", note: "developer.setup_config_note", text: s.setup.config });
  }
  if (s.setup.git) out.push({ what: "git", title: "developer.setup_git", note: "developer.setup_git_note", text: s.setup.git });
  return out;
}
