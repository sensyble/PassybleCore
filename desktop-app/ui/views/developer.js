// Settings → Developer: Passyble's SSH agent (ssh_agent.rs). The switch starts and stops it at once;
// the page shows where it listens, how many keys it offers, how to point SSH clients and Git at it,
// and the programs allowed until Passyble locks (with Revoke). Off by default.

import { agoText, errorText, h, icon, invoke, listen, mount, settingsGroup, settingsRow, t, tn, toast } from "../lib.js";
import { agentNotices, agentStatus, keysLine, setupSnippets } from "./developer-model.js";

const rowButton = (iconName, label, onClick, cls = "") =>
  h("button", { class: `btn small ${cls}`.trim(), type: "button", on: { click: onClick } }, iconName ? icon(iconName) : null, label);

export class DeveloperPage {
  constructor() {
    this.el = h("div", { class: "col developer" });
    this.unlisten = null;
  }

  async load(state = null) {
    if (!this.unlisten) {
      listen("ssh-activity", () => { if (this.el.isConnected && !this.el.closest("[hidden]")) this.load(); })
        .then((u) => { this.unlisten = u; })
        .catch(() => {});
    }
    let s = state;
    if (!s) {
      try {
        s = await invoke("ssh_agent_state");
      } catch (e) {
        mount(this.el, h("div", { class: "banner error", text: errorText(e) }));
        return;
      }
    }
    mount(this.el, this.agentGroup(s), s.enabled ? this.setupGroup(s) : null, s.enabled ? this.grantsGroup(s) : null);
  }

  act(command, args) {
    return invoke(command, args).then((s) => this.load(s)).catch((e) => toast(errorText(e), "error"));
  }

  agentGroup(s) {
    const toggle = h("input", { type: "checkbox", checked: !!s.enabled, on: { change: () => this.act("ssh_agent_set", { enabled: toggle.checked }) } });
    const status = agentStatus(s);
    const keys = keysLine(s);
    const rows = [
      settingsRow("key", t("developer.ssh_agent"), {
        value: t(status.key, status.params),
        valueClass: status.cls,
        info: t("developer.ssh_agent_info"),
        control: toggle,
      }),
    ];
    for (const notice of agentNotices(s)) {
      if (notice === "error") {
        rows.push(h("div", { class: "banner error row" },
          h("span", { class: "grow", text: s.error }),
          rowButton("retry", t("developer.try_again"), () => this.act("ssh_agent_restart"))));
      } else if (notice === "held") {
        rows.push(h("div", { class: "banner warn col" },
          h("span", { text: t("developer.default_held", { pipe: s.default_address || "" }) }),
          h("span", { class: "hint", text: t("developer.stop_service") }),
          h("code", { class: "mono selectable", text: "Stop-Service ssh-agent; Set-Service ssh-agent -StartupType Disabled" }),
          h("div", { class: "row" }, h("span", { class: "spacer" }), rowButton("retry", t("developer.try_again"), () => this.act("ssh_agent_restart")))));
      } else if (notice === "uses_default") {
        rows.push(h("div", { class: "banner ok-banner", text: t("developer.uses_default") }));
      }
    }
    if (s.enabled) {
      rows.push(settingsRow(s.locked ? "lock" : "key", keys.plural ? tn(keys.key, keys.params.count) : t(keys.key, keys.params), {
        value: t("developer.keys_hint"),
      }));
      if (s.address) {
        rows.push(settingsRow("link", t("developer.address"), {
          value: s.address,
          control: rowButton("copy", t("common.copy"), () => this.copy("address")),
        }));
      }
    }
    return settingsGroup(t("developer.ssh_agent"), rows, { info: t("developer.ssh_agent_info") });
  }

  copy(what) {
    invoke("ssh_agent_copy", { what }).then(() => toast(t("developer.copied"))).catch((e) => toast(errorText(e), "error"));
  }

  setupGroup(s) {
    const snippets = setupSnippets(s);
    if (!snippets.length) return null;
    const rows = snippets.map((sn) => h("div", { class: "col ai-snippet" },
      h("div", { class: "row" }, h("span", { class: "label grow", text: t(sn.title) }), rowButton("copy", t("common.copy"), () => this.copy(sn.what))),
      h("pre", { class: "mono selectable ai-code", text: sn.text }),
      h("span", { class: "hint", text: t(sn.note) })));
    return settingsGroup(t("developer.setup"), [h("div", { class: "col ai-setup" }, rows)]);
  }

  grantsGroup(s) {
    const grants = s.grants || [];
    const rows = grants.length
      ? grants.map((g) => settingsRow("lockOpen", g.key_title, {
          value: t("developer.grant_value", { program: g.program, when: agoText(g.granted_at) }),
          control: rowButton(null, t("developer.revoke"), () => invoke("ssh_agent_revoke", { fingerprint: g.fingerprint, programKey: g.program_key })
            .then(() => this.load())
            .catch((e) => toast(errorText(e), "error"))),
        }))
      : [settingsRow("shield", t("developer.no_grants"), { value: t("developer.no_grants_hint") })];
    return settingsGroup(t("developer.grants"), rows);
  }
}
