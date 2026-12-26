// Settings → Account → Devices: where the Passyble account is signed in (account_devices.rs), "Add a device" first and
// "Sign out" on every device but this one. Under the list, what to do about a lost one, and what signing out can't do:
// a vault file that is already on the device stays there and still opens with what the device knows. The devices of a
// Passyble Server account are another list (devices.js).

import { confirmDialog, emptyNote, errorText, formatDate, h, icon, invoke, loadingRow, mount, settingsGroup, settingsRow, t, toast } from "../lib.js";
import { openAddDeviceDialog, openChangeDialog } from "./account-keys.js";
import { keepsAccountKey } from "./account-keys-model.js";
import { lastUsedText } from "./devices.js";

/** What each kind of session is called, and its picture. */
const KINDS = {
  computer: ["monitor", t("devices.kind_computer")],
  android: ["phoneApp", t("devices.kind_android")],
  ios: ["phoneApp", t("devices.kind_ios")],
  extension: ["globe", t("devices.kind_extension")],
  web: ["globe", t("devices.kind_web")],
  other: ["monitor", t("devices.kind_other")],
};

/** `[icon, name of the kind]` of a device in the list. */
export const deviceKind = (d) => KINDS[d && d.kind] || KINDS.other;

/** The question before a sign-out: what stops there and what stays. A browser on the account website holds no vault. */
export const signOutText = (d) => (d.kind === "web" ? t("devices.account_sign_out_web") : t("devices.account_sign_out_text"));

export class AccountDevices {
  /** `hooks`: `onSignedOut()` when the service has signed this PC out, `onAccount()` leads to the account's own row. */
  constructor(hooks = {}) {
    this.hooks = hooks;
    this.keys = null;
    this.list = h("div", { class: "set-rows" });
    this.add = h("div", { class: "set-rows" });
    this.lost = h("div");
    this.el = h("div", { class: "col account-devices" });
    this.draw();
  }

  /** The Passyble password's state (`account_keys_status`), which says how a device is added; null while it isn't known. */
  account(status) {
    this.keys = status;
    this.draw();
  }

  draw() {
    mount(this.add, keepsAccountKey(this.keys)
      ? settingsRow("userPlus", t("account_keys.add_device_title"), {
          value: t("devices.add_value"),
          info: t("account_keys.add_device_info"),
          control: h("button", { class: "btn small primary", type: "button", text: t("account_keys.add_device_button"), on: { click: () => openAddDeviceDialog() } }),
        })
      // Without a Passyble password there are no keys to hand over: signing in there is all it takes.
      : settingsRow("userPlus", t("account_keys.add_device_title"), { value: t("devices.add_by_sign_in") }));
    mount(this.el,
      this.signedOut
        ? h("div", { class: "card" }, emptyNote("user", t("account.signed_out"), t("devices.account_signed_out"),
            h("button", { class: "btn primary", type: "button", text: t("devices.to_account"), on: { click: () => this.hooks.onAccount && this.hooks.onAccount() } })))
        : [settingsGroup(null, this.add),
            settingsGroup(t("devices.signed_in_title"), this.list),
            this.lost]);
    mount(this.lost, this.signedOut || this.failed ? null : this.lostGroup());
  }

  /** The two next steps for a device that is gone, and the honest rest. */
  lostGroup() {
    const step = (n, title, text, control = null) => h("li", { class: "start-step" },
      h("span", { class: "start-mark", "aria-hidden": "true" }, String(n)),
      h("div", { class: "grow" }, h("div", { class: "t", text: title }), h("div", { class: "muted small", text })),
      control);
    const password = keepsAccountKey(this.keys)
      ? step(2, t("devices.lost_password"), t("devices.lost_password_text"),
          h("button", { class: "btn small", type: "button", text: t("account_keys.change_button"), on: { click: () => openChangeDialog({
            email: this.keys.email || "",
            onDone: () => this.load(),
          }) } }))
      : null;
    return h("section", { class: "set-group" },
      h("h3", { class: "set-head" }, h("span", { text: t("devices.lost_title") })),
      h("div", { class: "card lost-device" },
        h("ol", { class: "start-steps" }, step(1, t("devices.lost_sign_out"), t("devices.lost_sign_out_text")), password),
        h("p", { class: "note-line" }, icon("alert"), h("span", { text: t("devices.lost_copy") }))));
  }

  async load() {
    const seq = this.seq = (this.seq || 0) + 1;
    if (!this.shown) mount(this.list, loadingRow());
    let r;
    try {
      r = await invoke("account_devices");
    } catch (e) {
      if (seq !== this.seq) return;
      this.shown = false;
      this.failed = true;
      this.draw();
      mount(this.list, settingsRow("alert", t("devices.load_failed"), {
        value: errorText(e),
        control: h("button", { class: "btn small", type: "button", text: t("common.try_again"), on: { click: () => this.load() } }),
      }));
      return;
    }
    if (seq !== this.seq) return;
    this.failed = false;
    this.signedOut = !!(r && r.signed_out);
    this.draw();
    if (this.signedOut) {
      if (this.hooks.onSignedOut) this.hooks.onSignedOut();
      return;
    }
    this.shown = true;
    const devices = (r && r.devices) || [];
    mount(this.list, devices.length ? devices.map((d) => this.row(d)) : settingsRow("monitor", t("devices.none"), {}));
  }

  row(d) {
    const [iconName, kind] = deviceKind(d);
    const name = d.name || t("devices.unnamed");
    const button = d.current ? null : h("button", {
      class: "btn small", type: "button", title: t("devices.sign_out_device", { device: name }),
      on: { click: () => this.signOut(d, button) },
    }, t("devices.sign_out"));
    return settingsRow(iconName, [
      h("span", { class: "ellipsis", text: name, title: name }),
      d.current ? h("span", { class: "chip", text: t("devices.this_device") }) : null,
    ], {
      value: [kind, d.current ? null : lastUsedText(d.last_used_at)].filter(Boolean).join(" · "),
      valueTitle: d.created_at ? t("devices.signed_in_on", { date: formatDate(d.created_at) }) : null,
      control: button,
    });
  }

  async signOut(d, button) {
    const name = d.name || t("devices.unnamed");
    const ok = await confirmDialog({
      title: t("devices.sign_out_title", { device: name }),
      text: signOutText(d),
      confirm: t("devices.sign_out"),
      iconName: "logOut",
      safe: true,
    });
    if (!ok) return;
    button.disabled = true;
    try {
      await invoke("account_device_sign_out", { id: d.id });
      toast(t("devices.signed_out_device", { device: name }));
    } catch (e) {
      toast(errorText(e), "error");
    }
    button.disabled = false;
    this.load();
  }
}
