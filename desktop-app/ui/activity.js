// "Working in this window starts the time again" (Settings, Auto-lock): keys and clicks in the main window tell Rust
// that the vault is in use, so it doesn't lock while a long note or a new login is typed. Nothing but the fact that
// something happened is sent. Moving the mouse alone does not count.

/** The shortest auto-lock is a minute, so a call every few seconds is enough. */
export const EVERY_MS = 5000;
const EVENTS = ["keydown", "mousedown", "wheel", "touchstart"];

/** Calls `note` for the user's input in `target`, at most every `EVERY_MS`. Events a script made don't count. */
export function watchInput(target, note, now = () => Date.now()) {
  let last = -Infinity;
  const seen = (e) => {
    if (!e.isTrusted) return;
    const at = now();
    // A clock set back must not stop it.
    if (at >= last && at - last < EVERY_MS) return;
    last = at;
    note();
  };
  for (const name of EVENTS) target.addEventListener(name, seen, { capture: true, passive: true });
}
