// Unsaved edits kept on this device (`draft_put` and its commands): the pure part (no DOM, no Tauri).
// Core seals them and keeps only what differs from the item; see docs of `drafts.rs`.

/** A draft is written at most this long after a change. */
export const DRAFT_DELAY_MS = 300;
/** How long a Lock button waits for the last write: a drive that doesn't answer must not hold up a lock. */
export const FLUSH_LIMIT_MS = 800;

/**
 * Keeps one edit's draft: a write shortly after a change, one at a time, each with the id the last one answered.
 * `input()`: the draft now (`DraftInput` without its id), `put(draft)` and `discard(id)`: the commands. A write that
 * fails (locked meanwhile) is left out: the next change tries again.
 */
export class DraftKeeper {
  constructor({ id = "", input, put, discard, delay = DRAFT_DELAY_MS }) {
    Object.assign(this, { id, input, put, discard, delay });
    /** Whether this edit is on disk: a lock doesn't lose it. */
    this.kept = !!id;
    this.waiting = false;
    this.sending = null;
    this.timer = null;
    this.over = false;
  }

  changed() {
    if (this.over) return;
    this.waiting = true;
    if (!this.timer && !this.sending) this.timer = setTimeout(() => this.send(), this.delay);
  }

  /** Writes what wasn't written yet, at once. */
  async flush() {
    if (this.sending) await this.sending;
    if (this.waiting && !this.over) await this.send();
  }

  send() {
    clearTimeout(this.timer);
    this.timer = null;
    this.waiting = false;
    this.sending = (async () => {
      try {
        this.id = (await this.put({ ...this.input(), id: this.id })) || "";
        this.kept = !!this.id;
      } catch {
        // Locked, or a vault that keeps no drafts: the edit goes on without one.
      }
      this.sending = null;
      if (this.waiting) this.changed();
    })();
    return this.sending;
  }

  /** Nothing is written any more; the draft stays. */
  stop() {
    this.over = true;
    clearTimeout(this.timer);
  }

  /** Saved or discarded: the draft goes, also one that is being written right now. */
  async end() {
    this.stop();
    if (this.sending) await this.sending;
    const { id } = this;
    this.id = "";
    this.kept = false;
    if (id) await Promise.resolve(this.discard(id)).catch(() => {});
  }
}

const isObject = (v) => !!v && typeof v === "object" && !Array.isArray(v);
const emptyLike = (v) => (Array.isArray(v) ? [] : typeof v === "string" ? "" : null);

/**
 * `form` with one side of a draft laid over it: `side` has the edited parts' values, `other` the same parts on the
 * other side (a part that is only there is empty on this one). Objects are laid one level down, lists as a whole.
 */
export function layDraft(form, side = {}, other = {}) {
  const out = JSON.parse(JSON.stringify(form));
  for (const key of new Set([...Object.keys(side || {}), ...Object.keys(other || {})])) {
    const [value, there] = [(side || {})[key], (other || {})[key]];
    if (isObject(value) || isObject(there)) {
      const part = isObject(out[key]) ? out[key] : {};
      for (const sub of new Set([...Object.keys(value || {}), ...Object.keys(there || {})])) {
        if (isObject(value) && sub in value) part[sub] = value[sub];
        else delete part[sub];
      }
      out[key] = part;
    } else {
      out[key] = value === undefined ? emptyLike(there) : value;
    }
  }
  return out;
}

export const draftOf = (drafts, itemId) => (itemId && (drafts || []).find((d) => d.item_id === itemId)) || null;

/** The drafts of new items: no item of the list stands for them, so the start page offers them. */
export const newDrafts = (drafts) => (drafts || []).filter((d) => !d.item_id);
