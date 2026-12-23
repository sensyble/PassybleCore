//! What is left to do of member changes that lost to a concurrent list.

use crate::share::members::{MemberFile, MembersFile};
use crate::share::{MemberChange, MemberRole, PublicKeys};

/// The changes somebody made to one person, taken together: what they wanted in the end.
#[derive(Default)]
struct Net {
    /// The first change added them, so they weren't in the list it was made in.
    new: bool,
    removed: bool,
    /// Added, after `removed` if both.
    added: Option<PublicKeys>,
    keys: Option<PublicKeys>,
    /// With `added`: the role and group they were added with, or a later one.
    role: Option<MemberRole>,
    group: Option<Option<String>>,
    /// `role` or `group` was changed by itself, not only given when they were added.
    role_changed: bool,
    group_changed: bool,
}

impl Net {
    fn then(&mut self, change: MemberChange, first: bool) {
        match change {
            MemberChange::Add { keys, role, group } => {
                let new = self.new || first;
                *self = Net {
                    new,
                    // Somebody who wasn't there before is just added.
                    removed: self.removed && !new,
                    added: Some(keys),
                    role: Some(role),
                    group: Some(group),
                    ..Net::default()
                };
            }
            MemberChange::ReplaceKeys { keys } if self.added.is_some() => self.added = Some(keys),
            MemberChange::ReplaceKeys { keys } => self.keys = Some(keys),
            MemberChange::SetRole { role, .. } => {
                self.role = Some(role);
                self.role_changed = true;
            }
            MemberChange::SetGroup { group, .. } => {
                self.group = Some(group);
                self.group_changed = true;
            }
            MemberChange::Remove { .. } => {
                *self = Net {
                    new: self.new,
                    removed: true,
                    ..Net::default()
                };
            }
        }
    }
}

/// Splits changes that lost to a concurrent list, in the order they were made, into those to make again
/// on top of `members` and those that no longer make sense. What the winner already has is neither.
///
/// Each person's changes count together: somebody added and removed again stays out, somebody added to
/// view and then allowed to edit is added to edit. In doubt a removal stands: whoever the winner removed
/// doesn't come back through a change made without knowing that.
pub(super) fn classify_lost(
    members: &MembersFile,
    me: &str,
    lost: Vec<MemberChange>,
) -> (Vec<MemberChange>, Vec<MemberChange>) {
    let mut people: Vec<(String, Net)> = Vec::new();
    for change in lost {
        let account = change.account().to_string();
        match people.iter_mut().find(|(a, _)| *a == account) {
            Some((_, net)) => net.then(change, false),
            None => {
                let mut net = Net::default();
                net.then(change, true);
                people.push((account, net));
            }
        }
    }
    let (mut redo, mut dropped) = (Vec::new(), Vec::new());
    for (account, net) in people {
        settle(members, &account, net, &mut redo, &mut dropped);
    }
    let manager = members
        .entry(me)
        .is_some_and(|e| e.role() == MemberRole::Manage);
    if !manager {
        dropped.append(&mut redo);
    }
    (redo, dropped)
}

/// [`classify_lost`] for one person.
fn settle(
    members: &MembersFile,
    account: &str,
    net: Net,
    redo: &mut Vec<MemberChange>,
    dropped: &mut Vec<MemberChange>,
) {
    let entry = members.entry(account);
    let same_keys =
        |e: &MemberFile, k: &PublicKeys| e.enc_pub == k.enc_pub && e.sig_pub == k.sig_pub;
    // A quantum-resistant winner takes new keys only with an X-Wing key.
    let usable = |k: &PublicKeys| !members.is_pq() || k.verified_kem_pub().is_some();
    let set_role = |role| MemberChange::SetRole {
        account: account.to_string(),
        role,
    };
    let set_group = |group| MemberChange::SetGroup {
        account: account.to_string(),
        group,
    };
    let remove = || MemberChange::Remove {
        account: account.to_string(),
    };
    let (mut role, mut group) = (net.role, net.group);
    if let Some(keys) = net.added {
        if !net.removed && entry.is_some_and(|e| same_keys(e, &keys)) {
            // The winner has them already, perhaps with another role: only what was asked for by
            // itself still counts.
            role = role.filter(|_| net.role_changed);
            group = group.filter(|_| net.group_changed);
        } else {
            let again = usable(&keys);
            let add = MemberChange::Add {
                keys,
                role: role.unwrap_or(MemberRole::View),
                group: group.flatten(),
            };
            // The winner still has them as they were before both: out, and in again.
            let still_there = net.removed && entry.is_some();
            if still_there {
                redo.push(remove());
            }
            // Otherwise somebody else removed them as well, or added them with other keys.
            if again && (still_there || (entry.is_none() && !net.removed)) {
                redo.push(add);
            } else {
                dropped.push(add);
            }
            return;
        }
    } else if net.removed {
        if entry.is_some() {
            redo.push(remove());
        }
        return;
    }
    let Some(e) = entry else {
        // The winner removed them.
        dropped.extend(net.keys.map(|keys| MemberChange::ReplaceKeys { keys }));
        dropped.extend(role.map(set_role));
        dropped.extend(group.map(set_group));
        return;
    };
    if let Some(keys) = net.keys.filter(|k| !same_keys(e, k)) {
        let again = usable(&keys);
        let change = MemberChange::ReplaceKeys { keys };
        if again {
            redo.push(change);
        } else {
            dropped.push(change);
        }
    }
    redo.extend(role.filter(|r| *r != e.role()).map(set_role));
    redo.extend(group.filter(|g| *g != e.group).map(set_group));
}

/// Whether `asked` is how `done` left that person, so that asking for it once more would fail: they were
/// just added, or just removed.
pub(super) fn already_done(asked: &MemberChange, done: &[MemberChange]) -> bool {
    let last = done.iter().rfind(|c| c.account() == asked.account());
    let fails_twice = matches!(
        asked,
        MemberChange::Add { .. } | MemberChange::Remove { .. }
    );
    fails_twice && last == Some(asked)
}
