# Passyble's SSH agent

Passyble can act as your SSH agent: `ssh`, `scp`, `git` and `ssh-keygen -Y sign` (Git commit signing) use the SSH
keys you keep in Passyble, and you approve each use. The private keys never leave Passyble: SSH clients get the
public keys and signatures only.

This page is the user guide (sections 1 to 3) and the design (sections 4 to 7). It is off until you turn it on.

## 1. Turn it on

1. Add or import an SSH key (New item, SSH key). Passyble signs with ed25519 and ECDSA P-256 keys. P-384 and P-521
   keys are stored, shown and exported, but not offered to SSH clients yet. RSA keys are stored, shown and exported as
   your data, but never offered: Passyble uses no RSA (it never generates RSA keys or signs with them), and the
   editor suggests generating an Ed25519 key instead.
2. In the key's editor, turn on **Use with SSH agent**.
3. Open **Settings → For developers** and turn on **SSH agent**. The page shows where it listens and how many keys are
   ready. Passyble offers at most 10 keys, since SSH servers count every key tried (6 by default).

### Windows

Passyble takes Windows OpenSSH's own pipe, `\\.\pipe\openssh-ssh-agent`, when it is free. Then `ssh`, `scp` and
`sftp` from Windows OpenSSH (`C:\Windows\System32\OpenSSH`) use Passyble with no setup.

The pipe is not free while Windows' **OpenSSH Authentication Agent** service runs. Passyble then listens on
`\\.\pipe\passyble-ssh-agent` and the page says so. Either:

* stop the service (Services, OpenSSH Authentication Agent, Stop, startup type Disabled; or, in PowerShell as
  administrator, `Stop-Service ssh-agent; Set-Service ssh-agent -StartupType Disabled`), then select **Try again**
  in Settings → For developers; Passyble never changes the service itself, it only reads whether it runs; or
* point your clients at Passyble's pipe: set `SSH_AUTH_SOCK` for your user (the page has the PowerShell line) or add
  `IdentityAgent` to `%USERPROFILE%\.ssh\config` (the page has the lines; note that ssh_config needs the pipe's
  backslashes doubled).

**Git for Windows** comes with its own `ssh.exe`, which can't use named pipes. Make Git use Windows OpenSSH:

```
git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe
```

### macOS and Linux

Passyble listens on `~/.passyble/ssh-agent.sock` (macOS) or `$XDG_RUNTIME_DIR/passyble/ssh-agent.sock` (Linux;
`~/.passyble/ssh-agent.sock` without a runtime folder). Point your clients at it, either for every program in your
shell profile:

```
export SSH_AUTH_SOCK="$HOME/.passyble/ssh-agent.sock"
```

or for `ssh` only, in `~/.ssh/config`:

```
Host *
    IdentityAgent "~/.passyble/ssh-agent.sock"
```

Settings → For developers shows the exact path and copies the lines.

## 2. Approving a request

When a program asks to sign, Passyble asks you first:

* the key (its title and SHA256 fingerprint, and its shared vault, if it is in one);
* the program (`ssh.exe`, and what started it, such as `git.exe`) and its path;
* the server's host key fingerprint and the user name, when the client says them (OpenSSH 8.9 and later); or the
  purpose of an `ssh-keygen -Y sign` signature (`git` for commits, `file`);
* a warning when the request comes through agent forwarding, from another computer.

**Deny** is the default. **Allow once** signs this time. **Allow until locked** lets this program sign with this key
without asking until Passyble locks; Settings → For developers lists these grants with **Revoke**. A program Passyble
can't identify gets no "until locked" choice. Neither does a request through agent forwarding: it asks every time,
even when the program has a grant, because another computer is asking (OpenSSH 8.9 and later say so).

The first approval after each unlock also asks for Windows Hello (Touch ID on a Mac), or the master password where
that isn't set up. Closing the prompt or not answering within 2 minutes counts as Deny. After three denials of one
program within 2 minutes, its requests are refused without asking until that time has passed.

While Passyble is locked, SSH clients see no keys. A sign request for a key the client knows (from a `.pub` file)
brings up the unlock first.

## 3. What it does not do

* It never adds, removes or locks keys for SSH clients (`ssh-add` with a key file, `ssh-add -D`, `ssh-add -x`): those
  requests fail. Keys are added in Passyble.
* Keys of a shared vault where you may fill but not see secrets (fill-only members) are not offered, nor are keys of
  a vault opened through emergency access. View and edit members' keys are offered, and the prompt names the vault.
* Read-only mode (an app below the minimum version) signs nothing.
* No RSA signatures (`ssh-rsa`, `rsa-sha2-256`, `rsa-sha2-512`), now or later: Passyble uses no RSA. Use an Ed25519
  key (or ECDSA P-256 where a server requires a NIST curve).

## 4. Design

* `Core/agent/src/ssh/proto.rs`: the SSH agent protocol (draft-miller-ssh-agent). Messages: `REQUEST_IDENTITIES`
  (11) answered with `IDENTITIES_ANSWER` (12), `SIGN_REQUEST` (13) with `SIGN_RESPONSE` (14), the
  `session-bind@openssh.com` extension (27) with `SUCCESS` (6), everything else with `FAILURE` (5). Sign flags only
  choose an RSA hash, so they are ignored: RSA keys are never offered.
* `keys.rs`: the keys offered, from the unlocked vaults (the home vault first, each public key once). The private
  key is parsed into a `pass_core::ssh::SshSigner` for the request and wiped when it is dropped.
* `grants.rs`: "Allow until locked" grants (program path and key fingerprint), whether the session was confirmed with
  Windows Hello or Touch ID, recent denials. Memory only; every lock clears them.
* `mod.rs`: `Agent::ssh_message` answers one message; `serve` runs a connection.
* `server.rs`: the listener (`interprocess`), one thread per connection (at most 32), the peer's process id and
  program.
* `Core/desktop-app/src-tauri/src/ssh_agent.rs`: which pipe or socket, the switch, the page's state and setup lines,
  the prompt's data. `ui.rs`: `Ui::confirm_ssh_sign` shows the "ssh-sign" prompt and confirms the first yes of a
  session. `ui/views/developer.js` and `ui/prompt.js`: the page and the prompt.

Only one approval prompt is up at a time; up to three more requests wait behind it, further ones fail at once. The
auto-lock waits while a prompt is up. A vault locked or reopened while the prompt waited signs nothing.

## 5. Security

* Private keys stay in the agent process. Signatures are made there; nothing else leaves.
* Windows: the pipe's DACL is protected and admits only the current user and SYSTEM
  (`D:P(A;;GA;;;<user SID>)(A;;GA;;;SY)`), and remote clients are rejected. A pipe that already exists is never
  taken over (`FILE_FLAG_FIRST_PIPE_INSTANCE`), so Passyble can't be told to answer on a pipe another program made.
* macOS and Linux: the socket is 0600 in a folder that must be the user's own, 0700. A socket file left behind is
  replaced only when nobody answers on it.
* Messages longer than 256 KiB end the connection. Every length is checked before it is used; the parser is tested
  with truncated, extended and random messages.
* The program, server and user name in the prompt come from the OS (process id of the pipe or socket peer) and from
  the client; the client's claims are shown as facts it gave, and nothing depends on them. `session-bind` signatures
  are not verified.
* Grants are bound to the program's full path and one key, and end at the next lock.

## 6. Testing

* `cargo test -p pass-agent --lib ssh`: codec vectors, framing limits, random input.
* `cargo test -p pass-agent --test it ssh::`: keys offered, signatures verified with `ssh_verify_signature`,
  approvals, grants cleared by a lock, denials, read-only mode, unlock on a sign request, fill-only vaults, and the
  agent on a test pipe or socket. On Windows with OpenSSH installed, `ssh-add -L` lists the key and `ssh-keygen -Y
  sign` signs through the agent, which `ssh-keygen -Y verify` accepts. The tests never touch `~/.ssh` or the real
  agent pipe.
* The desktop app's `ssh_agent::tests` (addresses, setup lines, prompt data and answers) and
  `ui/test/developer-model.test.mjs`.

## 7. Not done yet

* P-384 and P-521 signing. (RSA is not planned: Passyble uses no RSA.)
* macOS: the transport is written for it (socket, `LOCAL_PEERPID`) but was not compiled or run on a Mac yet.
* Restricting a key to some hosts (`ssh-add -h`-style destination constraints).
