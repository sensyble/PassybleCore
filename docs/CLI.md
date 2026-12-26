# The `passyble` command-line tool

`passyble` reads your items, 2FA codes and generated passwords from the running Passyble app, for scripts and
terminals. It talks only to the Passyble app installed with it, never reads a vault file, and never takes a secret as
an argument. Code: `Core/cli` (package `passyble-cli`); the agent side is `agent/src/protocol/cli.rs` and
`agent/src/cli.rs`; the requests are in docs/PROTOCOL.md ("Command-line tool").

## Where it is

| Platform | File | How terminals find it |
|---|---|---|
| Windows (NSIS, per user) | `%LOCALAPPDATA%\Programs\Passyble\bin\passyble.exe` | The installer adds `<install>\bin` (nothing else is in it) to the user's PATH and the uninstaller removes it, through `Pass.exe --cli-path add / remove`. Open a new terminal after installing. |
| Windows (MSI, per machine) | `C:\Program Files\Passyble\bin\passyble.exe` | The MSI adds the folder to the system PATH (`Windows/installer/cli-path.wxs`). |
| macOS | `Passyble.app/Contents/MacOS/passyble` | Settings > For developers > Install command-line tool links `/usr/local/bin/passyble` to it (macOS asks for an administrator password), or shows the `PATH` line for your shell profile. |
| Linux (deb, rpm) | `/usr/bin/passyble` | Always on PATH. The AppImage has it inside, not on PATH. |

The agent accepts `cli.*` requests only from exactly that file. Settings > For developers shows whether terminals find it.

## Commands

```
passyble status                      # running? locked? is this terminal allowed?
passyble list [WORDS...] [--kind KIND] [--vault NAME]
passyble get ITEM [--field NAME]...  # prints only the value(s), one per line
passyble totp ITEM                   # the current 2FA code
passyble add login --title TITLE [--username U] [--url URL] (--generate [--length N] [--no-symbols] | --password-stdin) [--vault NAME]
passyble generate [--pin] [--length N] [--no-symbols]
passyble lock
```

Add `--json` to any command for JSON on standard output (errors too: `{"error": {"code", "message", "data"?}}`).

`ITEM` is an item's id or its title (case ignored). When several items have that title the command exits 4 and lists
them with their ids. Fields: `password` (the default), `username`, `totp`, `notes`, `website`, a custom field's
name, a card's `card_number`, `card_security_code`, `card_pin`, `card_expiry`, `cardholder_name`, or a typed item's
field such as `wifi.ssid`, `bank.iban`, `licence.license_key` (the names Passyble's AI tools use).

Examples:

```
export GITHUB_TOKEN="$(passyble get "GitHub token")"
passyble get "Home Wi-Fi" --field wifi.ssid
passyble totp GitHub
some-password-source | passyble add login --title "New site" --username me --url new.example --password-stdin
passyble add login --title "New site" --generate --length 24
passyble list --kind wifi --json
```

`--password-stdin` reads a piped password (one trailing line break is dropped). It refuses to read from a terminal,
where the password would show as you type it; use `--generate` there. `add` prints the new item's id.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done |
| 1 | Error: Passyble isn't running, another program holds its pipe, too many requests, anything else |
| 2 | Wrong arguments |
| 3 | Denied in Passyble, locked, or not allowed for this item (fill-only shared vault, the organization's policy, an update is required) |
| 4 | No such item or field, or several items with that title |

`passyble status` exits 3 while Passyble is locked.

## Approval

- The first command from a terminal that reads the vault (`list`, `get`, `totp`) opens a prompt in Passyble: the
  program that started the tool (your shell), the terminal it runs in, and what it asks. Deny is the default.
  "Allow once" lets only this command through; the next one asks again. "Allow this terminal until locked" lets later
  commands from the same terminal through without asking.
- The terminal is the shell that started `passyble`, by its process id and start time; a new terminal tab, or a
  script started in a shell of its own, asks again. When Passyble can't tell the terminal, it asks every time.
- The first approval after an unlock is confirmed with Windows Hello, Touch ID or the master password.
- A terminal's permission ends when Passyble locks, or after 10 minutes without a command from it. Settings >
  Developer lists the allowed terminals, with Revoke.
- `add` asks every time, even in an allowed terminal.
- While Passyble is locked a command asks you to unlock it first.
- After 3 denials within 2 minutes, that terminal's commands are refused without asking for 2 minutes. At most 60
  commands a minute.
- Commands never keep Passyble unlocked: they don't count as activity for the auto-lock.
- The rules of AI tools apply: no vault opened through emergency access; no password, code or other secret of a
  shared vault where you may only fill; no secret of a shared vault whose organization keeps its data in Passyble
  (Export turned off); in read-only mode (an update is required) only `status`, `list`, `generate` and `lock` work.

This binds an approval to a terminal; it is not a boundary against programs running as you, which could start the
tool from any shell.

## Building and testing

```
cargo test -p passyble-cli          # argument parsing, output, and end to end against an agent with a test vault
cargo test -p pass-agent --test it cli::
```

Installers build it with the other sidecars (`Windows/installer/build-native-host.ps1`,
`macOS/scripts/before-bundle.sh`, `Linux/installer/before-bundle.sh`).
