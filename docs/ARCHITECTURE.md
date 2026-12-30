# Architecture

Fastwarden is one process. `fastwarden.service` starts it with the graphical session,
where it holds the unlocked keys, serves the SSH agent and the browser, and
shows a tray icon. The window opens on demand and closing it leaves the process
running. A second `fastwarden` asks the running one to show its window, over a
socket that accepts commands and never returns secrets.

One process, not a daemon and a client: a socket that hands out decrypted items
would let any program of the same user read the vault. Here the keys stay in one
address space, with core dumps and ptrace turned off.

| Crate | What it does |
| --- | --- |
| `fastwarden-model` | The decrypted vault types. No I/O. |
| `fastwarden-crypto` | Key derivation, encrypted strings, key wrapping, files. No I/O. |
| `fastwarden-core` | `Engine`: sign-in, encrypted store, sync, every change to the vault. |
| `fastwarden-transfer` | Generators, TOTP, password strength, importers, exporters, search. No network. |
| `fastwarden-platform` | SSH agent, polkit, keyring, tray, session signals, clipboard, browser messaging, autostart. |
| `fastwarden` (`crates/app`) | The GPUI interface and the glue. |

Dependencies point down only: `app -> core, platform, transfer -> crypto, model`.
`platform` and `transfer` do not depend on `core`.

## Rules

- **License.** Fastwarden is MPL-2.0. Bitwarden's clients and SDK are GPL-3.0 or
  under Bitwarden's own license, and Vaultwarden is AGPL-3.0. They may be read to learn wire
  formats, constants and behavior. Their code, comments, texts, translations,
  tests and icons are never copied or translated line by line. Code from
  permissively licensed projects (MIT, Apache-2.0, BSD) may be used with
  attribution. Every dependency must be compatible with MPL-2.0.
- **Secrets** live in `Secret` or `zeroize` buffers, never in logs, error texts,
  process arguments or environment variables. MACs are compared in constant
  time. Randomness comes from the operating system.
- **Files** are written to a temporary file, synced and renamed, with mode 0600.
- **Server data is untrusted.** A malformed response or item is an error or a
  `broken` item. It never panics and never hides the rest of the vault.
- No `unsafe`, except where a system call needs it, in a small module that says why.
- Comments explain why, not what. No em dashes in texts.
- Tests check behavior against published vectors or a real server, not against
  the implementation's own output alone.
