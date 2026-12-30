# Fastwarden

A native Linux desktop client for Bitwarden-compatible servers, written in Rust
with GPUI. It replaces the Electron app: one process holds the vault, serves the
SSH agent and the browser extension, and opens a window when you ask for one.

It is made for Vaultwarden, bitwarden.com, bitwarden.eu and self-hosted Bitwarden.
Only Vaultwarden 1.38.0 has been tested so far, and nobody has completed a sign-in
with the real Duo service or a YubiKey code.

Fastwarden is an independent project. Bitwarden, Inc. does not make or endorse it.

![The vault](docs/images/vault.png)

## What it does

**Vault.** Logins, cards, identities, notes, SSH keys, bank accounts, driver's
licenses and passports. Folders, collections, organizations, attachments,
archive, trash, password history, custom fields, authenticator codes, and
re-prompt for the master password. It works offline with the last synced vault.

**Accounts.** Several at once. Sign in with the master password, another device,
single sign-on or a trusted device, with every two-step method Bitwarden has.
Unlock with the master password, a PIN, or the system password or fingerprint
through polkit.

**Send, generator, import and export, reports.** Text and file Sends. Passwords,
passphrases, usernames and forwarded email addresses. 72 import formats. Export
to JSON, encrypted JSON, CSV and ZIP. Reports on reused, weak, exposed,
unencrypted and incomplete logins, and on missing two-step sign-in.

**SSH agent.** `ssh`, `git` and commit signing use the keys in the vault. Each use
asks, and shows the program, the server and whether the request came through a
forwarded agent.

**Browser extension.** The official Bitwarden extension unlocks through Fastwarden. polkit
confirms every unlock, so this needs `systemUnlock` below.

**Desktop.** Wayland, a tray icon, a systemd user service, a quick search window
with auto-type, and locking on idle, sleep or screen lock. The clipboard clears
itself.

## Install

With Nix and home-manager:

```nix
{
  # Not `path:`, which copies the build folder into the Nix store too.
  inputs.fastwarden.url = "git+file:///path/to/this/repository";

  # In the home-manager configuration:
  imports = [ inputs.fastwarden.homeModules.default ];
  programs.fastwarden = {
    enable = true;
    sshAgent.enable = true;   # sets SSH_AUTH_SOCK
  };

  # In the NixOS configuration, to unlock Fastwarden or the browser extension with the
  # system password or a fingerprint:
  imports = [ inputs.fastwarden.nixosModules.default ];
  programs.fastwarden.systemUnlock = true;
}
```

Other distributions: see [packaging/README.md](packaging/README.md) for the
files to install. Then `systemctl --user enable --now fastwarden.service`.

Do not run the SSH agents of Fastwarden and of the official app on the same socket.

## Shortcuts from the desktop

Bind these in Hyprland, Sway or any other desktop:

```
fastwarden                 show the window
fastwarden --quick-access  search, copy or type a login into the current window
fastwarden --fill          the same, but Enter types the login
fastwarden --lock-all      lock every account
```

`--fill` works in every program, with or without a browser extension. Put the cursor
in the username field and press Enter to type the username, Tab and the password.
Ctrl+U, Ctrl+P and Ctrl+T type only the username, the password or the code. Nothing
presses Enter for you.

On Hyprland, Sway and similar desktops, the logins that fit the title of the current
window come first. A page chooses its own title, and Fastwarden does not see its
address. Check the address bar before you type a password.

`fastwarden --help` lists the rest.

## Build

```
nix develop
cargo run -p fastwarden --features demo -- --demo   # invented data, no server
cargo test --workspace --features fastwarden/demo
cargo test -p fastwarden-core --test live -- --ignored   # against a private Vaultwarden
```

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains the crates and the rules,
[DESIGN.md](DESIGN.md) the interface.

## Differences from the official app

- Signing in with a passkey works only in Bitwarden's web vault, so Fastwarden does
  not offer it. Passkeys saved in items are kept.
- Wayland has no way for a program to hide itself from screenshots, so there is
  no such setting.
- A security key for two-step sign-in is used through the browser.

## License

[MPL-2.0](LICENSE). The code was written from the documented and observed formats,
without code from Bitwarden or Vaultwarden. The fonts are Inter and JetBrains Mono
(OFL-1.1), the icons Phosphor (MIT). `assets/licenses.txt` lists every dependency.
