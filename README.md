<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/hero-light.webp">
    <img src="docs/images/hero-dark.webp" alt="Fastwarden. Your Bitwarden vault, native on Linux.">
  </picture>
</h1>

<p align="center">
  <a href="#why-fastwarden">Why</a> ·
  <a href="#features">Features</a> ·
  <a href="#install">Install</a> ·
  <a href="#wiki">Wiki</a> ·
  <a href="docs/ARCHITECTURE.md">How it works</a>
</p>

Fastwarden is a password manager for the Linux desktop. It opens the vault you already have on Vaultwarden, bitwarden.com, bitwarden.eu or your own Bitwarden server, and it replaces the official Electron app.

One process holds the vault, serves your SSH keys and unlocks the browser extension. The window only exists while you look at it.

> [!WARNING]
> Fastwarden is an alpha, at version 0.1.0. Use it at your own risk, and keep a backup of your vault.
>
> It has been tested with Vaultwarden and bitwarden.eu. The Duo and YubiKey sign-ins are written, and nobody has completed one with the real thing yet.

## Why Fastwarden

### An app, not a web page in a window

The official desktop app is a website that ships with its own browser. Fastwarden is compiled Rust, and draws its interface on the GPU with [GPUI](https://www.gpui.rs), the toolkit of the Zed editor.

- **It stays out of the way.** Locked in the background, it uses 43 MB of memory.
- **It belongs to a Wayland desktop.** It has a tray icon, a systemd user service and commands you can bind to keys. It locks when the screen locks or the computer sleeps.
- **You already know it.** The layout is the one of the official app, so everything is where you expect it.
- **It works offline.** The last synced vault stays on disk, encrypted.

### Careful with what it holds

- **The other programs you run can't read its memory**, and a crash doesn't leave your keys in a core dump.
- **Nothing goes to swap** when it runs as the systemd service.
- **The clipboard clears itself** after you copy a password.
- **It asks, and says who is asking.** The browser needs your yes for every unlock, and so does an SSH key for every use, unless you allow it until the vault locks.

## Sign in anywhere

![The fill window over a sign-in page, with the matching login first](docs/images/fill.webp)

Browser extensions miss fields, and they stop at the edge of the browser. `fastwarden --fill` types the login like a keyboard does, so it works in any site, app or terminal.

Put the cursor in the username field and press your shortcut. The login that fits the window's title comes first, and Enter types the username, Tab and the password. You press Enter to sign in yourself.

A page chooses its own title, and Fastwarden can't see its address. Check the address bar before you type a password.

> [!WARNING]
> Your compositor sets the shortcuts, not Fastwarden. Read your compositor's wiki to bind `fastwarden --fill` to a key.

## SSH keys that ask first

![The question for ssh, with the key, the program, the server and the user](docs/images/ssh.webp)

`ssh`, `git` and commit signing use the keys in your vault, and no private key has to be in `~/.ssh`. Each request shows the program, the server and the user, and tells you when it came through a forwarded agent.

## Your colors

![One window cut into seven of the built-in themes](docs/images/themes.webp)

Catppuccin Mocha and Latte follow your desktop's dark and light setting. Cobalt, Brass, Nord, Tokyo Night, Rosé Pine and Gruvbox are built in too. A theme is a small JSON file in `~/.config/fastwarden/themes/`, and changes show as you save it.

## Features

| | |
| --- | --- |
| **Vault** | Logins, cards, identities, notes, SSH keys, bank accounts, driver's licenses and passports. Folders, collections, organizations, attachments, custom fields, password history, archive and trash. |
| **One-time codes** | Next to the password, with the time that is left. |
| **Accounts** | Several at once. Sign in with the master password, another device, single sign-on or a trusted device, with every two-step method Bitwarden has. |
| **Unlock** | Master password, PIN, or your system password or fingerprint through polkit. |
| **Browser** | The official Bitwarden extension unlocks through Fastwarden. |
| **Quick search** | A small window to find, copy or type a login. |
| **Generator** | Passwords, passphrases, usernames and forwarded email addresses. |
| **Send** | Text and files, with a password, an expiry date and a limit on views. |
| **Reports** | Reused, weak, exposed, unencrypted and incomplete logins, and sites where two-step sign-in is off. |
| **Import and export** | 72 import formats. Export to JSON, encrypted JSON, CSV and ZIP. |
| **Languages** | English and French. |

## Install

There are no ready-made packages yet, so each of these builds one on your computer. Start with the source:

```sh
git clone https://github.com/DavidutzDev/fastwarden
cd fastwarden
```

### Debian, Ubuntu and derivatives

Debian 13, Ubuntu 24.04 or newer:

```sh
sudo apt install build-essential
sudo apt build-dep ./packaging
packaging/package.sh debian
sudo apt install ./dist/fastwarden_*.deb
```

### Arch Linux and derivatives

```sh
sudo pacman -S --needed base-devel git cargo cmake
packaging/package.sh arch
sudo pacman -U dist/fastwarden-*.pkg.tar.zst
```

### Fedora and derivatives

```sh
sudo dnf install rpm-build dnf-plugins-core
sudo dnf builddep packaging/fedora/fastwarden.spec
packaging/package.sh fedora
sudo dnf install ./dist/fastwarden-*.rpm
```

### NixOS

The flake has a package, a home-manager module and a NixOS module:

```nix
{
  inputs.fastwarden.url = "github:DavidutzDev/fastwarden";

  # In the home-manager configuration:
  imports = [ inputs.fastwarden.homeModules.default ];
  programs.fastwarden = {
    enable = true;
    sshAgent.enable = true;   # sets SSH_AUTH_SOCK
  };

  # In the NixOS configuration, to unlock with the system password or a
  # fingerprint. The browser extension needs it too.
  imports = [ inputs.fastwarden.nixosModules.default ];
  programs.fastwarden.systemUnlock = true;
}
```

### Build from scratch

You need [rustup](https://rustup.rs), a C and C++ compiler, CMake, pkg-config, a static glibc, and the development files of fontconfig, freetype, wayland and libxkbcommon.

```sh
packaging/compile.sh
sudo PREFIX=/usr packaging/install.sh
```

### Start it with your session

The NixOS setup above does this for you. On the others:

```sh
systemctl --user enable --now fastwarden.service
```

Before you turn on the SSH agent, turn off the one in the official app if both use the same socket. [packaging/README.md](packaging/README.md) has the details, and builds any of these packages in a container.

## Wiki

Under construction.

## What it doesn't do

- **Sign in to Bitwarden with a passkey.** Only Bitwarden's web vault can. Passkeys saved in your items are kept.
- **Hide from screenshots.** Wayland has no way for a program to ask for it.
- **Read a security key itself for two-step sign-in.** That step opens in your browser.

## Working on Fastwarden

Everything runs from the dev shell, `nix develop`:

```sh
cargo run -p fastwarden --features demo -- --demo         # an invented vault, no server
cargo test --workspace --features fastwarden/demo         # the tests
cargo test -p fastwarden-core --test live -- --ignored    # against a private Vaultwarden
```

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains the crates and the rules between them.
- [DESIGN.md](DESIGN.md) is the brief for the interface.
- [docs/browser-integration.md](docs/browser-integration.md) describes how the extension talks to Fastwarden.
- `tools/pictures` takes the screenshots on this page and draws the pictures.

## Credits

- [Bitwarden](https://bitwarden.com) for the service and its open formats, and [Vaultwarden](https://github.com/dani-garcia/vaultwarden) for a server anyone can run.
- [GPUI](https://www.gpui.rs), by Zed Industries, draws the interface.
- [Spotifast](https://github.com/crmne/spotifast) showed how good a native port can feel. Its theme files work in Fastwarden.
- [Catppuccin](https://catppuccin.com) for the default colors, [Inter](https://rsms.me/inter/) and [JetBrains Mono](https://www.jetbrains.com/lp/mono/) for the text, and [Phosphor](https://phosphoricons.com) for the icons.

## License

[MPL-2.0](LICENSE). Fastwarden was written from the documented and observed formats, without code from Bitwarden or Vaultwarden. `assets/licenses.txt` lists every dependency.

Fastwarden is an independent project. Bitwarden, Inc. does not make or endorse it.
