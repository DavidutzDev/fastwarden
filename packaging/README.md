# Packaging

| Folder | Package |
| --- | --- |
| `debian/` | `.deb` for Debian 13, Ubuntu 24.04 and newer |
| `arch/` | `PKGBUILD` |
| `fedora/` | `.rpm` spec |
| `nix/` | The package and the modules of the flake, `nix build` |

`package.sh debian|arch|fedora` builds the package of the distribution it runs on.
`container.sh debian|arch|fedora` does it in a container, so it works on any of them.
Both take the last commit and write to `dist/`:

```sh
packaging/container.sh debian                # on Debian 13
packaging/container.sh debian ubuntu:24.04   # on another release
```

A package needs a system at least as new as the one it was built on.

All of them share two scripts. `compile.sh` builds the programs, and `install.sh`
puts every file in its place, below `PREFIX` and `DESTDIR`. A new file is added in
`install.sh` only.

The version is in `Cargo.toml`, `debian/changelog`, `arch/PKGBUILD` and
`fedora/fastwarden.spec`. `package.sh` stops if they differ.

## What a package has to do

polkit only reads the policy from the system directories. Installed anywhere
else, for example by home-manager, it has no effect, and the app says that system
unlock is not set up. On NixOS, import `nix/nixos-module.nix` as well.

The desktop file has to be installed for global shortcuts: the portals look it up
to find out who is asking.

`fastwarden-browser-proxy` should be linked statically. Browsers in a Flatpak get a
copy of it, and the libraries of the system do not exist in there. See
`docs/browser-integration.md`.

The packages do not need libudev. Only the tests of `fastwarden-platform` build its
support for USB security keys, which the app does not use yet.

## SSH agent

The agent listens at `$XDG_RUNTIME_DIR/fastwarden/ssh-agent.sock`. Programs find it
through `SSH_AUTH_SOCK`, which has to be set for the whole session, not only in a
shell. With systemd, put this into `~/.config/environment.d/50-fastwarden.conf` and
log in again:

```ini
SSH_AUTH_SOCK=${XDG_RUNTIME_DIR}/fastwarden/ssh-agent.sock
```

Hyprland and Sway take the variable from their own configuration too:

```ini
# hyprland.conf
env = SSH_AUTH_SOCK,$XDG_RUNTIME_DIR/fastwarden/ssh-agent.sock
```

A setting for SSH alone, which leaves another agent in place for everything else:

```
# ~/.ssh/config
Host *
    IdentityAgent ${XDG_RUNTIME_DIR}/fastwarden/ssh-agent.sock
```

GNOME Keyring and gpg-agent set `SSH_AUTH_SOCK` as well. Turn off their SSH part
if `echo $SSH_AUTH_SOCK` shows another path.

To replace the official Bitwarden app without touching any of this, let the
agent listen at `~/.bitwarden-ssh-agent.sock`. Quit the official app first. The
agent refuses to start on a socket that another program serves.

To sign git commits with a key in the vault:

```
git config --global gpg.format ssh
git config --global user.signingkey "key::ssh-ed25519 AAAA..."
git config --global commit.gpgsign true
```
