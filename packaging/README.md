# Packaging

| File | Goes to |
| --- | --- |
| `fastwarden` | `bin/` |
| `fastwarden-browser-proxy` | `libexec/fastwarden/` |
| `fastwarden.service` | `lib/systemd/user/`, with the full path in `ExecStart` if `fastwarden` is not in `/usr/bin` |
| `org.fastwarden.Fastwarden.desktop` | `share/applications/` |
| `org.fastwarden.Fastwarden.metainfo.xml` | `share/metainfo/` |
| `polkit/org.fastwarden.Fastwarden.policy` | `share/polkit-1/actions/` |
| `../assets/logo/org.fastwarden.Fastwarden.svg` | `share/icons/hicolor/scalable/apps/` |
| `../assets/logo/*-symbolic.svg` | `share/icons/hicolor/symbolic/apps/` |

polkit only reads the policy from the system directories. Installed anywhere
else, for example by home-manager, it has no effect, and the app says that system
unlock is not set up. On NixOS, import `nix/nixos-module.nix` as well.

The desktop file has to be installed for global shortcuts: the portals look it up
to find out who is asking.

`fastwarden-browser-proxy` should be linked statically. Browsers in a Flatpak get a
copy of it, and the libraries of the system do not exist in there. See
`docs/browser-integration.md`.

libudev is needed to build and to run, for USB security keys. Building
`fastwarden-platform` with `--no-default-features` leaves them out.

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
