# Browser integration

The official Bitwarden browser extension can ask a desktop app to unlock it. This
describes how it talks to Fastwarden. It was written from the source of the clients
and the SDK, and checked with the released extension 2026.11.3 on 2026-12-30.

## The parts

```
extension -> browser -> fastwarden-browser-proxy -> socket -> fastwarden
```

1. The extension opens the native messaging host `com.8bit.bitwarden`. The name is
   fixed in the extension.
2. The browser finds a manifest with that name, checks that it allows the
   extension, and starts the program in it, `fastwarden-browser-proxy`.
3. The proxy connects its standard input and output to the socket of the app. It
   does not read the messages.
4. The app decrypts them, asks the user, and answers with the user key.

Only one program can own the manifest of a browser. With the official desktop app
installed, `Manifests::install` returns `ManifestError::Foreign` until the app is
told to replace it. The official app writes its manifest back when it starts with
its browser integration turned on.

The user has to allow the extension to use native messaging, in its settings under
account security.

## Which protocol

| Extension | Unlock messages |
| --- | --- |
| up to 2026.5 | The old protocol: an RSA key exchange, then AES messages, with a fingerprint that the user compares. |
| 2026.6.0 to 2026.11.0 | Both. The server flag `BiometricsSDKIPC` chooses. |
| from 2026.11.1 | Only the IPC protocol of the SDK. |

The stores of Chrome, Edge and Firefox all had 2026.11.3 on 2026-12-30, so Fastwarden
only speaks the IPC protocol. An older extension connects and then gets no answer.

The new protocol has no fingerprint. Its handshake proves nothing about either
side, and there is no value that a user could compare. `BrowserClient` has what the
kernel says instead: the process that started the proxy, with its executable. A
program that already runs as the user can start the proxy itself, with any
arguments. So the app asks the user before every unlock and shows which program
asks.

## Messages

Browsers put a 32 bit length in native byte order in front of each JSON message.
The proxy keeps that framing on the socket. Its own first message is
`{"fastwarden_proxy_args":[...]}` with the arguments from the browser. Chromium passes
`chrome-extension://<id>/`, Firefox passes the path of the manifest and the id. The
app closes the connection for ids that are not Bitwarden's.

The app starts with `{"command":"connected"}`. The extension waits for that for five
seconds, and tries again ten seconds after a failure.

From the extension:

```json
{"type": "bitwarden-ipc-message",
 "message": {"destination": "DesktopRenderer", "payload": [1, 2, 3], "topic": "..."}}
```

`destination` is `DesktopRenderer` or `DesktopMain`, the two processes of the
official app. Each has its own encryption. The answer has to come from the one that
was asked. As `DesktopMain` it has the form above. As `DesktopRenderer` it is

```json
{"type": "forwarded-bitwarden-ipc-message", "originalSource": "DesktopRenderer",
 "message": {"destination": {"BrowserBackground": {"id": "Own"}}, "payload": [], "topic": "..."}}
```

## Encryption

The payload is one CBOR frame, an enum as serde writes it:

| Frame | Content |
| --- | --- |
| `HandshakeStart` | `ciphersuite`, a name, and `noise_frame`, an array of numbers |
| `HandshakeFinish` | an array of numbers |
| `TransportFrame` | `payload`, a byte string, and `nonce` |
| `CryptoInvalidated` | nothing |

The handshake is Noise NN with an empty prologue and empty payloads. The suites are
`Noise_NN_P256_AESGCM_SHA256`, which the extension uses, and
`Noise_NN_25519_AESGCM_SHA256` and `Noise_NN_25519_ChaChaPoly_BLAKE2s`.

Nonces are explicit. The first is 1, and a receiver drops a frame whose nonce is not
larger than the last. Who cannot decrypt a frame forgets the keys and sends
`CryptoInvalidated`, and the extension starts a new handshake.

A new `HandshakeStart` always replaces the keys. Fastwarden never starts one, because it
never speaks first.

Payloads over 64 KiB are split, with the topic `IpcFragment`. No message of the
unlock protocol is that long, so Fastwarden does not implement it.

## Requests

A request has the topic `RpcRequestMessage`. The decrypted text is JSON:

```json
{"request": {"user_id": "..."}, "request_id": "...",
 "request_type": "UnlockBiometrics", "response_topic": "RpcResponseMessage:..."}
```

The answer goes to `response_topic`:

```json
{"result": {"Ok": {"user_key": "..."}}, "request_id": "...", "request_type": "UnlockBiometrics"}
```

| Type | Request | Answer |
| --- | --- | --- |
| `DiscoverRequest` | `null` | `{"version": "..."}` |
| `GetBiometricsStatus` | `{"user_id"}` | `"Available"`, `"UnlockNeeded"`, `"HardwareUnavailable"` or `"NotEnabled"`, within half a second |
| `UnlockBiometrics` | `{"user_id"}` | `{"user_key"}`, the encoded user key in base64, or `null`, within a minute |
| `AuthenticateBiometrics` | `null` | `true` or `false`, within a minute |

Anything else gets `{"Err": "NoHandlerFound"}`. The extension checks that the key
belongs to the account before it uses it.

Not supported: `password-manager.shared-unlock.sync`, which keeps the lock state of
the apps in step. The server flag `innovation-sprint-shared-unlock-part-2` turns it on.

## Where manifests go

In the home directory:

| Browser | Folder |
| --- | --- |
| Firefox, Zen | `.mozilla/native-messaging-hosts`, also when the profiles are in `.config/mozilla` |
| LibreWolf | `.librewolf/native-messaging-hosts` |
| Chromium and the browsers built from it | `NativeMessagingHosts` in the folder with their profiles |
| Flatpak browsers | the same below `.var/app/<id>`, with `config` in place of `.config` |

A Flatpak browser sees neither the installed proxy nor the runtime directory. It gets
a copy of the proxy at `.var/app/<id>/fastwarden-browser-proxy`, and the app opens another
socket beside it, `fastwarden.sock`. The proxy looks there first. The copy has to be linked
statically, as the Nix package does.

## What was tried

- Chromium 159 with the release build 2026.11.3, unpacked, and Firefox 162 with the
  signed 2026.11.3 from addons.mozilla.org, both signed in to a Vaultwarden. The
  extension's vault opened with Fastwarden locked and with Fastwarden unlocked. Refusing in
  Fastwarden, and refusing in polkit, gave no key.
- polkit was a stand-in on a private bus. No real password or fingerprint was asked for.
- The static proxy in an empty sandbox with only its folder and the socket.
- Zen 1.28b on NixOS starts the proxy from Firefox's folder. No key was sent there,
  because the polkit policy of Fastwarden was not installed. The extension then hears
  that the hardware is unavailable.
- Not tried: Chrome, Brave, Vivaldi, Edge, LibreWolf and every Flatpak browser. Their
  folders come from the official app or their documentation. Those of the Zen,
  LibreWolf, Brave and Vivaldi Flatpaks are derived from the others.

To try an extension without a vault, use `crates/platform/examples/browser_server.rs`.
