# Security review of Fastwarden

Date: 2026-12-30. Scope: the working tree as it stood that day, all seven crates.

This is the project's own review, not an independent audit. The code was still
changing at the time, so line numbers may be off by a few lines.

"Proved" means a test or a tool run showed it. "Reasoned" means I followed the code
by hand and ran nothing. I did not start Fastwarden or a test server, so every finding
about behavior on a live server or desktop is reasoned.

## Summary

The crypto crate matches the published algorithms and the wire formats of the
official SDK. I found no error in it. The problems are one level up, in which keys
Fastwarden trusts and when it asks the user.

Three findings deserve a fix before real passwords go in:

1. A hostile server can get the user key when the user approves a login from another
   device, even when the user compares the fingerprint (R1).
2. A hostile server can get the new user key during key rotation (R2).
3. With browser integration on, any program of the user can get the user key with
   one stray Enter key press (R3).

`cargo audit` reports one advisory, in the FIDO2 path and not in the vault crypto.
All licenses are compatible with MPL-2.0.

## Status of the findings

The findings below describe the code as the audit found it. This table says what
happened since, and names the test that covers each fix.

| Finding | Status |
| --- | --- |
| R1 | Fixed. Covered on a real Vaultwarden, `crates/core/tests/live.rs`. |
| R2 | Fixed. The engine refuses recipients nobody confirmed: `a_new_user_key_goes_only_to_confirmed_people`. |
| R3 | Fixed. polkit confirms every key release and Enter never agrees. Tried by hand with a stand-in polkit and both browsers, no test of its own. |
| R4 | Fixed. A lasting approval covers one key, one program, one server and one user name: `a_lasting_yes_covers_one_key_on_one_server`, with the real `ssh`. Git signatures always ask. |
| R5 | Fixed for items that have their own key: `an_address_without_its_checksum_is_left_out`. |
| R6 | Fixed: `a_second_server_cannot_replace_an_account`. |
| R7 | Fixed, also across a sign-out: `older_account_keys_are_refused_after_a_restart`. |
| R8 | Fixed with size limits, 16 MiB for an answer and 128 MiB for the vault: `a_long_answer_is_cut_off`. |
| R9 | Fixed, the lock message is refused: `adding_removing_and_locking_are_refused`. |
| R10 | Links count only while the matching sign-in step waits, and errors show fixed text. Any program of the user can still quit or lock Fastwarden. |
| S1 | A known account refuses a derivation below today's minimum, also after a sign-out or a hostile sync: `a_known_account_gets_no_weaker_key_derivation`. The first sign-in still trusts the server. |
| S2 | Open, same as the official client. |
| S3 | Open, limits of the protocol. |

From the hardening list, redirects towards servers are refused
(`a_redirect_is_refused`) and the PIN envelope has an upper limit on its rounds.
The agent and the browser link read the peer program again when they ask the user
(`a_question_names_the_program_of_that_moment`,
`a_proxy_that_became_another_program_is_nobody`).

The fixes of R1, R2, R5 to R8 and S1 went through a second pass. The first versions
of R7 and S1 could be bypassed by ending the session, and the limit of R8 was too
high. The table describes the corrected versions, which had no further review.

## Real problems

### R1. Login approval encrypts the user key to a key the user never saw

Severity: high. Reasoned. Weaker than the official client.

Place: `crates/core/src/changes.rs:469-538`.

`login_requests` computes the fingerprint phrase from the `publicKey` in the list
answer (lines 485 to 489). `answer_login_request` receives only the request id. It
fetches `/auth-requests/{id}` again (line 508) and encrypts the user key to whatever
`publicKey` the second answer holds (lines 520 to 522).

Attack by a hostile or compromised server:

1. The user starts "log in with device" on a new device. The device shows a
   fingerprint phrase.
2. The server lists the request to Fastwarden with the device's real public key. Fastwarden
   shows the same phrase. The user compares and approves.
3. Fastwarden fetches the request again. The server now answers with its own RSA public
   key.
4. Fastwarden encrypts the user key to the server's key and uploads it.

The server gains the user key, and with it every item of the vault. The fingerprint
comparison, the only defense in this flow, did not help.

The official client approves with the same response object whose key it showed
(`libs/auth/src/common/services/auth-request/auth-request.service.ts:129-144`).

Smallest fix: keep the public key in `LoginRequest`, pass it to
`answer_login_request`, and encrypt to that key. Use the second fetch only to check
that the request still exists, and refuse when its key differs.

### R2. Key rotation sends the new user key to public keys the server names

Severity: high. Reasoned. Weaker than the official client.

Place: `crates/core/src/changes.rs:275-323` (`rotated_shares`), and
`crates/app/src/settings/dialogs.rs:241-260, 356-369`, where rotation is one checkbox
with no list of recipients.

During rotation Fastwarden encrypts the new user key to every organization the profile
marks `resetPasswordEnrolled`, and to every emergency contact with status 2 or
higher. The profile, the contact list and each public key come from the server. The
comment at lines 271 to 274 says these parties already held the old key. That is
true only when the server tells the truth.

Attack by a hostile or compromised server:

1. The server adds an emergency contact with status 2 to
   `/emergency-access/trusted`, or sets `resetPasswordEnrolled` on an organization.
2. It answers `/users/{id}/public-key` or `/organizations/{id}/public-key` with its
   own RSA key.
3. The user changes the master password with "rotate key" ticked, often because they
   fear a compromise.
4. Fastwarden uploads the new user key encrypted to the server's key.

The server gains the new user key. Rotation, the user's remedy after a suspected
breach, hands the attacker the fresh key.

The official client shows the fingerprint of each organization and emergency contact
and asks the user to confirm before rotating
(`libs/key-management-ui/src/trust/account-recovery-trust.component.ts`,
`emergency-access-trust.component.ts`, `key-rotation-trust-info.component.ts`).

Smallest fix: before rotating, fetch the recipients, show each name and fingerprint,
and continue only after the user confirms. Until that exists, refuse rotation when
any recipient exists and say why.

### R3. Browser unlock gives out the user key on one key press

Severity: high when browser integration is on. It is off by default. Reasoned. Weaker
than the official client.

Places: `crates/app/src/system/browser.rs:194-212, 325-349`,
`crates/app/src/system/question.rs:23, 160, 208-215`,
`crates/app/src/system/float.rs`, `crates/platform/src/browser/mod.rs:212-229`.

When the account is unlocked, `UnlockBiometrics` leads to a prompt, and agreement
sends the raw user key. Polkit is asked only when the account is locked
(`browser.rs:336-341`). The prompt is a layer-shell overlay that takes the keyboard,
the agree button has the focus (`question.rs:208-215`), and the prompt ignores
answers for only 600 ms (`DEAF`, `question.rs:23`).

The extension id in the hello message is self-declared, and the socket accepts any
process of the same user.

Attack by another program of the same user:

1. The program connects to `browser.sock`, sends a hello with an official extension
   id, and completes the Noise NN handshake.
2. It waits until the user is typing, then sends `UnlockBiometrics` with the account
   id, which it reads from Fastwarden's data folder.
3. The prompt takes the keyboard. The user's next Enter, typed for another window
   more than 600 ms later, agrees.
4. Fastwarden sends the user key over the socket.

The attacker gains the user key and can decrypt the vault file on disk. The program
name in the prompt does not help, because the attacker chooses which program starts
the connecting process.

The official desktop app requires system verification, such as polkit, for every
biometric unlock from the browser.

Smallest fix: ask polkit for every key release, locked or not. In addition, give the
focus to the refuse button or to no button, so that Enter never agrees.

### R4. "Allow until locked" for SSH covers more than the prompt says

Severity: medium. The agent is off by default and the default is to ask always.
Reasoned.

Places: `crates/platform/src/ssh_agent/mod.rs:313-318, 554-565`,
`crates/app/src/ssh_prompt.rs:163-170`.

A remembered approval holds the key fingerprint, the path of the program and the
forwarding host. It does not hold the purpose, the server's host key or the process.

Attack by another program of the same user:

1. The user approves `ssh` for a key with "allow until locked".
2. The attacker runs the same `ssh` binary against a server of their choice, or with
   a `ProxyCommand`, or with `LD_PRELOAD`.
3. The agent signs without a prompt, because the key and the program path match.

The attacker gains signatures with that key for any server until Fastwarden locks, which
means logins as the user. With the `UntilLocked` setting the remembered choice is
also the focused button, so the stray Enter of R3 applies here too.

Items with re-prompt are never remembered (`crates/app/src/system/agent.rs:312-329`),
which is sound.

Smallest fix: add the proven server host key from `session-bind` and the purpose to
`Approval`, and remember nothing for requests without a session binding. State in
the prompt what the choice covers.

### R5. The address checksum is written and never checked

Severity: medium. Proved in part: a grep shows no reader of `uriChecksum` in the
workspace, and a scratch test shows that ciphertext of one field opens in any other
field under the same key. Weaker than the official client.

Places: `crates/core/src/codec.rs:530-535` writes it, `codec.rs:245-252`
(`read_content`) ignores it.

Attack by a hostile server:

1. The server copies the ciphertext of `login.password` into `login.uris[0].uri` of
   the same item.
2. Fastwarden decrypts it and treats the password as an address. The detail view shows
   it in clear without a reveal click or re-prompt.
3. When the password looks like a host name, Fastwarden sends it as the host to the icon
   server (`crates/core/src/icons.rs`), which the same server names.

The attacker gains display of a secret on screen, which defeats re-prompt and helps
someone looking at the screen, and in the host-like case the password itself.

The SDK drops an address whose checksum fails when the item has its own key
(`bitwarden-vault/src/cipher/login.rs:62`).

Smallest fix: in `read_content`, when the item has its own key, decrypt
`uriChecksum`, compare it with the SHA-256 of the address, and drop the address on
mismatch or absence.

### R6. A server can replace another server's account on disk

Severity: low to medium. It needs the user to sign in to a hostile server. Reasoned.

Places: `crates/core/src/signin.rs:502-585` (`finish`), `signin.rs:744-772`
(`trusted_device_key`).

The account id comes from the profile the server sends. Local files and keyring
entries are keyed by that id only.

Attack:

1. The user has account A on a good server and signs in to hostile server B.
2. B answers with A's user id, which is not secret.
3. Fastwarden writes B's account file and refresh token over A's, and deletes A's
   trusted-device key from the keyring.

The attacker gains loss of A's local state and of A's device trust. Later syncs
of what the user thinks is account A then go to server B. No key of A leaks, because
B's wrapped key does not open with A's password.

Smallest fix: in `finish`, refuse when a known account with that id has a different
server or email.

### R7. Rollback protection of the security state lasts only while unlocked

Severity: low. Reasoned.

Place: `crates/core/src/state.rs:573-584`.

The check compares the new `security_version` with the keys in memory. A sync while
locked, or the first sync after a restart, accepts any validly signed older state.

Attack: a hostile server replays an older signed security state after a restart, and
Fastwarden accepts old encryption rules again. The gain today is small, because few rules
hang on the version.

Smallest fix: store the highest version seen in the account file and compare with
it.

### R8. A server can exhaust memory with one answer

Severity: low. Reasoned.

Places: `crates/core/src/http.rs:65-67`, `signin.rs:329`, `engine.rs:653`,
`icons.rs:115-121` when there is no `content-length`.

Fastwarden reads whole response bodies with no size limit. A hostile server, or an icon
server it names, sends an endless body, and Fastwarden grows until the kernel kills it.
The attacker gains a crash at every start while the account is signed in.

Smallest fix: read in chunks and stop at a limit, for example 1 MiB for icons and
a few hundred MiB for sync.

### R9. The SSH agent lock locks the user out

Severity: low. Reasoned.

Place: `crates/platform/src/ssh_agent/mod.rs:625-632`.

Any program of the user can send the `ssh-add -x` lock message with a passphrase of
its choice. The agent then refuses everything until Fastwarden restarts. The same program
can hold all 64 connection slots. The attacker gains a denial of the agent, nothing
more.

Smallest fix: answer the lock message with failure, or tie the lock to Fastwarden's own
lock.

### R10. The control socket lets any program of the user quit Fastwarden

Severity: low. Reasoned.

Places: `crates/platform/src/single_instance.rs`, `crates/app/src/remote.rs`.

The commands are Show, Lock, LockAll, Sync, Quit, OpenUrl, QuickAccess, Fill and Status.
Fill only opens the search window. The user picks the item and presses the key.
None returns a secret. A program of the same user can quit Fastwarden, learn the lock
state, or feed `bitwarden://` links. A link with `error=` shows attacker text as an
error, and `duo-callback` or `webauthn-callback` links submit a wrong second factor
into a pending sign-in (`crates/core/src/signin.rs:1146-1224`). The SSO callback
needs the random `state`, so no sign-in can be hijacked.

Smallest fix: accept callback links only while the matching step waits, and show
link errors as fixed text.

## Weaknesses that Fastwarden shares with the official client

A hostile server can do these to the official client too. They follow from the
protocol, and the ETH Zurich analysis of Bitwarden describes most of them.

### S1. The server chooses the key derivation at sign-in

Severity: medium. Proved for the limits. Same as the official client.

Place: `crates/core/src/signin.rs:159-175`, `crates/crypto/src/kdf.rs:38-40`.

Fastwarden takes the KDF and salt from the prelogin answer and sends the resulting
password hash. The floor is 5000 PBKDF2 rounds. A hostile server asks for 5000,
receives the hash, and guesses the password offline with 120 times fewer rounds than
the 600000 default. The scratch test measured 30 ms against 2.7 s for one guess in a
debug build, about 90 times faster.

Smallest fix, stronger than official: for an account known locally, refuse a KDF
weaker than the stored one. For any account, warn below the `check_new` floor before
sending the hash.

### S2. Enrollment in account recovery without a fingerprint

Severity: medium. Reasoned. Same as the official client.

Place: `crates/core/src/signin.rs:823-850` (`enroll`). After a first SSO sign-in with
auto-enrollment, Fastwarden encrypts the user key to the organization key the server
sends. A hostile server sends its own key and gains the user key.

Smallest fix: show the organization fingerprint and ask before enrolling.

### S3. Other protocol limits

Reasoned, same as the official client.

- Organization keys and login-request keys arrive under RSA-OAEP with no
  authentication. A server can inject an organization key it knows and move items
  under it.
- An item without its own key falls back to the owner key
  (`crates/core/src/keys.rs:119`), so a server can strip the item key.
- Ciphertext is not bound to its field or item. A server can swap fields that share
  a key. R5 is the one case with a defense that Fastwarden lacks.
- The server can replay an old vault.
- A sync overwrites the stored KDF, salt and wrapped user key
  (`crates/core/src/state.rs:617-621`). The result is a lockout. Nothing derived
  from the new values leaves the machine.
- The Secret Service keyring holds the raw user key with the "never" timeout, with
  system unlock when "master password after each start" is off, and with system
  unlock on an account without a master password. Any program of the user can read
  it over D-Bus while the keyring is open.
  With the default settings, system unlock no longer does this. The keyring has a
  random key, and the running program has the user key encrypted with it, so the
  keyring alone opens nothing.

## Hardening ideas

- `crates/core/src/urls.rs:90-108` accepts `http://` for any host. Allow it for
  localhost only, or ask for confirmation. Set `https_only` on the client for other
  hosts.
- reqwest follows redirects with its default policy. Disable redirects for API and
  identity calls. reqwest drops the `Authorization` header across hosts, but request
  bodies with the password hash should not follow a redirect at all.
- `crates/core/src/signin.rs:413-419` sends a bearer token to a Key Connector URL the
  server chose. Show the host and ask on first use.
- `PinEnvelope::open` (`crates/crypto/src/envelope.rs:99-124`) puts no upper limit on
  the KDF parameters it reads from disk. Apply `check_from_server` there too.
- The PIN needs four characters (`crates/core/src/unlock.rs:204`). The five-attempt
  counter does not bind someone with a disk copy. When `password_on_restart` is off,
  the envelope is on disk, and a four-digit PIN falls to 10000 Argon2 guesses, about an hour on one machine.
  Require six characters for that mode, or say so in the setting.
- Done: the two-factor "remember" tokens are in the keyring, like the refresh token.
  Without a keyring, both are in clear in 0600 files (`crates/core/src/store.rs`). A
  thief with the disk can use the refresh token, but cannot decrypt the vault with it.
  Tell the user when the fallback is active.
- `cache/icons/<host>.png` lists the hosts of the vault in clear on disk. Hash the
  file names with a per-install key.
- `crates/app/src/icons.rs:84-88` decodes icons with the default limits of the
  `image` crate, which allow 512 MiB per image. Set a limit of a few megapixels.
- Done for the systemd service: `MemorySwapMax=0` keeps all its memory out of swap,
  also opened items. Started by hand, Fastwarden has no such limit, and hibernation
  writes all memory to the disk either way. Both need encrypted swap.
- The default timeout is "on restart", with no lock on idle, sleep or screen lock.
  The official default is the same. A default lock on screen lock would be stronger.
- `crates/platform/src/process.rs:35-63` reads the peer's program once at accept. A
  process can connect and then exec another program, so a prompt can name the wrong
  one. Read it again at prompt time, and word prompts so the name reads as a hint.
- `SymmetricKey::decrypt` ignores the COSE content type and the key operations of
  type 7 data. Check both where the caller knows what it expects.
- `MasterKey::unwrap_user_key` (`crates/crypto/src/kdf.rs:172-176`) accepts a type 0
  user key under the raw master key, as the official client does for very old
  accounts. I found no way to exploit it. Refuse it unless the account is that old.

## Comparison with the official client

Weaker: R1, R2, R3, R5.

Stronger:

- `Keys::open` (`crates/core/src/keys.rs:34-100`) derives the verifying key from the
  wrapped signing key and checks the security state and the signed public key.
- The SSH agent verifies `session-bind` signatures, always asks for forwarded
  requests, and refuses SHA-1 RSA signatures.
- `hardening.rs` sets `RLIMIT_CORE` to 1, which also stops piped crash handlers, and
  makes the process non-dumpable when Yama does not already block tracing.
- Re-prompt approval covers one item and ends when the selection moves.
- The address launcher refuses unknown schemes and `ssh://-o...` hosts.
- There is no web view and no JavaScript runtime in the process.

Equal: S1, S2, S3, the KDF floors, SHA-1 OAEP for shared keys, the default timeout.

## Dependencies

`nix shell nixpkgs#cargo-audit -c cargo-audit audit`, 1047 crates, 1711 advisories
loaded:

- One vulnerability: RUSTSEC-2026-0387, timing variability in `crypto-bigint` 0.5.5.
  It arrives through `authenticator` 0.5.0, `p256` 0.13 and `elliptic-curve` 0.13,
  which is the FIDO2 security key path. The vault crypto uses `p384` 0.14 on a newer
  `crypto-bigint`. The risk is low: the ECDH with the security key is ephemeral.
  Fix by updating `authenticator` when it moves to `p256` 0.14.
- Seven unmaintained warnings: `chrono`, `paste`, `serde_cbor`, `ttf-parser`,
  `zbus_names`, `zvariant`, `zvariant_derive`. None is in the crypto path.
  `serde_cbor` parses data from security keys and deserves a look at its source.

Crypto path of `fastwarden-crypto`: all RustCrypto crates plus `coset`, `ciborium`,
`getrandom`, `subtle`, `zeroize` and `tiny-keccak`. Four are young and unaudited:
`ml-kem` 0.3.8, `ml-dsa` 0.1.3, `xaes-256-gcm` 0.1.0 and `rsa` 0.10.0. The first three
serve only V2 accounts. `rsa` has a known timing history (Marvin), which matters
little here because RSA decryption runs locally on data the server sends once.
`tiny-keccak` 2.0.2 is old and stable and supplies only KMAC256 for the composite
KEM. `sha3` could replace it once it offers KMAC.

Licenses: I listed the license of every package in `cargo metadata`. No package is
GPL-only, AGPL or unlicensed. `self_cell` is "Apache-2.0 OR GPL-2.0-only" and `r-efi`
offers MIT, so both are usable. Thirteen packages are MPL-2.0. No dependency comes
from git. I did not run `cargo deny`.

## Checked and found sound

Crypto crate, read line by line against the SDK in `bwrs-ref`:

- Randomness comes from `getrandom` only. IVs and nonces are fresh per message.
- Type 2 data: HMAC-SHA256 over IV and ciphertext, verified in constant time before
  any decryption. Padding errors surface only after the MAC passed, and as the same
  error.
- A key with a MAC half refuses type 0 data. Proved by scratch test
  `type_0_downgrade_is_refused`.
- Stretching uses HKDF-Expand with "enc" and "mac". PBKDF2 and Argon2id inputs match
  the official ones, with the SHA-256 of the salt for Argon2.
- COSE: the constants -70000, -70011 and -72000, the MAC domain string
  `bitwarden.aes256-cbc-hmac-sha256-aead.v1` and the KEM label `MLKEM1024-P384` equal
  the SDK's. Fastwarden checks key id, algorithm and namespace, and authenticates the
  content type.
- Signatures: namespaces are checked, and the signed public key is verified against
  the key derived from the wrapped signing key.
- `FileDecryptor` checks the MAC of the whole file before it hands out data.
- `SymmetricKey` compares with `ct_eq`. Key material is in `Zeroizing` buffers.
- `check_from_server` and `check_new` limits equal the official ones.
- Export crypto in `crates/transfer/src/crypto.rs` checks the MAC first and bounds
  the KDF. `random.rs` draws unbiased numbers by rejection.

Elsewhere:

- Files are 0600 in 0700 folders, written as a random temporary file with
  `create_new` and renamed.
- The control socket is 0600 in a 0700 runtime folder, an flock decides the first
  instance, the peer uid is checked, and lines are limited to 16 KiB.
- The access token and password never appear in error texts or in the `tracing`
  calls I grepped.
- SSO uses PKCE and a random `state`.
- PIN attempts are counted before the attempt.
- Lock clears the keys, the decoded vault, the clipboard and open dialogs
  (`crates/app/src/shell.rs:216-228`).
- Re-prompt guards copy, typing, edit, duplicate, reveal and notes in the vault view,
  the editor and quick access. Export asks for the master password.
- The clipboard marks secrets with the password hint and clears only its own
  content.
- Importers bound depth and KDF work for KeePass files, bcrypt rounds and size for
  SSH keys, and regex backtracking for address patterns.
- Icons must be raster images of at most 1 MiB when the server states the length.

## Not checked

- Nothing ran against a live server or desktop. R1, R2 and R3 need a mock server or
  a session to be proved end to end.
- `crates/platform/src/polkit.rs`, `autotype.rs`, `portal.rs`, `session.rs`,
  `fido2.rs`, `tray.rs`, `browser/manifest.rs`, `browser_profiles.rs` and the second
  half of `clipboard.rs`.
- `crates/core/src/items.rs`, `sends.rs`, `sends_codec.rs`, `policy.rs`, `json.rs`.
- Most importers beyond their limits, `crates/transfer/src/export.rs`, `totp.rs` and
  the generators.
- `crates/model`, including `secret.rs`.
- `crates/crypto/tests/vectors.rs`, so I did not confirm that the test vectors come
  from the official clients.
- Whether `browser.sock` is absent when browser integration is off.
- Whether the window still shows vault data for a frame after lock, and whether an
  `Arc<Vault>` held by a view outlives the lock (`crates/core/src/engine.rs:412-414`).
- Mixing of data between accounts on switch, beyond the reset in `shell.rs`.
- The WebSocket listener's handling of oversized frames.
- GPUI, the vendored interface kit and the Nix packaging.
- `cargo deny`.
