# Settings, and what Fastwarden does outside its window.

# Questions of other programs
refuse = Deny
space-agrees = Enter never agrees here, because it may be meant for another window. Press Space or click.
refused-in = Denied in { $seconds } s without an answer
more-questions = { $count ->
    [one] { $count } more request waits
   *[other] { $count } more requests wait
}
account = Account
ssh-title-login = { $program } wants to sign in to { $host }
ssh-title-login-unknown = { $program } wants to sign in to a server
ssh-title-git = { $program } wants to sign a commit or tag
ssh-title-file = { $program } wants to sign a file
ssh-title-other = { $program } wants to use an SSH key
ssh-server-untold = The program did not say which one
ssh-server-unknown = Unknown, its key is not in your known hosts
ssh-forwarded-by = The request comes from { $host }, through a connection that forwards your agent. Allow it only if you started something there.
ssh-forwarded = The request comes from another computer, through a connection that forwards your agent. Allow it only if you started something there.
ssh-new-server = You have not connected to this server before. Check its fingerprint.
ssh-program-from = { $program }, started by { $parents }
ssh-key = Key
ssh-program = Program
ssh-user = User
ssh-namespace = Purpose
ssh-until-locked = Until locked
ssh-until-locked-covers = Whatever starts this program can sign in to this server as { $user } with this key, without a question. Other servers, users, keys and programs still ask.
ssh-until-locked-covers-forwarded = Every program that can use your agent over there can sign in to this server as { $user } with this key, without a question. Other servers, users and keys still ask.
allow-once = Allow once
allow-until-locked = Allow until locked
browser-unknown = A browser
browser-unlock-title = { $browser } wants to unlock your vault
browser-unlock-text = The Bitwarden extension gets the key of this account. It can read everything in it until you lock it there. Your system asks for your password or fingerprint next.
browser-confirm-title = { $browser } asks if it is you
browser-confirm-text = The Bitwarden extension wants a confirmation before it goes on.
browser-unlock-action = Unlock in the browser
browser-confirm-action = It is me
waiting-program = { $program } waits for an SSH key from your vault.

# Another device signs in
request-title = Sign-in request
request-notification = { $device } wants to sign in as { $email }
request-device = Device
request-place = Address
request-time = Time
request-text = Someone tries to sign in as { $email }. Approve it only if the phrase below is the one shown on that device.
request-approve = Approve
request-approved = The device can sign in now
request-refused = The request was denied
request-gone = This request has expired or was answered on another device.

# Quick access and commands
quick-access = Quick access
quick-access-open = Open quick access
quick-search = Search your vault
quick-locked = Your vault is locked.
quick-signed-out = No account is signed in.
quick-empty = There are no items in this vault yet.
quick-nothing = Nothing matches "{ $query }".
fill-search = Search for a login to type
fill-username = Type username
fill-password = Type password
fill-code = Type code
fill-value = Type value
quick-for = For "{ $title }"
quick-others = Other items
palette-search = Search items and commands
vault-opening = Opening your vault
run-command = Run
open-item = Open
type-it = Type login
nothing-to-copy = This item has nothing to copy.
no-username = This item has no username.
no-password = This item has no password you can use.
no-code = This item has no verification code.
typing-unavailable = Your desktop does not let Fastwarden type into other windows.
typing-failed = Fastwarden could not type into the other window. Copy the values instead.
command-vault = Go to the vault
command-generator = Go to the generator
command-send = Go to Send
command-settings = Settings, { $section }

# Tray
tray-show = Show Fastwarden
tray-lock-account = Lock { $account }
tray-generator = Generator
tray-locked = Fastwarden is locked
tray-unlocked = Fastwarden is unlocked
quit = Quit Fastwarden

# Settings
settings = Settings
settings-account = Account
settings-security = Security
settings-general = General
settings-integrations = Integrations
settings-about = About
settings-search = Search settings
settings-found-in = { $section }, { $group }
settings-nothing = No setting matches "{ $query }".
settings-read-only = Another program writes these settings, most likely home-manager. Change them in its configuration. The file is { $file }. The Account section and the locking can still change here.
change = Change
copy-lines = Copy
try-again = Try again
seconds = { $count ->
    [one] { $count } second
   *[other] { $count } seconds
}
minutes = { $count ->
    [one] { $count } minute
   *[other] { $count } minutes
}
hours = { $count ->
    [one] { $count } hour
   *[other] { $count } hours
}

# Security
group-unlock = Unlocking
pin-setting = Unlock with a PIN
pin-help = Shorter than your master password, and only for this computer. Five wrong PINs turn it off.
pin-forbidden = Your organization does not allow a PIN.
pin-off = PIN unlock is off
pin-on = You can unlock with your PIN now
pin-title = Choose a PIN
pin-text = Letters are allowed too. A longer PIN protects better if someone copies the files of this computer.
pin-repeat = Repeat the PIN
pin-action = Use this PIN
pin-short = Use at least { $count } characters.
pins-differ = The two PINs are not the same.
system-setting = Unlock with the system
system-help = Your login password, or your fingerprint if you set one up.
system-missing = This system cannot ask for it. It needs polkit with a password agent, the policy file of Fastwarden, and a keyring.
no-keyring = No keyring took the token that keeps you signed in, so it is in a file only your user can read. Your vault stays encrypted. A keyring such as GNOME Keyring or KWallet protects it better.
system-prompt = Ask right after the start
system-prompt-help = The system's dialog opens by itself on the first lock screen.
system-on = You can unlock with the system now
system-off = System unlock is off
system-not-confirmed = The system did not confirm that it is you. Nothing changed.
password-on-restart = Master password after a restart
password-on-restart-help = After each start of Fastwarden, the first unlock takes the master password. Without it, the key that the PIN opens is on the disk, and the key for system unlock is in the keyring, where your other programs can read it.
group-lock = Locking, for every account
timeout = Lock after
timeout-help = Counted from the last time you used Fastwarden.
timeout-limited = Your organization allows at most: { $limit }.
timeout-now = At once
timeout-idle = When the computer is idle
timeout-sleep = When the computer sleeps
timeout-screen = When the screen locks
timeout-restart = When Fastwarden restarts
timeout-never = Never
timeout-never-title = Never lock?
timeout-never-text = The keys to the vaults of all your accounts are then stored on this computer. Anyone who can read your files can open them.
timeout-never-action = Never lock
timeout-custom = Other time
timeout-custom-title = Lock after another time
timeout-custom-action = Use this time
timeout-hours = Hours
timeout-minutes = Minutes
timeout-range = Choose between 1 minute and 30 days.
timeout-action = Then
action-lock = Lock
action-lock-help = The vault stays on this computer, encrypted.
action-sign-out = Sign out
action-sign-out-help = The vault leaves this computer. You need the server to come back.
action-forced = Your organization decides this.
group-password = Master password
change-password-help = You sign in again on your other devices.
master-password-changed = Your master password was changed
rotate-key = Also make a new encryption key
rotate-key-help = Only needed if someone may have your current key. It encrypts the whole vault again, and every other device is signed out.
rotate-asking = Asking the server who gets the new key
rotate-people = These people and organizations can open your vault and will get the new key. Ask each of them for their fingerprint phrase. If one differs, cancel, because someone may be trying to steal your key.
rotate-contact = Emergency contact
rotate-organization = Organization that can reset your password
rotate-compared = I compared every phrase
rotate-compare-first = Compare the fingerprint phrases first, then tick the box.
no-master-password = This account has no master password.
kdf-setting = Encryption settings
kdf-help = How much work it takes to try a master password.
kdf-text = Higher values protect a weak master password better, and make every unlock slower. Old phones may fail to unlock with a lot of memory. All your devices are signed out.
kdf-algorithm = Algorithm
kdf-iterations = Iterations
kdf-iterations-range = 2 to 10
kdf-memory = Memory in MiB
kdf-memory-range = 16 to 1024
kdf-parallelism = Threads
kdf-parallelism-range = 1 to 16
kdf-pbkdf2-range = Between 600000 and 2000000.
kdf-argon-range = Check the three numbers against their ranges.
kdf-action = Save encryption settings
kdf-changed = The encryption settings were changed
changed-sign-in-again = { $done }. Sign in again on this device too.
two-step = Two-step login
two-step-help = It is set up in the web vault of your server.
open-web-vault = Open web vault
devices = Devices
phrase-help = Compare it when another device or an administrator shows you one for this account.
devices-loading = Asking the server for your devices
device-seen = used { $when }
device-trusted = trusted
device-this = This device
device-waits = Waits for your approval to sign in
device-review = Review
group-account = Signed in as
group-delete = Delete the account
group-after-start = After a start, for every account
delete-account = Delete account
delete-account-help = Deletes { $email } and everything in its vault from the server.
delete-account-open = Delete account
delete-account-text = The vault, the Sends and the attachments of { $email } are deleted from the server for good. Nobody can bring them back. Export your vault first if you may need it.
delete-account-action = Delete it for good
account-deleted = The account was deleted

# General
group-appearance = Appearance
theme = Theme
theme-system = System
themes-folder = Your own themes
themes-folder-help = A JSON file in this folder is a theme. Changes show at once.
themes-folder-open = Open folder
language = Language
language-system = Same as the system
zoom = Size
zoom-help = Ctrl and + or - change it too.
website-icons = Website icons
website-icons-help = Your server fetches them, so it learns which sites you have logins for.
reduce-motion = Reduce motion
reduce-motion-help = Turns off animations, even when your desktop has them on.
group-copying = Copying
clear-clipboard = Clear the clipboard after
clear-clipboard-help = Only what Fastwarden copied, and only if it is still there.
clear-never = Never
quick-copy = Always show copy buttons in the list
quick-copy-help = Otherwise they appear under the pointer and on the selected item.
minimize-on-copy = Minimize the window after a copy
group-running = Running
run-in-background = Keep running without a window
run-in-background-help = The SSH agent, browsers and quick access need it.
background-needed = SSH keys and browser unlock stop when you close the window.
tray-icon = Tray icon
tray-icon-help = GNOME needs an extension to show it.
open-at-login = Open at login
login-looking = Looking at your session
login-managed = Your system configuration starts Fastwarden. Change it there.
login-unit = Starts fastwarden.service, without a window.
login-entry = Starts without a window.
login-failed = This could not be changed: { $reason }

# Integrations
ssh-agent = SSH agent
ssh-help = Programs like ssh and git use the SSH keys in your vault. The keys never leave Fastwarden.
ssh-forced = The variable FASTWARDEN_SSH_SOCKET keeps it on.
ssh-starting = Starting
ssh-running = { $count ->
    [0] Running. There is no SSH key in your unlocked vaults.
    [one] Running with { $count } key.
   *[other] Running with { $count } keys.
}
ssh-not-running = The agent is not running
ssh-taken = Another program answers on this socket, most likely the official Bitwarden app. Quit it or choose the other socket.
ssh-failed = The agent did not start: { $reason }
ssh-ask = Before a key is used
ssh-ask-always = Always ask
ssh-ask-always-help = You approve each use in a small window.
ssh-ask-once = Ask once
ssh-ask-once-help = Once for each key, program, server and user, until the vault locks. Signatures, such as those of git commits, always ask.
ssh-ask-never = Never ask
ssh-ask-never-help = Every program of yours can use the keys while the vault is open. Requests from other computers are still asked about.
ssh-socket = Socket
ssh-socket-own = Fastwarden's own
ssh-socket-own-help = It works beside another agent.
ssh-socket-bitwarden = The one of the Bitwarden app
ssh-socket-bitwarden-help = Keeps a configuration made for the official app. Only one of the two can run.
ssh-socket-forced = FASTWARDEN_SSH_SOCKET sets it to { $path }
ssh-config = For ssh only
ssh-config-help = Add this to ~/.ssh/config.
ssh-variable = For every program
ssh-variable-help = Signing git commits needs this one. Add it to the environment of your session, for example in ~/.profile, and log in again.
ssh-test = Test
ssh-test-help = Asks the socket for its keys, and ssh which socket it uses.
ssh-test-action = Run test
ssh-testing = Testing
ssh-test-failed = Nothing usable answered: { $reason }
ssh-test-good = { $count ->
    [0] The agent answers and ssh uses it. It has no keys yet.
    [one] The agent answers with { $count } key and ssh uses it.
   *[other] The agent answers with { $count } keys and ssh uses it.
}
ssh-test-elsewhere = { $count ->
    [0] The agent answers without keys, but ssh asks another socket. Use one of the two blocks above.
    [one] The agent answers with { $count } key, but ssh asks another socket. Use one of the two blocks above.
   *[other] The agent answers with { $count } keys, but ssh asks another socket. Use one of the two blocks above.
}
ssh-test-no-ssh = { $count ->
    [0] The agent answers. It has no keys yet. There is no ssh program here to check.
    [one] The agent answers with { $count } key. There is no ssh program here to check.
   *[other] The agent answers with { $count } keys. There is no ssh program here to check.
}
group-browsers = Browsers
browser-setting = Unlock the browser extension
browser-help = The Bitwarden extension asks Fastwarden instead of asking for your master password. You confirm each time with your login password or fingerprint.
browser-needs-system = Your system cannot ask for your password, so Fastwarden gives no key to the extension. It needs polkit with a password agent, and the policy file of Fastwarden.
browser-failed = This did not work: { $reason }
browser-no-proxy = The program fastwarden-browser-proxy is missing from this installation.
browser-none = No supported browser was found. Start your browser once, then come back.
browser-state-off = Not connected
browser-state-on = Connected
browser-state-broken = Connected to a Fastwarden that is not there any more
browser-state-foreign = Connected to another program, most likely the official Bitwarden app
browser-add = Connect
browser-remove = Disconnect
browser-repair = Connect again
browser-replace = Connect to Fastwarden
browser-added = { $browser } can reach Fastwarden now
browser-removed = { $browser } cannot reach Fastwarden any more
browser-replace-title = Replace the other program?
browser-replace-text = { $browser } then asks Fastwarden, and no longer the program it asks now. The official app takes it back if it starts with its browser integration on.
browser-replace-action = Connect to Fastwarden
browser-allow = Turn on biometric unlock in the extension too, under Settings, Account security. A browser that runs already may need a restart.
group-shortcuts = Shortcuts
shortcut = Global shortcut for quick access
shortcut-help = Opens a small search window from any program. Your desktop decides on the keys.
shortcut-asking = Your desktop is asking you about the keys
shortcut-on = { $keys } opens quick access.
shortcut-on-untold = It is on. Your desktop's settings show the keys.
shortcut-refused = The desktop did not allow it. Turn it off and on to be asked again.
shortcut-unavailable = This desktop has no global shortcuts for programs. Use the commands below.
shortcut-own = Commands for your own shortcuts
shortcut-own-help = For desktops where you write the shortcuts yourself, such as Hyprland and Sway.
typing-offered = Ctrl+Enter in quick access types the login into the window you came from.

# About
version = Version { $version }
not-affiliated = Fastwarden is an independent program. It is not affiliated with Bitwarden Inc.
license = License
license-help = Mozilla Public License 2.0. You may use, change and share Fastwarden.
license-open = Read the license
third-party = Work of others
third-party-help = The libraries, fonts and icons in Fastwarden, with their licenses.
third-party-open = Show licenses
