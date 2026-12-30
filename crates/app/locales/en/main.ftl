# English. The same keys are in fr.ftl; a test checks it.
# Short, plain, second person. Buttons name what they do.

app-name = Fastwarden
close = Close
cancel = Cancel
continue = Continue
show = Show
hide = Hide
yes = Yes
no = No
optional = Optional
no-name = No name
unlock = Unlock
restore = Restore
rename = Rename

## Dates and sizes

month-1 = January
month-2 = February
month-3 = March
month-4 = April
month-5 = May
month-6 = June
month-7 = July
month-8 = August
month-9 = September
month-10 = October
month-11 = November
month-12 = December
date = { $day } { $month } { $year }
date-time = { $date }, { $time }
ago-now = just now
ago-minutes = { $count } min ago
ago-hours = { $count } h ago
size-bytes = { $count } B
size-kilobytes = { $count } kB
size-megabytes = { $size } MB

## Errors

error-network = The server cannot be reached. Check your connection, then try again.
error-server = The server answered with error { $status }. Try again in a moment.
error-too-many = The server had too many requests. Wait a minute, then try again.
error-wrong-login = The email or the master password is wrong.
error-wrong-code = This code is wrong or too old. Enter the newest one.
error-new-device = The server does not know this device yet. Sign in with your master password once.
error-wrong-password = The master password is wrong.
error-wrong-pin = { $count ->
    [one] The PIN is wrong. One try left.
   *[other] The PIN is wrong. { $count } tries left.
}
error-pin-off = Too many wrong PINs. Use your master password.
error-locked = The vault is locked. Unlock it, then try again.
error-signed-out = You are signed out. Sign in again.
error-not-found = This item no longer exists.
error-premium = The server needs a premium membership for this.
error-policy = Your organization does not allow this: { $policy }
error-conflict = This item was changed on another device. Sync, then try again.
error-crypto = This data could not be decrypted.
error-device-key = The server changed the key of the other device after you saw its fingerprint. Nothing was sent. Refuse this request, and tell whoever runs the server.
error-weaker-password = The server asks for a weaker protection of your master password than before. Your password was not sent. Check with whoever runs the server before you sign in.
error-older-keys = The server sent older account keys than before. The vault stays closed. Tell whoever runs the server.
error-unconfirmed = The list of people who get the new key has changed. Nothing was sent. Compare the fingerprints again.
error-redirected = The server sends requests on to { $target }. Fastwarden does not follow, to protect your password. If you trust this address, enter it as the server address.
error-invalid = This did not work: { $reason }
refusal-file-too-large = The file is larger than 500 MB.
refusal-file-empty = The file is empty.
refusal-file-only = Only a file can be sent, not a folder.
refusal-file-changed = The file changed while it was read. Try again.
refusal-file-name = The file has no usable name. Rename it, then try again.
refusal-file-exists = There is a file with this name already. Choose another name.
refusal-pin-short = The PIN needs at least 4 characters.
refusal-pin-unset = PIN unlock is off. Use your master password.
refusal-keyring-empty = The system keyring no longer has the key. Use your master password.
refusal-no-password = This account has no master password.
refusal-read-only = You may read this item but not change it.
refusal-broken-item = This item could not be decrypted, so it cannot be saved.
refusal-broken-lost = One item cannot be decrypted and would be lost. Delete it first.
refusal-same-id = This account is already here with another server address. Remove it from Fastwarden first.
refusal-device-refused = The other device refused the request.
refusal-device-no-key = The other device approved without sending the key. Try again.
error-storage = The files of Fastwarden could not be read or written: { $reason }
error-cancelled = Cancelled.
failed-title = Fastwarden could not start
failed-hint = { $reason }. Check that your user owns them, then start Fastwarden again.

## Signing in

signin-title = Sign in
email = Email
email-invalid = Enter your email address.
remember-email = Remember my email
signin-sso = Use single sign-on
password-title = Enter your master password
master-password = Master password
password-missing = Enter your master password.
signin-action = Sign in
signin-device = Sign in with another device
forgot-password = Get your password hint
change-account = Change
cancel-signin = Cancel sign-in
create-account = Create account
back-to-signin = Back to sign-in
back-to-vault = Back
signed-in-accounts = Your accounts
forget-account = Remove account
forget-title = Remove this account?
forget-text = Fastwarden forgets { $email } and its settings on this device. Your vault stays on the server.
signed-out-by-server = The server signed out { $email }. Sign in again.
signed-out-here = Fastwarden signed out { $email }, because of the security settings of this account. Sign in again to open its vault.

server = Server
server-us = Bitwarden, United States
server-eu = Bitwarden, European Union
server-own = Your own Vaultwarden or Bitwarden server
self-hosted = Self-hosted server
server-url = Server address
server-url-help = The address you open the web vault with.
server-exposed = This address starts with http, so nothing encrypts the connection. Others on the network can read it and take over your session. Use https if you can.
server-more = Set the address of each service
server-fewer = Hide the services
server-web-vault = Web vault
server-api = API
server-identity = Identity
server-icons = Icons
server-notifications = Notifications
server-save = Use this server
server-not-an-address = This is not a web address.
server-missing = Enter the server address, or at least the API and identity addresses.

verification-code = Verification code
recovery-code = Recovery code
yubikey-code = YubiKey code
code-missing = Enter the code.
code-sent = A new code is on its way.
send-again = Send again
two-step-remember = Do not ask on this device for 30 days
other-methods = Other methods
open-browser = Open the browser
open-browser-again = Open the browser again
browser-opened = Go on in your browser. Fastwarden continues when you are done.
method-authenticator = Authenticator app
method-email = Email
method-yubikey = YubiKey code
method-duo = Duo
method-duo-organization = Duo, from your organization
method-webauthn = Security key
method-recovery = Recovery code
text-authenticator = Enter the 6-digit code from your authenticator app.
text-email-to = Enter the code sent to { $address }.
text-email = Enter the code sent to your email address.
text-yubikey = Put the cursor in the field, then touch your YubiKey.
text-duo = Duo opens in your browser.
text-webauthn = Your browser asks for the security key.
text-recovery = A recovery code turns two-step login off for your account.

new-device-title = Is this you?
new-device-text = This device is new. Enter the code sent to { $email }.
decrypt-title = Confirm it is you
decrypt-text = You are signed in. This device still needs the key to your vault.
decrypt-new-user = You are signed in. Finish joining your organization in the web vault first.
decrypt-device = Approve from another device
decrypt-admin = Ask an administrator
decrypt-password = Use the master password
trust-device = Trust this device
wait-title = Waiting for approval
wait-device-text = Open Bitwarden on another device and approve this one. Check that it shows the same phrase.
wait-admin-text = An administrator of your organization has to approve. You can close Fastwarden and come back.
fingerprint-phrase = Fingerprint phrase
wait-status = Waiting for an answer
link-failed = The browser reported a failure. Open the page again, or sign in another way.
link-refused = Fastwarden was not waiting for this link and ignored it. If you were signing in, start again here.
browser-title = Go on in your browser
browser-text = Fastwarden continues by itself when you have signed in there.
sso-title = Single sign-on
sso-text = Your organization's sign-in page opens in the browser.
sso-identifier = Organization identifier
sso-missing = Enter the identifier your organization gave you.
connector-title = Is this your organization's server?
connector-text = It will hold the key to your vault. If you do not know this address, cancel and ask your administrator.
connector-action = Trust this server

hint-title = Password hint
hint-text = The hint you wrote for yourself comes by email.
hint-action = Send the hint
hint-sent-title = Check your email
hint-sent-text = If there is an account with this address, its hint is on the way.

register-title = Create an account
your-name = Name
register-mailed-title = Check your email
register-mailed-text = Open the link sent to { $email } to finish. Then sign in here.
register-password-title = Choose a master password
register-password-text = It opens your vault. Nobody can recover it for you, not even the server.
registered-title = Your account is ready
registered-text = Sign in with your new master password.
new-master-password = New master password
current-password = Current master password
repeat-password = Repeat the master password
password-hint = Hint
password-hint-help = Optional. The server can read it, so do not write the password here.
password-length = At least { $count } characters
password-short = Use at least { $count } characters.
passwords-differ = The two passwords are not the same.
hint-is-password = The hint must not be the password.
password-needs-upper = Your organization asks for an upper case letter.
password-needs-lower = Your organization asks for a lower case letter.
password-needs-number = Your organization asks for a digit.
password-needs-special = Your organization asks for one of !@#$%^&*
password-weak-for-policy = Your organization asks for a stronger password.
strength-very-weak = Very weak
strength-weak = Weak
strength-fair = Fair
strength-good = Good
strength-strong = Strong
set-password-title = Choose a master password
set-password-text = { $organization } asks its members to have one.
set-password-action = Save master password
change-password-title = Change your master password
change-password-reset = An administrator reset your master password. Choose a new one to go on.
change-password-policy = Your master password is weaker than your organization allows.
change-password-action = Change master password

## Locked

locked-title = Your vault is locked
pin = PIN
pin-missing = Enter your PIN.
use-password = Use the master password
use-pin = Use the PIN
unlock-system = Use the system password
system-denied = The system did not allow it. Try again, or use the master password.
system-unavailable = The system cannot ask you now. Use the master password.
system-waiting = Waiting for the system
other-accounts = Other accounts

## Accounts

account-menu = Account of { $name }
accounts = Accounts
account-unlocked = { $server }, unlocked
account-locked = { $server }, locked
account-signed-out = { $server }, signed out
add-account = Add account
lock-now = Lock
lock-all = Lock all accounts
sign-out = Sign out
sign-out-title = Sign out?
sign-out-text = { $email } will need the master password and any second step to come back.

## Sidebar

all-items = All items
favorites = Favorites
logins = Logins
cards = Cards
identities = Identities
notes = Notes
ssh-keys = SSH keys
bank-accounts = Bank accounts
licenses = Driver's licenses
passports = Passports
archive = Archive
trash = Trash
folders = Folders
no-folder = No folder
organizations = Organizations
organization-disabled = { $name } (suspended)
expand = Expand
collapse = Collapse
show-sidebar = Show sidebar
hide-sidebar = Hide sidebar
sync-now = Sync now
syncing = Syncing
synced = Your vault is up to date
synced-when = Synced { $when }
never-synced = Not synced yet
offline = Offline
offline-since = Offline, synced { $when }
sync-failed = The last sync failed

## List

search-vault = Search your vault
clear-search = Clear search
loading-vault = Opening your vault
chip-owner = Owner
chip-folder = Folder
chip-type = Type
chip-sort = Sort: { $order }
chip-sort-default = Sort
all-owners = All owners
all-folders = All folders
all-types = All types
my-vault = My vault
clear-filters = Clear
sort-relevance = best match
sort-name = name, A to Z
sort-name-descending = name, Z to A
sort-changed = last changed
sort-unchanged = longest unchanged
sort-newest = newest
sort-oldest = oldest
more-actions = More actions
selected = { $count } selected
clear-selection = Clear selection
broken-short = Cannot be decrypted

no-match = No match
no-match-text = Nothing here matches "{ $query }".
no-match-filters = No item fits all the filters.
show-everything = Clear search and filters
show-all-items = Show all items
empty-vault = Your vault is empty
empty-vault-text = Create an item with New, or bring your passwords from a browser or another program.
empty-vault-import = Import passwords
empty-trash = The trash is empty
empty-trash-text = Deleted items stay here for 30 days.
empty-archive = Nothing in the archive
empty-archive-text = Archive an item to keep it without seeing it in lists or autofill.
empty-favorites = No favorites yet
empty-favorites-text = Use the star of an item to keep it here.
empty-kind = Nothing of this type
empty-kind-text = Your vault has no item of this type.
empty-folder = This folder is empty
empty-folder-text = Use "Move to folder" in an item's menu to fill it.
empty-collection = Nothing here
empty-collection-text = Items that members assign to this collection appear here.

## Actions

copy-username = Copy username
copy-password = Copy password
copy-code = Copy one-time code
copy-card-number = Copy card number
copy-security-code = Copy security code
copy-email = Copy email
copy-phone = Copy phone number
copy-notes = Copy notes
copy-public-key = Copy public key
copy-fingerprint = Copy fingerprint
copy-account-number = Copy account number
copy-iban = Copy IBAN
copy-license-number = Copy license number
copy-passport-number = Copy passport number
copy-value = Copy: { $field }
copied-username = Username copied
copied-password = Password copied
copied-code = One-time code copied
copied-card-number = Card number copied
copied-security-code = Security code copied
copied-email = Email copied
copied-phone = Phone number copied
copied-notes = Notes copied
copied-public-key = Public key copied
copied-fingerprint = Fingerprint copied
copied-account-number = Account number copied
copied-iban = IBAN copied
copied-license-number = License number copied
copied-passport-number = Passport number copied
code-unreadable = The authenticator key of this item is not valid.
open-website = Open website
favorite = Add to favorites
unfavorite = Remove from favorites
move-to-folder = Move to folder
moved-to = Moved to { $folder }
moved-out = Moved out of the folder
archive-action = Archive
unarchive = Take out of the archive
archived = { $count ->
    [one] Item archived
   *[other] { $count } items archived
}
unarchived = { $count ->
    [one] Item taken out of the archive
   *[other] { $count } items taken out of the archive
}
trash-action = Move to trash
trashed = { $count ->
    [one] Item moved to the trash
   *[other] { $count } items moved to the trash
}
restored = { $count ->
    [one] Item restored
   *[other] { $count } items restored
}
delete-forever = Delete forever
delete-one-title = Delete { $name } forever?
delete-title = { $count ->
    [one] Delete this item forever?
   *[other] Delete { $count } items forever?
}
delete-text = This cannot be undone.
deleted = { $count ->
    [one] Item deleted
   *[other] { $count } items deleted
}

assign = Assign to collections
assign-title = { $count ->
    [one] Assign item to collections
   *[other] Assign { $count } items to collections
}
change-collections = Change collections
assign-text = { $organization } becomes the owner. Its members with access to a collection see what is in it. This cannot be undone.
owner = Owner
collections = Collections
no-collections = You cannot add items to any collection of this organization.
assign-needs-one = Choose at least one collection.
assign-action = Assign
assigned = Collections saved

new-folder = New folder
create-folder = Create folder
rename-folder = Rename folder
folder-name = Name
folder-help = Use / to put it inside another folder: Work/Servers
folder-needs-name = Give the folder a name.
folder-saved = Folder saved
delete-folder = Delete folder
delete-folder-title = Delete the folder { $folder }?
delete-folder-text = Its items stay in your vault, without a folder.
folder-deleted = Folder deleted

reprompt-title = Confirm your master password
reprompt-text = This item is set to ask before its secrets are used.

## Item

back-to-list = Back to the list
close-item = Close
kind-login = Login
kind-card = Card
kind-identity = Identity
kind-note = Note
kind-ssh-key = SSH key
kind-bank-account = Bank account
kind-license = Driver's license
kind-passport = Passport
broken-title = This item cannot be decrypted
broken-text = Its key is missing or damaged. It may open on another device. You can only delete it here.

group-login = Login details
group-websites = Websites
group-card = Card details
group-personal = Personal details
group-identification = Identification
group-contact = Contact
group-ssh = Key
group-bank = Account details
group-license = License details
group-passport = Passport details
group-notes = Notes
group-custom = Custom fields
group-attachments = Attachments

username = Username
password = Password
totp = One-time code
passkey = Passkey
passkey-created = Created { $date }
website = Website
website-number = Website { $number }
insecure-website = This address is not encrypted (http).
weak-password = Weak password
check-breach = Look for this password in known data breaches
breach-none = Not found in known data breaches
breach-found = { $count ->
    [one] Found once in data breaches. Change it.
   *[other] Found { $count } times in data breaches. Change it.
}
withheld = Hidden by your organization
notes-label = Text
linked-missing = Linked to a field that does not exist

cardholder = Name on card
card-number = Number
card-brand = Brand
card-expires = Expires
security-code = Security code
full-name = Name
company = Company
ssn = Social security number
passport-number = Passport number
license-number = License number
phone = Phone
address = Address
private-key = Private key
public-key = Public key
fingerprint = Fingerprint
bank-name = Bank
name-on-account = Name on account
account-type = Account type
bank-checking = Checking
bank-savings = Savings
bank-certificate = Certificate of deposit
bank-credit-line = Line of credit
bank-investment = Investment or brokerage
bank-money-market = Money market
bank-other = Other
account-number = Account number
routing-number = Routing number
branch-number = Branch number
swift-code = SWIFT code
iban = IBAN
bank-phone = Bank phone number
birth-date = Date of birth
license-class = Class
issuing-country = Issuing country
issuing-state = Issuing state
issuing-authority = Issuing authority
issue-date = Issued
expiration-date = Expires
surname = Surname
given-names = Given names
sex = Sex
birth-place = Place of birth
nationality = Nationality
passport-type = Type
national-id = National identification number

save-file = Save file
file-saved = File saved
save-file-stop = Cancel download
no-file-dialog = No file dialog is available. Install a desktop portal, such as xdg-desktop-portal-gtk.
created = Created
changed = Last changed
password-changed = Password changed
archived-on = Archived
deleted-on = Deleted
password-history = Password history
password-history-count = Password history ({ $count })
