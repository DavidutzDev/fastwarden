# The editor and the generator. The same keys as in fr/editor.ftl.

editor-discard-title = Discard your changes?
editor-discard-text = What you changed in this item is not saved.
editor-discard = Discard changes

## Generator

generator = Generator
generate-password = Generate a password
generate-username = Generate a username
generate-again = Generate another one
passphrase = Passphrase
copy-passphrase = Copy passphrase
copied = Copied
use-password-value = Use this password
use-passphrase = Use this passphrase
use-username = Use this username
length = Length
fewer = Fewer
more = More
generator-uppercase = Upper case letters (A to Z)
generator-lowercase = Lower case letters (a to z)
generator-numbers = Digits (0 to 9)
generator-special = Symbols (!@#$%^&*)
generator-min-numbers = Digits, at least
generator-min-special = Symbols, at least
generator-avoid-ambiguous = Leave out I, l, 1, O and 0
generator-words = Words
generator-separator = Between the words
generator-capitalize = Start each word with a capital
generator-word-number = Add a digit to one word
generator-capitalize-word = Start with a capital
generator-digits = Add digits at the end
generator-limited = Your organization sets limits here.
generator-nothing = Nothing to show yet
generator-type = Type
username-word = Random word
username-plus = Email with a plus
username-catch-all = Catch-all domain
username-subdomain = Email with a subdomain
username-forwarded = Forwarding service
plus-address-help = Adds a plus and a random text before the @. Most providers deliver it to the same mailbox.
subdomain-help = Adds a random subdomain after the @. Your provider has to support it.
domain = Domain
catch-all-help = A domain of yours that accepts mail for any name.
tag-random = Random text
tag-website = Name of the website
generator-needs-email = Enter your email address.
generator-needs-domain = Enter a domain.
forwarder-service = Service
token = API token
token-help = From your { $service } settings. Fastwarden keeps it encrypted on this device.
token-stored = The API token is stored
token-forget = Remove token
alias-domain-help = One of your domains at this service.
alias-create = Create an address
alias-not-yet = No address created yet
forwarder-server = Server address
forwarder-server-help = Leave it empty for { $server }.
forwarder-needs-token = Enter the API token of the service.
forwarder-unreachable = { $service } cannot be reached. Check your connection, then try again.
forwarder-rejected = The service did not accept the API token.
forwarder-refused = The service said: { $reason }
forwarder-unreadable = The service sent an answer that Fastwarden does not understand.
generator-history = History
generator-history-empty = What you generate and copy is kept here, encrypted on this device.
generator-copy-past = Copy this value
generator-clear = Clear history
generator-clear-title = Clear the history?
generator-clear-text = Values you did not save anywhere else are lost.

## Files

file-progress = { $percent } % of { $size }

## Adding and editing

new = New
new-item = New item
new-forbidden = Your organization does not let you add this kind of item.
edit = Edit
clone = Clone
copy-of = { $name } (copy)
new-login = New login
new-card = New card
new-identity = New identity
new-note = New note
new-ssh-key = New SSH key
new-bank-account = New bank account
new-license = New driver's license
new-passport = New passport
edit-login = Edit login
edit-card = Edit card
edit-identity = Edit identity
edit-note = Edit note
edit-ssh-key = Edit SSH key
edit-bank-account = Edit bank account
edit-license = Edit driver's license
edit-passport = Edit passport
save-login = Save login
save-card = Save card
save-identity = Save identity
save-note = Save note
save-ssh-key = Save SSH key
save-bank-account = Save bank account
save-license = Save license
save-passport = Save passport
item-saved = Saved
editor-close = Close the form
conflict-text = This item was changed on another device while you were editing it. Your changes are still here.
conflict-keep = Keep my changes
conflict-load = Load the newer version
copy-left-behind = Passkeys and files are not copied.

## Fields of an item

item-name = Name
folder = Folder
owner-fixed = An item that belongs to an organization stays there.
collections-fixed = You cannot change the collections of this item.
not-set = Not set
brand-other = Other
totp-key = Authenticator key
totp-help = The key or otpauth:// address the website shows when you set up two-step login.
totp-paste = Paste from the clipboard
totp-not-in-clipboard = The clipboard holds no authenticator key.
expires-month = Expires in
expires-year = Expiration year
name-title = Title
first-name = First name
middle-name = Middle name
last-name = Last name
address-line = Address, line { $number }
postal-code = Postal code
city = City
state = State or region
country = Country
date-help = Year, month, day, like 1990-12-31
protection = Protection
reprompt-option = Ask for the master password before showing or using this item

## Problems

item-needs-name = Enter a name.
totp-invalid = This is not a valid authenticator key.
date-invalid = Enter a date like 1990-12-31.
year-invalid = Enter a year with four digits.
key-missing = Generate a key, or import one.
owner-forbidden = Your organization requires an organization as the owner.
field-needs-name = Enter a name for the field.

## Websites and passkeys

add-website = Add website
move-up = Move up
move-down = Move down
match-rule = Fill in on
match-shown = Fills in on: { $rule }
match-default = Default
match-domain = Same domain
match-host = Same host
match-starts = Addresses that start with this
match-exact = This exact address
match-expression = Regular expression
match-never = Never
match-starts-risk = Another website can have an address that starts the same way, and would get your password. End the address with a slash after the domain.
match-expression-risk = An expression that is too broad gives your password to other websites.
autofill-page-load = Fill in when the page loads
autofill-default = Default
autofill-help = For the browser extension.
passkeys = Passkeys
passkey-remove = Remove passkey

## SSH keys

key-text = This item has no key yet.
key-generate = Generate a key
key-paste = Paste a key
key-file = Open a key file
key-import = Import key
key-invalid = This is not a private SSH key.
key-unsupported = Fastwarden does not support this type of key.
key-unreadable = The file cannot be read.
key-passphrase = Passphrase of the key
key-passphrase-title = This key has a passphrase
key-passphrase-text = Fastwarden needs it once, to read the key. The key is then stored in your vault without it.
key-passphrase-needed = Enter the passphrase of the key.
key-passphrase-wrong = This passphrase is not correct.

## Custom fields

add-field = Add field
field-name = Field name
field-text = Text
field-hidden = Hidden text
field-checkbox = Checkbox
field-linked = Linked field
field-on = On
field-off = Off

## Attachments

add-file = Add file
files-save-first = Save the item first, then add files to it.
files-at-once = Files are added and deleted right away, without saving the item.
file-sending = Uploading, { $percent } %
file-sending-stop = Cancel upload
file-added = File added
file-delete = Delete file
file-delete-title = Delete { $file }?
file-deleted = File deleted
