# Send, import, export and reports.

percent = { $count } %
remove = Remove
choose-file = Choose a file
not-a-file = This is not a file.
file-unreadable = This file cannot be read. Check that it still exists and that you may open it.

## Send

send = Send
send-all = All Sends
send-texts = Text Sends
send-files = File Sends
send-chip-all = All
send-kind = Type
send-kind-text = Text
send-kind-file = File
send-search = Search your Sends
send-sort-name = name
send-sort-deletion = deletion date
send-new = New Send
send-edit = Edit Send
send-create = Create Send
send-save = Save Send
send-empty = No Sends yet
send-empty-text = A Send is a link to a text or a file. It deletes itself on the date you choose.
send-empty-texts = No text Sends yet
send-empty-texts-text = Send a code or a note as a link that deletes itself.
send-empty-files = No file Sends yet
send-empty-files-text = Send a file as a link that deletes itself.
send-policy = Your organization has turned Send off. You can still copy and delete the Sends you have.
send-mark-password = Protected by a password
send-mark-emails = Only for certain email addresses
send-mark-disabled = Disabled
send-mark-expired = Expired
send-mark-limit = Opened as often as allowed
left-none = less than a minute
left-minutes = { $count } min
left-hours = { $count ->
    [one] { $count } hour
   *[other] { $count } hours
}
left-days = { $count ->
    [one] { $count } day
   *[other] { $count } days
}
send-deleted-in = Deleted in { $time }
send-dead = Nobody can open this link now. Reason: { $reason }
send-group-link = Link
send-link = Address
send-copy-link = Copy link
send-link-copied = Link copied
send-text-copied = Text copied
send-group-content = Content
send-text = Text to send
send-group-access = Access
send-access = Who can open it
send-anyone = Anyone with the link
send-with-password = Anyone with the link and a password
send-with-emails = Only certain email addresses
send-opened-label = Opened
send-opened = { $count ->
    [one] { $count } time
   *[other] { $count } times
}
send-opened-of = { $count } of { $most } times
send-email-hidden = Hidden from whoever opens it
send-group-time = Dates
send-deletes = Deletion date
send-deletes-help = The link and its content are then deleted for good.
send-expires = Expiration date
send-expires-help = From then on the link no longer opens, but you keep the Send.
send-never = Never
send-hours = { $count ->
    [one] In { $count } hour
   *[other] In { $count } hours
}
send-days = { $count ->
    [one] In { $count } day
   *[other] In { $count } days
}
send-custom = On a date of your choice
send-date = Date
send-time = Time
send-date-example = 2026-12-31
send-time-example = 18:30
send-date-invalid = Enter a date like 2026-12-31 and a time like 18:30.
send-date-past = Choose a moment in the future.
send-date-far = Choose a date in the next 31 days.
send-name = Name
send-name-help = Whoever opens the link sees it.
send-name-missing = Give the Send a name.
send-text-missing = Enter the text to send.
send-hide-text = Hide the text until the reader asks for it
send-drop = Drop a file here, up to 500 MB
send-file-missing = Choose the file to send.
send-file-large = This file is larger than 500 MB. Choose a smaller one.
send-file-remove = Choose another file
send-file-fixed = The file cannot be replaced. Create a new Send for another one.
send-file-premium = Sending files needs a premium membership. You can send a text without one.
send-password-help = Give it to the reader another way than the link.
send-password-keep = Leave it empty to keep the current password.
send-password-missing = Enter a password, or let Fastwarden make one.
send-generate = Generate password
send-emails = Email addresses
send-emails-help = Separate them with commas. Each reader confirms the address with a code.
send-emails-invalid = Enter one or more email addresses, separated by commas.
send-emails-long = This is too long. Use fewer addresses.
send-emails-premium = Limiting a Send to email addresses needs a premium membership. A password works without one.
send-more = More options
send-less = Fewer options
send-most = Maximum number of openings
send-most-help = Leave it empty for no limit.
send-most-invalid = Enter a whole number, 1 or more.
send-hide-email = Hide my email address from the reader
send-hide-email-policy = Your organization asks you to show your email address to the reader.
send-disable = Disable this Send, so that nobody can open it
send-notes = Private note
send-notes-help = Only you see it.
send-uploading = Sending the file
send-uploading-stop = Cancel upload
send-saved = Send saved
send-saved-copied = Send saved, link copied
send-discard-title = Discard your changes?
send-discard-text = What you entered in this Send is lost.
send-discard = Discard changes
send-delete = Delete Send
send-delete-title = Delete { $name }?
send-delete-text = Its link stops working at once. This cannot be undone.
send-deleted = Send deleted
send-remove-password = Remove password
send-remove-password-title = Remove the password?
send-remove-password-text = Anyone with the link can then open this Send.
send-password-removed = Password removed

## Import

import = Import
import-search = Search for a program
import-on-this-computer = Browsers on this computer
import-featured = Most used
import-others = Other programs
import-no-format = Fastwarden reads no format called "{ $query }". Most programs can write a CSV file: try one of a similar program.
import-start = Choose where your items are now
import-start-text = Fastwarden explains how to get the file, and shows what is in it before anything is sent.
import-how = How to get the file
import-drop = Drop the file here
import-paste = Paste the text
import-paste-label = Content of the file
import-paste-read = Read the text
import-use-file = Use a file
import-browser-profile = Profile: { $profile }
import-browser-chromium = Fastwarden reads the passwords saved in this browser. Your system may ask you to unlock its keyring, which holds the browser's key.
import-browser-firefox = Fastwarden reads the passwords saved in this browser. If you set a primary password there, Fastwarden asks for it.
import-browser-read = Read the passwords
import-browser-files = The files of this browser cannot be read. Export its passwords to a CSV file, then import that.
import-browser-locked = The keyring stayed locked. Unlock it when your system asks, then try again.
import-file-password = Password of the file
import-file-text = This file is encrypted. Enter the password it was made with.
import-primary-password = Primary password
import-primary-text = This browser protects its passwords with a primary password.
import-key-file = Key file
import-open = Open the file
import-start-over = Back
import-reading = Reading your items
import-error-unsupported = Fastwarden cannot read this version of the format. Export the file again with a newer version of the program.
import-error-format = This file is not in the chosen format. Check the program and the file.
import-error-damaged = This file is damaged. Export it again.
import-error-large = This file is too large.
import-error-password-needed = This file needs a password.
import-error-password = This password is wrong.
import-error-password-or-key = The password or the key file is wrong.
import-error-encrypted = Fastwarden cannot open this kind of encryption. Export the file without encryption.
import-error-account = Another account encrypted this file, or this account before its key changed. Export it again with a password.
import-error-forbidden = This file has definitions that are not safe to read.
import-nothing = There is no item in this file.
import-found = What Fastwarden found
import-warnings = { $count ->
    [one] { $count } remark
   *[other] { $count } remarks
}
import-more-warnings = { $count ->
    [one] and { $count } more
   *[other] and { $count } more
}
import-policy = Your organization asks its members to keep items in an organization, not in their own vault.
import-into-folder = Put into the folder
import-into-collection = Put into the collection
import-no-collection = No collection
import-choose-collection = Choose a collection
import-action = { $count ->
    [one] Import { $count } item
   *[other] Import { $count } items
}
import-duplicates = Items that are already in your vault are not recognized. They will be there twice.
import-sending = Encrypting and sending your items
import-done = { $count ->
    [one] { $count } item imported
   *[other] { $count } items imported
}
import-delete-file = Check that everything is there. Then delete the file you imported, because others could read it.
import-show-vault = Show my vault
import-again = Import something else

## Export

export = Export
export-from = Export from
export-from-mine = Your own items and folders. Items of organizations and items in the trash are left out.
export-from-organization = All items and collections of the organization that you can see.
export-from-managed = The items in the collections that you manage.
export-format = Format
export-encrypted = JSON, encrypted
export-encrypted-help = Best for a backup. Keeps every kind of item.
export-json = JSON
export-json-help = Keeps every kind of item. Other programs can read it.
export-csv = CSV
export-csv-help = A table of logins and notes only. Other kinds of items are left out.
export-zip = ZIP with attachments
export-zip-help = The JSON file and all your attached files.
export-protect = Protection
export-by-password = With a password
export-by-account = For this account only
export-password-help = Any account can import the file with this password. Without it, nobody can open the file.
export-restricted-help = Only this account can import the file, and only until its encryption key changes.
export-password = Password of the file
export-password-missing = Choose a password for the file.
export-repeat = Repeat the password
export-plain-warning = This file is not encrypted. Anyone who gets it can read all your passwords. Delete it as soon as you no longer need it.
export-master-help = Confirms that it is you.
export-no-master = This account has no master password, so Fastwarden cannot confirm that it is you.
export-action = Export
export-no-access = You may no longer export the items of this organization.
export-failed = The file could not be written. Choose another folder, then try again.
export-disk-full = There is not enough room for the file. Free some space, then try again.
export-not-allowed-there = You may not write in this folder. Choose another one.
export-done = { $count ->
    [one] { $count } item is now in { $file }
   *[other] { $count } items are now in { $file }
}
export-done-attachments = { $count ->
    [one] { $count } item is now in { $file }. Attached files: { $attachments }
   *[other] { $count } items are now in { $file }. Attached files: { $attachments }
}
export-skipped = { $count ->
    [one] { $count } item is missing. This format has no place for it, or it cannot be decrypted.
   *[other] { $count } items are missing. This format has no place for them, or they cannot be decrypted.
}
export-missing = Attached files that could not be downloaded
export-forbidden = Your organization does not allow exports
export-forbidden-text = Ask an administrator if you need a copy of your items.

## Reports

reports = Reports
report-chip = { $name }: { $count }
report-reused = Reused
report-weak = Weak
report-exposed = Exposed
report-unsecured = Not encrypted
report-incomplete = Incomplete
report-reused-text = Logins that share a password. If one website loses it, the others are open too.
report-weak-text = Passwords that are easy to guess. The weakest come first.
report-exposed-text = Passwords that were made public in a data breach. Attackers try those first.
report-unsecured-text = Websites saved with an http address. What you type there can be read on the way. Try https instead.
report-incomplete-text = Logins that lack something you need to sign in or to fill in a form.
report-reused-group = { $count ->
    [one] The same password in { $count } login
   *[other] The same password in { $count } logins
}
report-exposed-count = { $count ->
    [one] Seen { $count } time
   *[other] Seen { $count } times
}
report-no-username = no username
report-no-password = no password
report-no-website = no website
report-exposed-how = Fastwarden asks the service Have I Been Pwned. For each password it sends the first 5 characters of a fingerprint (SHA-1), gets every known fingerprint that starts with them, and compares them here. Your passwords and usernames are not sent.
report-search = Search my passwords
report-search-again = Search again
report-searching = { $done } of { $total } passwords checked
report-partly = Fastwarden checked { $done } of { $total } passwords. Search again to check them all.
report-stop = Stop
report-working = Checking your logins
report-checked = { $count ->
    [one] { $count } login checked
   *[other] { $count } logins checked
}
report-reused-none = No password is used twice
report-weak-none = No weak passwords
report-exposed-none = None of your passwords is in a known data breach
report-unsecured-none = Every website address is encrypted
report-incomplete-none = Nothing is missing
report-two-step = No two-step sign-in
report-two-step-text = Logins for websites that offer codes from an authenticator, while yours has none saved.
report-two-step-how = Fastwarden fetches a public list of websites from 2fa.directory and compares it here. Your websites are not sent.
report-two-step-fetch = Fetch the list
report-two-step-fetching = Fetching the list
report-two-step-failed = 2fa.directory could not be reached. Try again later.
report-two-step-none = Every website that offers codes has one saved
report-two-step-page = How to turn it on
report-no-logins = No logins to check
report-no-logins-text = Reports look at the passwords and websites of your logins. Add or import some first.

## How to get the file of each program

import-how-bitwardenjson = In a Bitwarden client, open Tools (or Settings), Export vault, and choose .json, .json (Encrypted) or .zip. An export restricted to an account can only be read by that account.
import-how-bitwardencsv = In a Bitwarden client, open Tools (or Settings), Export vault, and choose .csv. The JSON formats are more complete.
import-how-chromium = Open the password manager in the browser's settings, choose Settings and then Export passwords (Download file), and save the CSV file.
import-how-dashlanecsv = In the Dashlane web app, open My account, Settings, Export data, and choose CSV. Import the ZIP file as it is, or each CSV file in it.
import-how-firefoxcsv = Open about:logins in Firefox, then the menu at the top right, and choose Export passwords.
import-how-keepass2xml = In KeePass 2, choose File, Export, and KeePass XML (2.x). In KeePassXC, choose Database, Export, XML File.
import-how-keeper = In the Keeper web vault or desktop app, open Settings, Export, and choose .csv or .json. The JSON file is more complete.
import-how-lastpasscsv = In the LastPass browser extension, open Account options, Advanced, Export, or in the web vault Advanced options, Export. If a page with text opens instead of a download, save that text in a file.
import-how-safaricsv = In Safari, choose File, Export, Passwords. In the Passwords app, choose File, Export All Passwords to File.
import-how-1password1pux = In 1Password 8 for the desktop, choose File, Export, your account, and the 1PUX format.
import-how-1password1pif = In 1Password 6 or 7, choose File, Export, All Items, and the 1Password Interchange Format. The file is data.1pif in the folder that is made.
import-how-1password-old = In 1Password 6 or 7, select all items, then choose File, Export, Selected Items, and the CSV format with all fields.
import-how-ascendocsv = In DataVault, choose Tools, Export, and CSV.
import-how-avastcsv = In Avast Passwords, open Settings, Import/Export, and export to CSV.
import-how-avastjson = In Avast Passwords, open Settings, Import/Export, and export to JSON.
import-how-aviracsv = In the Avira Password Manager web dashboard, open Settings and export your passwords.
import-how-blackberrycsv = In Password Keeper, open Settings, Import / Export, and export an unencrypted file.
import-how-blurcsv = In the Blur dashboard, open Settings, Export Data, and choose Accounts.
import-how-buttercupcsv = In Buttercup for the desktop, unlock the vault and choose Vault, Export, CSV.
import-how-clipperzhtml = In Clipperz, open Data, Export, and download the HTML and JSON file.
import-how-codebookcsv = In Codebook for the desktop, choose File, Export All, and the CSV format.
import-how-dashlanejson = In an older Dashlane desktop app, choose File, Export, Unsecured archive (readable) in JSON format.
import-how-delineacsv = In Secret Server, open Administration, Export / Import, and export to CSV with folder paths.
import-how-delineaxml = In Secret Server, open Administration, Export / Import, and export to XML.
import-how-encryptrcsv = In Encryptr 2.1 or newer, open Settings and choose Export.
import-how-enpasscsv = In Enpass for the desktop, choose File, Export, and the CSV format. The JSON format is more complete.
import-how-enpassjson = In Enpass 6 for the desktop, choose File, Export, and the JSON format.
import-how-fsecurefsk = In F-Secure KEY, open Settings, Export Passwords.
import-how-gnomejson = Install python-keyring and python-gnomekeyring, and dump the login keyring to JSON with a script. Only web passwords are imported.
import-how-kasperskytxt = In Kaspersky Password Manager, open Settings, Import/Export, and export to a text file.
import-how-keepasskdbx = Choose the database file itself, and give its password, its key file, or both.
import-how-keepassxcsv = In KeePassX or KeePassXC, choose Database, Export, and CSV.
import-how-keepercsv = In Keeper, open Settings, Export, and choose .csv.
import-how-keeperjson = In Keeper, open Settings, Export, and choose .json.
import-how-logmeoncecsv = In the LogMeOnce dashboard, open the menu and choose Export, then CSV.
import-how-meldiumcsv = In the Meldium web vault, open Settings and export your data.
import-how-msecurecsv = In mSecure for the desktop, choose File, Export, CSV File.
import-how-mykicsv = In the Myki desktop app, choose Export data. Import each of its CSV files.
import-how-netwrixpasswordsecure = In Netwrix Password Secure, select the passwords and export them to CSV.
import-how-nordpasscsv = In NordPass for the desktop, open Settings, Export Items, and choose the unencrypted CSV file.
import-how-padlockcsv = In Padlock, open Settings, Export Data, and choose CSV.
import-how-passboltcsv = In Passbolt, select the passwords, choose Export, and the csv (lastpass) format.
import-how-passkeepcsv = In PassKeep, open Settings and export to CSV.
import-how-passkyjson = In Passky, open Import & Export, Export, and choose Passky without encryption.
import-how-passmanjson = In Passman, open Settings, Export credentials, and choose JSON.
import-how-passpackcsv = In Passpack, open Settings, Export, and save the comma-separated values as a file.
import-how-passwordagentcsv = In Password Agent, choose File, Export, and CSV.
import-how-passwordbossjson = In Password Boss for the desktop, choose File, Export data, Password Boss JSON - not encrypted.
import-how-passworddepot17xml = In Password Depot 17, choose Tools, Export, and XML without encryption.
import-how-passworddragonxml = In Password Dragon, choose File, Export, To XML, with all rows and all columns.
import-how-pwsafexml = In Password Safe, choose File, Export To, XML format.
import-how-passwordxpcsv = In Password XP, choose File, Export, and CSV with a header row.
import-how-passwordwallettxt = In PasswordWallet, choose File, Export, Visible entries to text file, and leave the format as it is.
import-how-protonpass = In the Proton Pass browser extension or web app, open Settings, Export, and choose the ZIP format, not the one encrypted with PGP.
import-how-psonojson = In the Psono web client, open Other, Export, and choose JSON.
import-how-remembearcsv = In RememBear for the desktop, open Settings and choose Export, then CSV.
import-how-roboformcsv = In RoboForm, open Options, Account & Data, Export, and choose CSV.
import-how-safeincloudxml = In SafeInCloud for the desktop, choose File, Export, As XML.
import-how-saferpasscsv = In the SaferPass browser extension, open Settings and choose Export.
import-how-securesafecsv = In SecureSafe, open the settings and export the passwords to CSV.
import-how-splashidcsv = In SplashID for the desktop, choose File, Export, and CSV.
import-how-stickypasswordxml = In Sticky Password for the desktop, choose Menu, Export, Export all, and the unencrypted XML format.
import-how-truekeycsv = In the True Key app, open App Settings, Export Data, and continue to the CSV file.
import-how-upmcsv = In Universal Password Manager, choose Database, Export.
import-how-yoticsv = In Yoti Password Manager, open the settings and choose Export.
import-how-zohovaultcsv = In Zoho Vault, open Tools (or Settings), Export Secrets, and choose the General CSV format.
