//! Reading what other password managers and browsers export.
//!
//! Files are untrusted. Sizes are limited, XML must not declare entities, and
//! an entry that makes no sense becomes a warning while the rest is imported.

mod bitwarden;
pub mod browser;
mod dashlane;
mod enpass;
mod item;
mod json_files;
mod keepass;
mod keeper;
mod lastpass;
mod nordpass;
mod onepassword;
mod proton;
mod simple;
mod slots;
mod tables;
mod text;
mod text_files;
mod xml_files;

#[cfg(test)]
mod tests;

use fastwarden_model::{Cipher, Secret};
use item::Sink;
use simple::Simple;
use thiserror::Error;

/// Archives with attachments are larger, but only their text is read.
const MAX_FILE: usize = 512 * 1024 * 1024;

/// A program whose files can be read.
pub struct ImportFormat {
    /// The id the official clients use.
    pub id: &'static str,
    pub name: &'static str,
    /// Without a dot, most likely first.
    pub extensions: &'static [&'static str],
    /// Shown above the alphabetical list.
    pub featured: bool,
    /// How to get the file.
    pub instructions: &'static str,
    parser: Parser,
}

enum Parser {
    Simple(Simple),
    Custom(fn(&[u8], &mut Options, &mut Sink) -> Result<(), ImportError>),
}

/// Decrypts a text of an account-restricted Bitwarden export. The second text
/// is the item's own wrapped key, when it has one.
pub type Decrypt<'a> = dyn FnMut(&str, Option<&str>) -> Option<Secret> + 'a;

#[derive(Default)]
pub struct Options<'a> {
    /// For encrypted files.
    pub password: Option<&'a str>,
    /// The content of a KeePass key file.
    pub key_file: Option<&'a [u8]>,
    /// Import into an organization. Groups then become collections, of which
    /// an item may have several.
    pub organization: bool,
    pub decrypt: Option<&'a mut Decrypt<'a>>,
    /// Set for servers without bank accounts, driver's licenses and passports.
    /// These items then become notes and identities with fields.
    pub old_kinds_only: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Imported {
    pub ciphers: Vec<Cipher>,
    /// Names, nested with `/`. Folders or collections, by the target.
    pub folders: Vec<String>,
    /// Position of an item, position of its folder.
    pub links: Vec<(usize, usize)>,
    /// What was left out or changed, for the user to read.
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum ImportError {
    #[error("this format is unknown")]
    UnknownFormat,
    #[error("the file is not in the chosen format")]
    WrongFormat,
    #[error("the file is damaged")]
    Damaged,
    #[error("the file is too large")]
    TooLarge,
    #[error("the file needs a password")]
    PasswordNeeded,
    #[error("the password or the key file is wrong")]
    WrongPassword,
    #[error("the file is encrypted in a way that cannot be read, export it without encryption")]
    Encrypted,
    #[error("the file was encrypted by another account, or before its key changed")]
    OtherAccount,
    #[error("the file has definitions that are not allowed")]
    Forbidden,
    #[error("this version of the format is not supported")]
    Unsupported,
}

/// Every format, the featured ones first and the rest by name.
pub fn formats() -> &'static [ImportFormat] {
    FORMATS
}

/// Reads a file. `format` is an [`ImportFormat::id`].
///
/// A KeePass database or an encrypted export takes as long as its key
/// derivation, so call it off the interface thread.
pub fn import(format: &str, bytes: &[u8], options: &mut Options) -> Result<Imported, ImportError> {
    let format = FORMATS
        .iter()
        .find(|known| known.id == format)
        .ok_or(ImportError::UnknownFormat)?;
    if bytes.len() > MAX_FILE {
        return Err(ImportError::TooLarge);
    }
    let mut sink = Sink {
        one_group: !options.organization,
        ..Sink::default()
    };
    match &format.parser {
        Parser::Simple(columns) => columns.read(bytes, &mut sink)?,
        Parser::Custom(read) => read(bytes, options, &mut sink)?,
    }
    let mut imported = sink.done();
    if options.old_kinds_only {
        imported.ciphers = imported
            .ciphers
            .into_iter()
            .map(item::without_new_kinds)
            .collect();
    }
    Ok(imported)
}

const fn format(
    id: &'static str,
    name: &'static str,
    extensions: &'static [&'static str],
    parser: Parser,
    instructions: &'static str,
) -> ImportFormat {
    ImportFormat {
        id,
        name,
        extensions,
        featured: false,
        instructions,
        parser,
    }
}

const fn featured(mut format: ImportFormat) -> ImportFormat {
    format.featured = true;
    format
}

use Parser::{Custom, Simple as Columns};

const CHROMIUM: &str = "Open the password manager in the browser's settings, choose Settings and \
     then Export passwords (Download file), and save the CSV file.";
const ONEPASSWORD_OLD: &str = "In 1Password 6 or 7, select all items, then choose File, Export, \
     Selected Items, and the CSV format with all fields.";

static FORMATS: &[ImportFormat] = &[
    featured(format(
        "bitwardenjson",
        "Bitwarden (json)",
        &["json", "zip"],
        Custom(bitwarden::json),
        "In a Bitwarden client, open Tools (or Settings), Export vault, and choose .json, .json \
         (Encrypted) or .zip. An export restricted to an account can only be read by that account.",
    )),
    featured(format(
        "bitwardencsv",
        "Bitwarden (csv)",
        &["csv"],
        Custom(bitwarden::csv),
        "In a Bitwarden client, open Tools (or Settings), Export vault, and choose .csv. The JSON \
         formats are more complete.",
    )),
    featured(format(
        "chromecsv",
        "Chrome",
        &["csv"],
        Columns(Simple::CHROMIUM),
        CHROMIUM,
    )),
    featured(format(
        "dashlanecsv",
        "Dashlane (csv)",
        &["csv", "zip"],
        Custom(dashlane::csv),
        "In the Dashlane web app, open My account, Settings, Export data, and choose CSV. Import \
         the ZIP file as it is, or each CSV file in it.",
    )),
    featured(format(
        "firefoxcsv",
        "Firefox (csv)",
        &["csv"],
        Columns(Simple::FIREFOX),
        "Open about:logins in Firefox, then the menu at the top right, and choose Export \
         passwords.",
    )),
    featured(format(
        "keepass2xml",
        "KeePass 2 (xml)",
        &["xml"],
        Custom(keepass::xml_file),
        "In KeePass 2, choose File, Export, and KeePass XML (2.x). In KeePassXC, choose Database, \
         Export, XML File.",
    )),
    featured(format(
        "keeper",
        "Keeper",
        &["csv", "json"],
        Custom(keeper::either),
        "In the Keeper web vault or desktop app, open Settings, Export, and choose .csv or .json. \
         The JSON file is more complete.",
    )),
    featured(format(
        "lastpasscsv",
        "LastPass",
        &["csv", "html"],
        Custom(lastpass::read),
        "In the LastPass browser extension, open Account options, Advanced, Export, or in the web \
         vault Advanced options, Export. If a page with text opens instead of a download, save \
         that text in a file.",
    )),
    featured(format(
        "safaricsv",
        "Safari and macOS (csv)",
        &["csv"],
        Columns(Simple::SAFARI),
        "In Safari, choose File, Export, Passwords. In the Passwords app, choose File, Export All \
         Passwords to File.",
    )),
    featured(format(
        "1password1pux",
        "1Password (1pux/json)",
        &["1pux", "json"],
        Custom(onepassword::pux),
        "In 1Password 8 for the desktop, choose File, Export, your account, and the 1PUX format.",
    )),
    format(
        "1password1pif",
        "1Password (1pif)",
        &["1pif"],
        Custom(onepassword::pif),
        "In 1Password 6 or 7, choose File, Export, All Items, and the 1Password Interchange \
         Format. The file is data.1pif in the folder that is made.",
    ),
    format(
        "1passwordmaccsv",
        "1Password 6 and 7 Mac (csv)",
        &["csv"],
        Custom(onepassword::mac_csv),
        ONEPASSWORD_OLD,
    ),
    format(
        "1passwordwincsv",
        "1Password 6 and 7 Windows (csv)",
        &["csv"],
        Custom(onepassword::windows_csv),
        ONEPASSWORD_OLD,
    ),
    format(
        "arccsv",
        "Arc",
        &["csv"],
        Columns(Simple::CHROMIUM),
        CHROMIUM,
    ),
    format(
        "ascendocsv",
        "Ascendo DataVault (csv)",
        &["csv"],
        Custom(tables::ascendo),
        "In DataVault, choose Tools, Export, and CSV.",
    ),
    format(
        "avastcsv",
        "Avast Passwords (csv)",
        &["csv"],
        Columns(Simple::AVAST),
        "In Avast Passwords, open Settings, Import/Export, and export to CSV.",
    ),
    format(
        "avastjson",
        "Avast Passwords (json)",
        &["json"],
        Custom(json_files::avast),
        "In Avast Passwords, open Settings, Import/Export, and export to JSON.",
    ),
    format(
        "aviracsv",
        "Avira (csv)",
        &["csv"],
        Columns(Simple::AVIRA),
        "In the Avira Password Manager web dashboard, open Settings and export your passwords.",
    ),
    format(
        "blackberrycsv",
        "BlackBerry Password Keeper (csv)",
        &["csv"],
        Columns(Simple::BLACKBERRY),
        "In Password Keeper, open Settings, Import / Export, and export an unencrypted file.",
    ),
    format(
        "blurcsv",
        "Blur (csv)",
        &["csv"],
        Columns(Simple::BLUR),
        "In the Blur dashboard, open Settings, Export Data, and choose Accounts.",
    ),
    format(
        "bravecsv",
        "Brave",
        &["csv"],
        Columns(Simple::CHROMIUM),
        CHROMIUM,
    ),
    format(
        "buttercupcsv",
        "Buttercup (csv)",
        &["csv"],
        Columns(Simple::BUTTERCUP),
        "In Buttercup for the desktop, unlock the vault and choose Vault, Export, CSV.",
    ),
    format(
        "clipperzhtml",
        "Clipperz (html)",
        &["html"],
        Custom(text_files::clipperz),
        "In Clipperz, open Data, Export, and download the HTML and JSON file.",
    ),
    format(
        "codebookcsv",
        "Codebook (csv)",
        &["csv"],
        Columns(Simple::CODEBOOK),
        "In Codebook for the desktop, choose File, Export All, and the CSV format.",
    ),
    format(
        "dashlanejson",
        "Dashlane (json)",
        &["json"],
        Custom(dashlane::json),
        "In an older Dashlane desktop app, choose File, Export, Unsecured archive (readable) in \
         JSON format.",
    ),
    format(
        "delineacsv",
        "Delinea (csv)",
        &["csv"],
        Columns(Simple::DELINEA),
        "In Secret Server, open Administration, Export / Import, and export to CSV with folder \
         paths.",
    ),
    format(
        "delineaxml",
        "Delinea (xml)",
        &["xml"],
        Custom(xml_files::delinea),
        "In Secret Server, open Administration, Export / Import, and export to XML.",
    ),
    format(
        "edgecsv",
        "Edge",
        &["csv"],
        Columns(Simple::CHROMIUM),
        CHROMIUM,
    ),
    format(
        "encryptrcsv",
        "Encryptr (csv)",
        &["csv"],
        Custom(tables::encryptr),
        "In Encryptr 2.1 or newer, open Settings and choose Export.",
    ),
    format(
        "enpasscsv",
        "Enpass (csv)",
        &["csv"],
        Custom(enpass::csv),
        "In Enpass for the desktop, choose File, Export, and the CSV format. The JSON format is \
         more complete.",
    ),
    format(
        "enpassjson",
        "Enpass (json)",
        &["json"],
        Custom(enpass::json),
        "In Enpass 6 for the desktop, choose File, Export, and the JSON format.",
    ),
    format(
        "fsecurefsk",
        "F-Secure KEY (fsk)",
        &["fsk"],
        Custom(json_files::fsecure),
        "In F-Secure KEY, open Settings, Export Passwords.",
    ),
    format(
        "gnomejson",
        "GNOME/Seahorse (json)",
        &["json"],
        Custom(json_files::gnome),
        "Install python-keyring and python-gnomekeyring, and dump the login keyring to JSON with \
         a script. Only web passwords are imported.",
    ),
    format(
        "kasperskytxt",
        "Kaspersky Password Manager (txt)",
        &["txt"],
        Custom(text_files::kaspersky),
        "In Kaspersky Password Manager, open Settings, Import/Export, and export to a text file.",
    ),
    format(
        "keepasskdbx",
        "KeePass (kdbx)",
        &["kdbx"],
        Custom(keepass::kdbx),
        "Choose the database file itself, and give its password, its key file, or both.",
    ),
    format(
        "keepassxcsv",
        "KeePassX (csv)",
        &["csv"],
        Columns(Simple::KEEPASSX),
        "In KeePassX or KeePassXC, choose Database, Export, and CSV.",
    ),
    format(
        "keepercsv",
        "Keeper (csv)",
        &["csv"],
        Custom(keeper::csv),
        "In Keeper, open Settings, Export, and choose .csv.",
    ),
    format(
        "keeperjson",
        "Keeper (json)",
        &["json"],
        Custom(keeper::json),
        "In Keeper, open Settings, Export, and choose .json.",
    ),
    format(
        "logmeoncecsv",
        "LogMeOnce (csv)",
        &["csv"],
        Columns(Simple::LOGMEONCE),
        "In the LogMeOnce dashboard, open the menu and choose Export, then CSV.",
    ),
    format(
        "meldiumcsv",
        "Meldium (csv)",
        &["csv"],
        Columns(Simple::MELDIUM),
        "In the Meldium web vault, open Settings and export your data.",
    ),
    format(
        "msecurecsv",
        "mSecure (csv)",
        &["csv"],
        Custom(tables::msecure),
        "In mSecure for the desktop, choose File, Export, CSV File.",
    ),
    format(
        "mykicsv",
        "Myki (csv)",
        &["csv"],
        Custom(tables::myki),
        "In the Myki desktop app, choose Export data. Import each of its CSV files.",
    ),
    format(
        "netwrixpasswordsecure",
        "Netwrix Password Secure (csv)",
        &["csv"],
        Custom(tables::netwrix),
        "In Netwrix Password Secure, select the passwords and export them to CSV.",
    ),
    format(
        "nordpasscsv",
        "Nordpass (csv)",
        &["csv"],
        Custom(nordpass::csv),
        "In NordPass for the desktop, open Settings, Export Items, and choose the unencrypted CSV \
         file.",
    ),
    format(
        "operacsv",
        "Opera",
        &["csv"],
        Columns(Simple::CHROMIUM),
        CHROMIUM,
    ),
    format(
        "padlockcsv",
        "Padlock (csv)",
        &["csv"],
        Custom(tables::padlock),
        "In Padlock, open Settings, Export Data, and choose CSV.",
    ),
    format(
        "passboltcsv",
        "Passbolt (csv)",
        &["csv"],
        Custom(lastpass::read),
        "In Passbolt, select the passwords, choose Export, and the csv (lastpass) format.",
    ),
    format(
        "passkeepcsv",
        "PassKeep (csv)",
        &["csv"],
        Columns(Simple::PASSKEEP),
        "In PassKeep, open Settings and export to CSV.",
    ),
    format(
        "passkyjson",
        "Passky (json)",
        &["json"],
        Custom(json_files::passky),
        "In Passky, open Import & Export, Export, and choose Passky without encryption.",
    ),
    format(
        "passmanjson",
        "Passman (json)",
        &["json"],
        Custom(json_files::passman),
        "In Passman, open Settings, Export credentials, and choose JSON.",
    ),
    format(
        "passpackcsv",
        "Passpack (csv)",
        &["csv"],
        Custom(tables::passpack),
        "In Passpack, open Settings, Export, and save the comma-separated values as a file.",
    ),
    format(
        "passwordagentcsv",
        "Password Agent (csv)",
        &["csv"],
        Custom(tables::password_agent),
        "In Password Agent, choose File, Export, and CSV.",
    ),
    format(
        "passwordbossjson",
        "Password Boss (json)",
        &["json"],
        Custom(json_files::password_boss),
        "In Password Boss for the desktop, choose File, Export data, Password Boss JSON - not \
         encrypted.",
    ),
    format(
        "passworddepot17xml",
        "Password Depot 17 (xml)",
        &["xml"],
        Custom(xml_files::password_depot),
        "In Password Depot 17, choose Tools, Export, and XML without encryption.",
    ),
    format(
        "passworddragonxml",
        "Password Dragon (xml)",
        &["xml"],
        Custom(xml_files::password_dragon),
        "In Password Dragon, choose File, Export, To XML, with all rows and all columns.",
    ),
    format(
        "pwsafexml",
        "Password Safe - pwsafe.org (xml)",
        &["xml"],
        Custom(xml_files::password_safe),
        "In Password Safe, choose File, Export To, XML format.",
    ),
    format(
        "passwordxpcsv",
        "Password XP (csv)",
        &["csv"],
        Custom(tables::password_xp),
        "In Password XP, choose File, Export, and CSV with a header row.",
    ),
    format(
        "passwordwallettxt",
        "PasswordWallet (txt)",
        &["txt"],
        Custom(text_files::password_wallet),
        "In PasswordWallet, choose File, Export, Visible entries to text file, and leave the \
         format as it is.",
    ),
    format(
        "protonpass",
        "ProtonPass (zip/json)",
        &["zip", "json"],
        Custom(proton::read),
        "In the Proton Pass browser extension or web app, open Settings, Export, and choose the \
         ZIP format, not the one encrypted with PGP.",
    ),
    format(
        "psonojson",
        "Psono (json)",
        &["json"],
        Custom(json_files::psono),
        "In the Psono web client, open Other, Export, and choose JSON.",
    ),
    format(
        "remembearcsv",
        "RememBear (csv)",
        &["csv"],
        Custom(tables::remembear),
        "In RememBear for the desktop, open Settings and choose Export, then CSV.",
    ),
    format(
        "roboformcsv",
        "RoboForm (csv)",
        &["csv"],
        Custom(tables::roboform),
        "In RoboForm, open Options, Account & Data, Export, and choose CSV.",
    ),
    format(
        "safeincloudxml",
        "SafeInCloud (xml)",
        &["xml"],
        Custom(xml_files::safe_in_cloud),
        "In SafeInCloud for the desktop, choose File, Export, As XML.",
    ),
    format(
        "saferpasscsv",
        "SaferPass (csv)",
        &["csv"],
        Columns(Simple::SAFERPASS),
        "In the SaferPass browser extension, open Settings and choose Export.",
    ),
    format(
        "securesafecsv",
        "SecureSafe (csv)",
        &["csv"],
        Columns(Simple::SECURESAFE),
        "In SecureSafe, open the settings and export the passwords to CSV.",
    ),
    format(
        "splashidcsv",
        "SplashID (csv)",
        &["csv"],
        Custom(tables::splashid),
        "In SplashID for the desktop, choose File, Export, and CSV.",
    ),
    format(
        "stickypasswordxml",
        "Sticky Password (xml)",
        &["xml"],
        Custom(xml_files::sticky_password),
        "In Sticky Password for the desktop, choose Menu, Export, Export all, and the unencrypted \
         XML format.",
    ),
    format(
        "truekeycsv",
        "True Key (csv)",
        &["csv"],
        Custom(tables::true_key),
        "In the True Key app, open App Settings, Export Data, and continue to the CSV file.",
    ),
    format(
        "upmcsv",
        "Universal Password Manager (csv)",
        &["csv"],
        Custom(tables::upm),
        "In Universal Password Manager, choose Database, Export.",
    ),
    format(
        "vivaldicsv",
        "Vivaldi",
        &["csv"],
        Columns(Simple::CHROMIUM),
        CHROMIUM,
    ),
    format(
        "yoticsv",
        "Yoti (csv)",
        &["csv"],
        Columns(Simple::YOTI),
        "In Yoti Password Manager, open the settings and choose Export.",
    ),
    format(
        "zohovaultcsv",
        "Zoho Vault (csv)",
        &["csv"],
        Custom(tables::zoho),
        "In Zoho Vault, open Tools (or Settings), Export Secrets, and choose the General CSV \
         format.",
    ),
];
