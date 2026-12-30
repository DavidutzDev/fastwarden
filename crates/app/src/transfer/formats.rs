//! How to get a file out of each program, in the user's language. The names of
//! menus are as the program shows them, or their translation.

use gpui_kit::SharedString;

use crate::tr;

/// `format` is an id of `fastwarden_transfer::import::formats`.
pub fn instructions(format: &str) -> SharedString {
    match format {
        "bitwardenjson" => tr!("import-how-bitwardenjson"),
        "bitwardencsv" => tr!("import-how-bitwardencsv"),
        "chromecsv" | "arccsv" | "bravecsv" | "edgecsv" | "operacsv" | "vivaldicsv" => {
            tr!("import-how-chromium")
        }
        "dashlanecsv" => tr!("import-how-dashlanecsv"),
        "firefoxcsv" => tr!("import-how-firefoxcsv"),
        "keepass2xml" => tr!("import-how-keepass2xml"),
        "keeper" => tr!("import-how-keeper"),
        "lastpasscsv" => tr!("import-how-lastpasscsv"),
        "safaricsv" => tr!("import-how-safaricsv"),
        "1password1pux" => tr!("import-how-1password1pux"),
        "1password1pif" => tr!("import-how-1password1pif"),
        "1passwordmaccsv" | "1passwordwincsv" => tr!("import-how-1password-old"),
        "ascendocsv" => tr!("import-how-ascendocsv"),
        "avastcsv" => tr!("import-how-avastcsv"),
        "avastjson" => tr!("import-how-avastjson"),
        "aviracsv" => tr!("import-how-aviracsv"),
        "blackberrycsv" => tr!("import-how-blackberrycsv"),
        "blurcsv" => tr!("import-how-blurcsv"),
        "buttercupcsv" => tr!("import-how-buttercupcsv"),
        "clipperzhtml" => tr!("import-how-clipperzhtml"),
        "codebookcsv" => tr!("import-how-codebookcsv"),
        "dashlanejson" => tr!("import-how-dashlanejson"),
        "delineacsv" => tr!("import-how-delineacsv"),
        "delineaxml" => tr!("import-how-delineaxml"),
        "encryptrcsv" => tr!("import-how-encryptrcsv"),
        "enpasscsv" => tr!("import-how-enpasscsv"),
        "enpassjson" => tr!("import-how-enpassjson"),
        "fsecurefsk" => tr!("import-how-fsecurefsk"),
        "gnomejson" => tr!("import-how-gnomejson"),
        "kasperskytxt" => tr!("import-how-kasperskytxt"),
        "keepasskdbx" => tr!("import-how-keepasskdbx"),
        "keepassxcsv" => tr!("import-how-keepassxcsv"),
        "keepercsv" => tr!("import-how-keepercsv"),
        "keeperjson" => tr!("import-how-keeperjson"),
        "logmeoncecsv" => tr!("import-how-logmeoncecsv"),
        "meldiumcsv" => tr!("import-how-meldiumcsv"),
        "msecurecsv" => tr!("import-how-msecurecsv"),
        "mykicsv" => tr!("import-how-mykicsv"),
        "netwrixpasswordsecure" => tr!("import-how-netwrixpasswordsecure"),
        "nordpasscsv" => tr!("import-how-nordpasscsv"),
        "padlockcsv" => tr!("import-how-padlockcsv"),
        "passboltcsv" => tr!("import-how-passboltcsv"),
        "passkeepcsv" => tr!("import-how-passkeepcsv"),
        "passkyjson" => tr!("import-how-passkyjson"),
        "passmanjson" => tr!("import-how-passmanjson"),
        "passpackcsv" => tr!("import-how-passpackcsv"),
        "passwordagentcsv" => tr!("import-how-passwordagentcsv"),
        "passwordbossjson" => tr!("import-how-passwordbossjson"),
        "passworddepot17xml" => tr!("import-how-passworddepot17xml"),
        "passworddragonxml" => tr!("import-how-passworddragonxml"),
        "pwsafexml" => tr!("import-how-pwsafexml"),
        "passwordxpcsv" => tr!("import-how-passwordxpcsv"),
        "passwordwallettxt" => tr!("import-how-passwordwallettxt"),
        "protonpass" => tr!("import-how-protonpass"),
        "psonojson" => tr!("import-how-psonojson"),
        "remembearcsv" => tr!("import-how-remembearcsv"),
        "roboformcsv" => tr!("import-how-roboformcsv"),
        "safeincloudxml" => tr!("import-how-safeincloudxml"),
        "saferpasscsv" => tr!("import-how-saferpasscsv"),
        "securesafecsv" => tr!("import-how-securesafecsv"),
        "splashidcsv" => tr!("import-how-splashidcsv"),
        "stickypasswordxml" => tr!("import-how-stickypasswordxml"),
        "truekeycsv" => tr!("import-how-truekeycsv"),
        "upmcsv" => tr!("import-how-upmcsv"),
        "yoticsv" => tr!("import-how-yoticsv"),
        "zohovaultcsv" => tr!("import-how-zohovaultcsv"),
        _ => SharedString::default(),
    }
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use super::*;

    #[test]
    fn every_format_is_explained() {
        for format in fastwarden_transfer::import::formats() {
            assert!(!instructions(format.id).is_empty(), "{}", format.id);
        }
    }
}
