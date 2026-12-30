//! Texts. Every one the user reads comes from `locales/<language>/*.ftl`.
//!
//! `tr!("key")` for a fixed text, `tr!("key", count = 3)` for one with values.
//! Fixed texts are kept after their first use, so views can ask in render.

use std::{
    collections::HashMap,
    sync::{LazyLock, RwLock},
};

use fluent_bundle::{FluentArgs, FluentResource, FluentValue, concurrent::FluentBundle};
use gpui_kit::SharedString;
use unic_langid::LanguageIdentifier;

/// The files of one language, one per area of the interface.
macro_rules! texts {
    ($language:literal) => {
        concat!(
            include_str!(concat!("../locales/", $language, "/main.ftl")),
            "\n",
            include_str!(concat!("../locales/", $language, "/editor.ftl")),
            "\n",
            include_str!(concat!("../locales/", $language, "/share.ftl")),
            "\n",
            include_str!(concat!("../locales/", $language, "/settings.ftl")),
        )
    };
}

pub const LANGUAGES: [(&str, &str, &str); 2] = [
    ("en", "English", texts!("en")),
    ("fr", "Français", texts!("fr")),
];

struct Texts {
    language: &'static str,
    /// The language in use, then English for anything it misses.
    bundles: Vec<FluentBundle<FluentResource>>,
    fixed: HashMap<&'static str, SharedString>,
}

static TEXTS: LazyLock<RwLock<Texts>> = LazyLock::new(|| RwLock::new(Texts::new("en")));

impl Texts {
    fn new(language: &str) -> Self {
        let at = LANGUAGES
            .iter()
            .position(|(code, ..)| *code == language)
            .unwrap_or(0);
        let wanted = if at == 0 { vec![0] } else { vec![at, 0] };
        Self {
            language: LANGUAGES[at].0,
            bundles: wanted
                .into_iter()
                .map(|at| bundle(LANGUAGES[at].0, LANGUAGES[at].2))
                .collect(),
            fixed: HashMap::new(),
        }
    }

    fn format(&self, key: &str, args: Option<&FluentArgs>) -> SharedString {
        for bundle in &self.bundles {
            let Some(pattern) = bundle.get_message(key).and_then(|message| message.value()) else {
                continue;
            };
            let mut errors = Vec::new();
            let text = bundle.format_pattern(pattern, args, &mut errors);
            if !errors.is_empty() {
                tracing::error!("text {key}: {errors:?}");
            }
            return text.into_owned().into();
        }
        tracing::error!("no text for {key}");
        key.to_owned().into()
    }
}

fn bundle(language: &str, source: &str) -> FluentBundle<FluentResource> {
    // A test holds the files to the grammar. What does parse is still used.
    let resource =
        FluentResource::try_new(source.to_owned()).unwrap_or_else(|(partial, _)| partial);
    let language: LanguageIdentifier = language.parse().unwrap_or_default();
    let mut bundle = FluentBundle::new_concurrent(vec![language]);
    // The marks Fluent puts around values show as boxes in some fonts.
    bundle.set_use_isolating(false);
    bundle.add_resource_overriding(resource);
    bundle
}

/// `None` follows the system. Returns the language now in use.
pub fn set_language(choice: Option<&str>) -> &'static str {
    let system = || {
        ["LC_ALL", "LC_MESSAGES", "LANG"]
            .iter()
            .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
    };
    let wanted = choice
        .map(str::to_owned)
        .or_else(system)
        .unwrap_or_default();
    let code = wanted
        .split(['_', '-', '.'])
        .next()
        .unwrap_or_default()
        .to_lowercase();
    let mut texts = TEXTS.write().unwrap_or_else(|error| error.into_inner());
    if texts.language != code {
        *texts = Texts::new(&code);
    }
    texts.language
}

pub fn fixed(key: &'static str) -> SharedString {
    let texts = TEXTS.read().unwrap_or_else(|error| error.into_inner());
    if let Some(text) = texts.fixed.get(key) {
        return text.clone();
    }
    let text = texts.format(key, None);
    drop(texts);
    TEXTS
        .write()
        .unwrap_or_else(|error| error.into_inner())
        .fixed
        .insert(key, text.clone());
    text
}

/// What a text can be given.
pub trait Argument<'a> {
    fn argument(self) -> FluentValue<'a>;
}

macro_rules! arguments {
    ($($type:ty),*) => {
        $(impl<'a> Argument<'a> for $type {
            fn argument(self) -> FluentValue<'a> {
                self.into()
            }
        })*
    };
}

arguments!(i32, &'a str, String, i64, usize);

impl<'a> Argument<'a> for SharedString {
    fn argument(self) -> FluentValue<'a> {
        self.to_string().into()
    }
}

pub fn with_values<const N: usize>(
    key: &str,
    values: [(&'static str, FluentValue<'_>); N],
) -> SharedString {
    let args = FluentArgs::from_iter(values);
    TEXTS
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .format(key, Some(&args))
}

#[macro_export]
macro_rules! tr {
    ($key:literal) => { $crate::i18n::fixed($key) };
    ($key:literal, $($name:ident = $value:expr),+ $(,)?) => {
        $crate::i18n::with_values($key, [$((stringify!($name), $crate::i18n::Argument::argument($value))),+])
    };
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeMap, BTreeSet},
        path::Path,
    };

    use fluent_syntax::ast::{Entry, Expression, InlineExpression, Pattern, PatternElement};

    use super::*;

    /// Each message and the values it uses.
    fn messages(source: &str) -> BTreeMap<String, BTreeSet<String>> {
        let resource = fluent_syntax::parser::parse(source)
            .map_err(|(_, errors)| errors)
            .unwrap();
        let mut found = BTreeMap::new();
        for entry in &resource.body {
            if let Entry::Message(message) = entry {
                let mut values = BTreeSet::new();
                collect(message.value.as_ref().unwrap(), &mut values);
                assert!(
                    found.insert(message.id.name.to_owned(), values).is_none(),
                    "{} twice",
                    message.id.name
                );
            }
        }
        found
    }

    fn collect(pattern: &Pattern<&str>, values: &mut BTreeSet<String>) {
        let mut inline = |expression: &InlineExpression<&str>| {
            if let InlineExpression::VariableReference { id } = expression {
                values.insert(id.name.to_owned());
            }
        };
        let mut nested = Vec::new();
        for element in &pattern.elements {
            if let PatternElement::Placeable { expression } = element {
                match expression {
                    Expression::Inline(expression) => inline(expression),
                    Expression::Select { selector, variants } => {
                        inline(selector);
                        nested.extend(variants.iter().map(|variant| &variant.value));
                    }
                }
            }
        }
        for pattern in nested {
            collect(pattern, values);
        }
    }

    #[test]
    fn languages_have_the_same_texts_and_values() {
        let english = messages(LANGUAGES[0].2);
        for (code, _, source) in &LANGUAGES[1..] {
            let other = messages(source);
            for (key, values) in &english {
                assert_eq!(other.get(key), Some(values), "{key} in {code}");
            }
            for key in other.keys() {
                assert!(english.contains_key(key), "{key} is only in {code}");
            }
        }
    }

    #[test]
    fn code_and_texts_agree() {
        let mut used = BTreeSet::new();
        fn read(dir: &Path, used: &mut BTreeSet<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    read(&path, used);
                } else if !path.ends_with("i18n.rs") {
                    let source = std::fs::read_to_string(path).unwrap();
                    for (at, found) in source.match_indices("tr!(") {
                        // Not `include_str!(`.
                        if source[..at]
                            .ends_with(|before: char| before.is_alphanumeric() || before == '_')
                        {
                            continue;
                        }
                        let rest = source[at + found.len()..].trim_start();
                        if let Some(key) = rest
                            .strip_prefix('"')
                            .and_then(|rest| rest.split('"').next())
                        {
                            used.insert(key.to_owned());
                        }
                    }
                }
            }
        }
        read(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut used,
        );
        let known: BTreeSet<String> = messages(LANGUAGES[0].2).into_keys().collect();
        let missing: Vec<_> = used.difference(&known).collect();
        let unused: Vec<_> = known.difference(&used).collect();
        assert!(missing.is_empty(), "no text for {missing:?}");
        assert!(unused.is_empty(), "never shown: {unused:?}");
    }

    #[test]
    fn no_dashes_or_curly_quotes() {
        for (code, _, source) in LANGUAGES {
            for (number, line) in source.lines().enumerate() {
                assert!(
                    !line.contains(['—', '–', '“', '”', '’']),
                    "{code}.ftl:{}: {line}",
                    number + 1
                );
            }
        }
    }
}
