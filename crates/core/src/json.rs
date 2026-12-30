//! Reading server JSON. Servers answer in camelCase or PascalCase, depending
//! on their age and the route, so everything is turned into camelCase first.

use fastwarden_model::{OffsetDateTime, Uuid};
use serde_json::{Map, Value};
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroize;

pub fn camel(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| {
                    let mut chars = key.chars();
                    let key = match chars.next() {
                        Some(first) if first.is_ascii_uppercase() => {
                            first.to_ascii_lowercase().to_string() + chars.as_str()
                        }
                        _ => key,
                    };
                    (key, camel(value))
                })
                .collect(),
        ),
        Value::Array(list) => Value::Array(list.into_iter().map(camel).collect()),
        other => other,
    }
}

pub trait Json {
    fn text(&self, key: &str) -> Option<&str>;
    fn id(&self, key: &str) -> Option<Uuid>;
    fn flag(&self, key: &str) -> Option<bool>;
    fn number(&self, key: &str) -> Option<i64>;
    fn date(&self, key: &str) -> Option<OffsetDateTime>;
    fn list(&self, key: &str) -> &[Value];
    /// `None` for a missing value and for `null`.
    fn part(&self, key: &str) -> Option<&Value>;
}

impl Json for Value {
    /// Empty text counts as missing.
    fn text(&self, key: &str) -> Option<&str> {
        self.get(key)?.as_str().filter(|text| !text.is_empty())
    }

    fn id(&self, key: &str) -> Option<Uuid> {
        self.text(key)?.parse().ok()
    }

    fn flag(&self, key: &str) -> Option<bool> {
        self.get(key)?.as_bool()
    }

    /// Sizes and some counters arrive as text.
    fn number(&self, key: &str) -> Option<i64> {
        match self.get(key)? {
            Value::Number(number) => number.as_i64(),
            Value::String(text) => text.parse().ok(),
            _ => None,
        }
    }

    fn date(&self, key: &str) -> Option<OffsetDateTime> {
        parse_date(self.text(key)?)
    }

    fn list(&self, key: &str) -> &[Value] {
        self.get(key)
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }

    fn part(&self, key: &str) -> Option<&Value> {
        self.get(key).filter(|value| !value.is_null())
    }
}

pub fn parse_date(text: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(text, &Rfc3339)
        // .NET leaves the zone out of some dates that are UTC.
        .or_else(|_| OffsetDateTime::parse(&format!("{text}Z"), &Rfc3339))
        .ok()
}

pub fn date(date: OffsetDateTime) -> Value {
    date.to_offset(time::UtcOffset::UTC)
        .format(&Rfc3339)
        .map_or(Value::Null, Value::String)
}

/// The object inside, made when it is something else.
pub fn object(value: &mut Value) -> &mut Map<String, Value> {
    if !value.is_object() {
        *value = Value::Object(Map::new());
    }
    match value {
        Value::Object(map) => map,
        _ => unreachable!("it was just made an object"),
    }
}

/// Overwrites the texts of decrypted JSON before the memory is given back.
pub fn wipe(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(list) => list.iter_mut().for_each(wipe),
        Value::Object(map) => map.values_mut().for_each(wipe),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn both_spellings_read_the_same() {
        let value = camel(
            json!({"Key": null, "Items": [{"RevisionDate": "2024-01-02T03:04:05"}], "access_token": "x"}),
        );
        assert!(value.part("key").is_none());
        assert_eq!(value.text("access_token"), Some("x"));
        let date = value.list("items")[0].date("revisionDate").unwrap();
        assert_eq!(super::date(date), json!("2024-01-02T03:04:05Z"));
    }

    #[test]
    fn wrong_types_are_missing() {
        let value = json!({"a": 1, "b": {}, "c": "12", "d": "x"});
        assert!(value.text("a").is_none() && value.id("d").is_none() && value.date("d").is_none());
        assert!(value.list("b").is_empty() && value.flag("a").is_none());
        assert_eq!(value.number("c"), Some(12));
        assert_eq!(value.number("d"), None);
    }
}
