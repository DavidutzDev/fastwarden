//! The few date forms that files use.

use time::{Date, Month, OffsetDateTime, format_description::well_known::Rfc3339};

/// Seconds since 1970. Values with 12 or more digits are milliseconds.
pub(crate) fn from_unix(value: i64) -> Option<OffsetDateTime> {
    let seconds = if value.unsigned_abs() >= 100_000_000_000 {
        value / 1000
    } else {
        value
    };
    OffsetDateTime::from_unix_timestamp(seconds).ok()
}

/// RFC 3339, with or without a zone, or a plain `YYYY-MM-DD`.
pub(crate) fn parse(text: &str) -> Option<OffsetDateTime> {
    let text = text.trim();
    OffsetDateTime::parse(text, &Rfc3339)
        .or_else(|_| OffsetDateTime::parse(&format!("{text}Z"), &Rfc3339))
        .ok()
        .or_else(|| Some(parse_day(text)?.midnight().assume_utc()))
}

/// `YYYY-MM-DD`, zeros optional.
pub(crate) fn parse_day(text: &str) -> Option<Date> {
    let mut parts = text.trim().splitn(3, '-');
    day(parts.next()?, parts.next()?, parts.next()?)
}

pub(crate) fn day(year: &str, month: &str, day: &str) -> Option<Date> {
    let month: u8 = month.trim().parse().ok()?;
    let year = year.trim().parse().ok()?;
    Date::from_calendar_date(year, Month::try_from(month).ok()?, day.trim().parse().ok()?).ok()
}

/// `YYYY-MM-DD`, the form the vault stores.
pub(crate) fn iso_day(date: Date) -> String {
    format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    )
}

/// The last day of a month, for documents that only say when they expire by
/// month.
pub(crate) fn month_end(year: &str, month: &str) -> Option<Date> {
    let first = day(year, month, "1")?;
    first.replace_day(first.month().length(first.year())).ok()
}

/// `2024-05-01T10:00:00.000Z`, the form the official clients write.
pub(crate) fn to_json(date: OffsetDateTime) -> String {
    let utc = date.to_offset(time::UtcOffset::UTC);
    format!(
        "{}T{:02}:{:02}:{:02}.{:03}Z",
        iso_day(utc.date()),
        utc.hour(),
        utc.minute(),
        utc.second(),
        utc.millisecond()
    )
}

/// `2024-05-01 10:00:00 UTC`, for text the user reads.
pub(crate) fn readable(date: OffsetDateTime) -> String {
    let utc = date.to_offset(time::UtcOffset::UTC);
    format!(
        "{} {:02}:{:02}:{:02} UTC",
        iso_day(utc.date()),
        utc.hour(),
        utc.minute(),
        utc.second()
    )
}

/// 1 to 12 for an English month name or its first three letters.
pub(crate) fn month_from_name(name: &str) -> Option<u8> {
    const NAMES: [&str; 12] = [
        "january",
        "february",
        "march",
        "april",
        "may",
        "june",
        "july",
        "august",
        "september",
        "october",
        "november",
        "december",
    ];
    let name = name.trim().to_lowercase();
    if name.len() < 3 {
        return None;
    }
    NAMES
        .iter()
        .position(|full| full.starts_with(&name))
        .map(|index| index as u8 + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_writes() {
        let date = parse("2024-05-01T10:00:00.250Z").unwrap();
        assert_eq!(to_json(date), "2024-05-01T10:00:00.250Z");
        assert_eq!(
            to_json(parse("2024-05-01").unwrap()),
            "2024-05-01T00:00:00.000Z"
        );
        assert_eq!(from_unix(1_700_000_000), from_unix(1_700_000_000_000));
        assert_eq!(iso_day(parse_day("2030-1-5").unwrap()), "2030-01-05");
        assert_eq!(iso_day(month_end("2028", "02").unwrap()), "2028-02-29");
        assert_eq!(month_from_name("June"), Some(6));
        assert_eq!(month_from_name("Ju"), None);
        assert!(parse_day("2023-02-30").is_none());
        assert!(from_unix(i64::MIN).is_none());
    }
}
