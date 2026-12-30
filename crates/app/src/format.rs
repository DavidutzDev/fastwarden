//! Dates, sizes and codes as text.

use fastwarden_core::model::OffsetDateTime;
use gpui_kit::SharedString;
use time::UtcOffset;

use crate::tr;

pub fn local(time: OffsetDateTime) -> OffsetDateTime {
    // `time` reads the offset only while the process has one thread, so
    // `main` keeps it before anything starts.
    time.to_offset(*OFFSET.get().unwrap_or(&UtcOffset::UTC))
}

static OFFSET: std::sync::OnceLock<UtcOffset> = std::sync::OnceLock::new();

/// Call first in `main`.
pub fn remember_offset() {
    let _ = OFFSET.set(UtcOffset::current_local_offset().unwrap_or(UtcOffset::UTC));
}

pub fn month(number: u8) -> SharedString {
    match number {
        1 => tr!("month-1"),
        2 => tr!("month-2"),
        3 => tr!("month-3"),
        4 => tr!("month-4"),
        5 => tr!("month-5"),
        6 => tr!("month-6"),
        7 => tr!("month-7"),
        8 => tr!("month-8"),
        9 => tr!("month-9"),
        10 => tr!("month-10"),
        11 => tr!("month-11"),
        _ => tr!("month-12"),
    }
}

/// `4 March 2026`
pub fn date(time: OffsetDateTime) -> SharedString {
    let time = local(time);
    day(time.day(), time.month().into(), time.year())
}

fn day(day: u8, month_number: u8, year: i32) -> SharedString {
    tr!(
        "date",
        day = i64::from(day),
        month = month(month_number),
        year = year.to_string()
    )
}

/// `4 March 2026, 14:05`
pub fn date_time(time: OffsetDateTime) -> SharedString {
    let at = local(time);
    tr!(
        "date-time",
        date = date(time),
        time = format!("{:02}:{:02}", at.hour(), at.minute())
    )
}

/// `2026-03-04` from the vault, as [`date`]. Anything else is shown as it is.
pub fn stored_date(text: &str) -> SharedString {
    let parts: Vec<_> = text
        .split('-')
        .map(|part| part.parse::<i32>().ok())
        .collect();
    match parts[..] {
        [Some(year), Some(month @ 1..=12), Some(number @ 1..=31)] if text.len() == 10 => {
            day(number as u8, month as u8, year)
        }
        _ => text.to_owned().into(),
    }
}

/// How long ago, for the last sync.
pub fn ago(time: OffsetDateTime) -> SharedString {
    let minutes = (OffsetDateTime::now_utc() - time).whole_minutes();
    match minutes {
        ..1 => tr!("ago-now"),
        1..60 => tr!("ago-minutes", count = minutes),
        60..1440 => tr!("ago-hours", count = minutes / 60),
        _ => date(time),
    }
}

pub fn size(bytes: u64) -> SharedString {
    match bytes {
        0..1000 => tr!("size-bytes", count = bytes as i64),
        1000..1_000_000 => tr!("size-kilobytes", count = (bytes / 1000) as i64),
        _ => tr!(
            "size-megabytes",
            size = format!("{:.1}", bytes as f64 / 1e6)
        ),
    }
}

/// `4111 1111 1111 1111`. Only digits are grouped; other text stays as typed.
pub fn card_number(number: &str) -> String {
    let digits: Vec<char> = number.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.is_empty() || !digits.iter().all(char::is_ascii_digit) {
        return number.to_owned();
    }
    // American Express prints 4, 6 and 5.
    let amex = digits.len() == 15 && matches!(digits[..2], ['3', '4' | '7']);
    let breaks: &[usize] = if amex { &[4, 10] } else { &[4, 8, 12, 16] };
    let mut text = String::with_capacity(digits.len() + 4);
    for (at, digit) in digits.into_iter().enumerate() {
        if breaks.contains(&at) {
            text.push(' ');
        }
        text.push(digit);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cards() {
        assert_eq!(card_number("4111111111111111"), "4111 1111 1111 1111");
        assert_eq!(card_number("371449635398431"), "3714 496353 98431");
        assert_eq!(card_number("not a card"), "not a card");
        assert_eq!(card_number(""), "");
    }

    #[test]
    fn broken_dates_stay_as_they_are() {
        for text in ["", "2026", "2026-13-01", "soon", "2026-1-1", "é026-01-0"] {
            assert_eq!(stored_date(text), text);
        }
        assert_ne!(stored_date("2026-03-04"), "2026-03-04");
    }
}
