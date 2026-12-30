//! What a Send is at this moment: its kind, what is wrong with it, how long
//! it lasts.

use fastwarden_core::model::{OffsetDateTime, Send, SendAuth, SendContent};
use gpui_kit::SharedString;

use crate::{kit::Icon, tr};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Kind {
    #[default]
    All,
    Text,
    File,
}

impl Kind {
    pub const ALL: [Self; 3] = [Self::All, Self::Text, Self::File];

    pub fn has(self, send: &Send) -> bool {
        match self {
            Self::All => true,
            Self::Text => matches!(send.content, SendContent::Text { .. }),
            Self::File => matches!(send.content, SendContent::File { .. }),
        }
    }

    /// Its glyph and its name in the sidebar.
    pub fn look(self) -> (Icon, SharedString) {
        match self {
            Self::All => (Icon::PaperPlane, tr!("send-all")),
            Self::Text => (Icon::FileText, tr!("send-texts")),
            Self::File => (Icon::File, tr!("send-files")),
        }
    }
}

pub fn icon(send: &Send) -> Icon {
    match send.content {
        SendContent::Text { .. } => Icon::FileText,
        SendContent::File { .. } => Icon::File,
    }
}

/// What the row shows beside the name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    Password,
    Emails,
    Disabled,
    Expired,
    LimitReached,
}

impl Mark {
    pub fn look(self) -> (Icon, SharedString) {
        match self {
            Self::Password => (Icon::Password, tr!("send-mark-password")),
            Self::Emails => (Icon::Envelope, tr!("send-mark-emails")),
            Self::Disabled => (Icon::Prohibit, tr!("send-mark-disabled")),
            Self::Expired => (Icon::CalendarX, tr!("send-mark-expired")),
            Self::LimitReached => (Icon::Gauge, tr!("send-mark-limit")),
        }
    }

    /// Whether the link is dead because of it.
    pub fn stops(self) -> bool {
        matches!(self, Self::Disabled | Self::Expired | Self::LimitReached)
    }
}

pub fn marks(send: &Send, now: OffsetDateTime) -> Vec<Mark> {
    let mut marks = Vec::new();
    match send.auth {
        SendAuth::Anyone => {}
        SendAuth::PasswordSet | SendAuth::NewPassword(_) => marks.push(Mark::Password),
        SendAuth::Emails(_) => marks.push(Mark::Emails),
    }
    if send.disabled {
        marks.push(Mark::Disabled);
    }
    if send.expires_at.is_some_and(|time| time <= now) || send.deletes_at <= now {
        marks.push(Mark::Expired);
    }
    if send
        .max_access_count
        .is_some_and(|most| send.access_count >= most)
    {
        marks.push(Mark::LimitReached);
    }
    marks
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Order {
    #[default]
    Name,
    /// What goes first comes first.
    Deletion,
}

/// Positions of the Sends that have every word of `query`, in order.
pub fn find(sends: &[Send], kind: Kind, query: &str, order: Order) -> Vec<usize> {
    let query = query.to_lowercase();
    let words: Vec<&str> = query.split_whitespace().collect();
    let mut found: Vec<usize> = sends
        .iter()
        .enumerate()
        .filter(|(_, send)| kind.has(send))
        .filter(|(_, send)| {
            let file = match &send.content {
                SendContent::File { file_name, .. } => file_name.as_str(),
                SendContent::Text { .. } => "",
            };
            let text = format!("{}\n{}\n{file}", send.name, send.notes).to_lowercase();
            words.iter().all(|word| text.contains(word))
        })
        .map(|(at, _)| at)
        .collect();
    match order {
        Order::Name => found.sort_by_cached_key(|at| sends[*at].name.to_lowercase()),
        Order::Deletion => found.sort_by_key(|at| sends[*at].deletes_at),
    }
    found
}

/// `in 3 hours`, rounded up, so a new Send of 7 days says 7.
pub fn time_left(until: OffsetDateTime, now: OffsetDateTime) -> SharedString {
    let minutes = (until - now).whole_minutes();
    let up = |unit: i64| (minutes + unit - 1) / unit;
    match minutes {
        ..1 => tr!("left-none"),
        1..60 => tr!("left-minutes", count = minutes),
        60..2_160 => tr!("left-hours", count = up(60)),
        _ => tr!("left-days", count = up(1_440)),
    }
}

/// The second line of a row.
pub fn summary(send: &Send, now: OffsetDateTime) -> SharedString {
    let stopped = marks(send, now).into_iter().find(|mark| mark.stops());
    if let Some(mark) = stopped {
        return mark.look().1;
    }
    let left = time_left(send.deletes_at, now);
    tr!("send-deleted-in", time = left)
}

#[cfg(test)]
pub mod tests {
    use std::time::Duration;

    use super::*;

    pub fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_790_000_000).unwrap()
    }

    pub fn send(name: &str) -> Send {
        Send {
            id: None,
            access_id: None,
            name: name.into(),
            notes: String::new(),
            content: SendContent::Text {
                text: "x".into(),
                hidden: false,
            },
            max_access_count: None,
            access_count: 0,
            auth: SendAuth::Anyone,
            disabled: false,
            hide_email: false,
            revised_at: None,
            expires_at: None,
            deletes_at: now() + Duration::from_secs(7 * 86_400),
            link: None,
        }
    }

    #[test]
    fn marks_say_why_a_link_is_dead() {
        let mut one = send("a");
        assert!(marks(&one, now()).is_empty());
        one.auth = SendAuth::PasswordSet;
        one.max_access_count = Some(2);
        one.access_count = 1;
        assert_eq!(marks(&one, now()), [Mark::Password]);
        one.access_count = 2;
        one.disabled = true;
        one.expires_at = Some(now());
        assert_eq!(
            marks(&one, now()),
            [
                Mark::Password,
                Mark::Disabled,
                Mark::Expired,
                Mark::LimitReached
            ]
        );
    }

    #[test]
    fn finds_and_sorts() {
        let mut sends = vec![send("Wi-Fi guests"), send("lease")];
        sends[1].content = SendContent::File {
            id: None,
            file_name: "Contract.pdf".into(),
            size: 1,
        };
        sends[1].deletes_at = now();
        let all = |query| find(&sends, Kind::All, query, Order::Name);
        assert_eq!(all(""), [1, 0]);
        assert_eq!(all("contract"), [1]);
        assert_eq!(all("guests wi"), [0]);
        assert!(all("guests lease").is_empty());
        assert_eq!(find(&sends, Kind::Text, "", Order::Name), [0]);
        assert_eq!(find(&sends, Kind::All, "", Order::Deletion), [1, 0]);
    }
}
