//! A date as people choose it: a time from now, a day of their own, or never.

use std::time::Duration;

use fastwarden_core::model::OffsetDateTime;
use gpui_kit::{
    component::{input::InputState, menu::DropdownMenu as _},
    prelude::FluentBuilder as _,
    *,
};
use time::{Date, Month, PrimitiveDateTime, Time};

use super::form::SendForm;
use crate::{
    format,
    kit::{
        Icon, input,
        menu::{Rows as _, choice, sized},
        select::select,
        u,
    },
    share, tr,
};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum When {
    Never,
    Hours(i64),
    Custom,
    /// What an existing Send has.
    Keep(OffsetDateTime),
}

const PRESETS: [i64; 7] = [1, 24, 48, 72, 168, 336, 720];
/// The server refuses to keep a Send longer.
const MOST_DAYS: u64 = 31;

impl When {
    fn label(self) -> SharedString {
        match self {
            Self::Never => tr!("send-never"),
            Self::Hours(hours) if hours < 24 => tr!("send-hours", count = hours),
            Self::Hours(hours) => tr!("send-days", count = hours / 24),
            Self::Custom => tr!("send-custom"),
            Self::Keep(time) => format::date_time(time),
        }
    }

    /// The moment meant. `date` and `time` are what was typed for `Custom`.
    pub fn resolve(
        self,
        date: &str,
        time: &str,
        now: OffsetDateTime,
    ) -> Result<Option<OffsetDateTime>, SharedString> {
        match self {
            Self::Never => Ok(None),
            Self::Hours(hours) => Ok(Some(now + Duration::from_secs(hours as u64 * 3600))),
            Self::Keep(time) => Ok(Some(time)),
            Self::Custom => {
                let typed = parse(date, time).ok_or_else(|| tr!("send-date-invalid"))?;
                if typed <= now {
                    Err(tr!("send-date-past"))
                } else if typed > now + Duration::from_secs(MOST_DAYS * 86_400) {
                    Err(tr!("send-date-far"))
                } else {
                    Ok(Some(typed))
                }
            }
        }
    }
}

/// `2026-03-04` and `14:05` on this computer's clock.
fn parse(date: &str, time: &str) -> Option<OffsetDateTime> {
    let mut parts = date.trim().splitn(3, '-').map(str::parse::<u32>);
    let mut next = || parts.next()?.ok();
    let (year, month, day) = (next()?, next()?, next()?);
    let month = Month::try_from(u8::try_from(month).ok()?).ok()?;
    let day = Date::from_calendar_date(year.try_into().ok()?, month, day.try_into().ok()?).ok()?;
    let (hour, minute) = time.trim().split_once(':')?;
    let clock = Time::from_hms(hour.parse().ok()?, minute.parse().ok()?, 0).ok()?;
    let offset = format::local(OffsetDateTime::now_utc()).offset();
    Some(PrimitiveDateTime::new(day, clock).assume_offset(offset))
}

/// The control: a menu, and two fields while the choice is `Custom`.
pub struct WhenField {
    pub chosen: When,
    pub date: Entity<InputState>,
    pub time: Entity<InputState>,
    /// What the menu offers beside the presets.
    first: When,
    set: fn(&mut SendForm) -> &mut WhenField,
}

impl WhenField {
    pub fn new(
        chosen: When,
        first: Option<When>,
        set: fn(&mut SendForm) -> &mut WhenField,
        window: &mut Window,
        cx: &mut App,
    ) -> Self {
        let start = match chosen {
            When::Keep(time) => time,
            _ => OffsetDateTime::now_utc() + Duration::from_secs(7 * 86_400),
        };
        let start = format::local(start);
        let date = input::text(tr!("send-date-example"), window, cx);
        let time = input::text(tr!("send-time-example"), window, cx);
        let typed = start.date().to_string();
        date.update(cx, |state, cx| state.set_value(typed, window, cx));
        let typed = format!("{:02}:{:02}", start.hour(), start.minute());
        time.update(cx, |state, cx| state.set_value(typed, window, cx));
        Self {
            chosen,
            date,
            time,
            first: first.unwrap_or(chosen),
            set,
        }
    }

    pub fn typed(&self, cx: &App) -> (String, String) {
        (
            self.date.read(cx).value().to_string(),
            self.time.read(cx).value().to_string(),
        )
    }

    pub fn draw(
        &self,
        id: &'static str,
        label: SharedString,
        help: SharedString,
        error: Option<SharedString>,
        cx: &Context<SendForm>,
    ) -> impl IntoElement + use<> {
        let mut offers: Vec<When> = PRESETS.map(When::Hours).into();
        if !offers.contains(&self.first) {
            offers.insert(0, self.first);
        }
        if !offers.contains(&self.chosen) && self.chosen != When::Custom {
            offers.insert(0, self.chosen);
        }
        offers.push(When::Custom);
        let (chosen, set, form) = (self.chosen, self.set, cx.entity().downgrade());
        let field = select(id, label.clone(), Some(Icon::Clock), chosen.label(), cx).dropdown_menu(
            move |menu, _, _| {
                offers.iter().fold(sized(menu), |menu, offer| {
                    let (offer, form) = (*offer, form.clone());
                    menu.entry(choice(offer.label(), offer == chosen), move |_, cx| {
                        let _ = form.update(cx, |form, cx| {
                            set(form).chosen = offer;
                            form.touched(cx);
                        });
                    })
                })
            },
        );
        share::labeled(label, field)
            .when(chosen == When::Custom, |column| {
                column.child(
                    div()
                        .flex()
                        .gap(u(8.))
                        .pt(u(4.))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(input::labeled(tr!("send-date"), &self.date)),
                        )
                        .child(
                            div()
                                .w(u(110.))
                                .child(input::labeled(tr!("send-time"), &self.time)),
                        ),
                )
            })
            .children(share::below(Some(help), error, cx))
    }
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use super::{super::state::tests::now, *};

    #[test]
    fn custom_dates_are_held_to_the_limits() {
        let custom = |date: &str, time: &str| When::Custom.resolve(date, time, now());
        // `now` is 21 September 2026, 14:13:20 UTC.
        assert!(matches!(custom("2026-09-23", "10:00"), Ok(Some(_))));
        assert!(custom("2026-09-01", "10:00").is_err());
        assert!(custom("2026-12-01", "10:00").is_err());
        for (date, time) in [
            ("", ""),
            ("2026-02-30", "10:00"),
            ("2026-09-23", "25:00"),
            ("é", ":"),
        ] {
            assert!(custom(date, time).is_err(), "{date} {time}");
        }
    }

    #[test]
    fn presets_count_from_now() {
        let at = When::Hours(24).resolve("", "", now()).unwrap().unwrap();
        assert_eq!((at - now()).whole_hours(), 24);
        assert_eq!(When::Never.resolve("", "", now()), Ok(None));
    }
}
