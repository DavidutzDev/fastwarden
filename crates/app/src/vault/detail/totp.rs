//! The one-time code of the open item. Its own view, because it is the only
//! thing that changes by itself: once a second it draws again, and nothing
//! else does.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fastwarden_core::model::Secret;
use fastwarden_transfer::totp::{Totp, grouped};
use gpui_kit::*;

use crate::{
    kit::{TextScale as _, tabular, totp::ring, u},
    theme::{MONO, p},
    tr,
    vault::actions::unix_now,
};

pub struct TotpCode {
    totp: Option<Totp>,
    _clock: Task<()>,
}

impl TotpCode {
    pub fn new(key: &Secret, cx: &mut Context<Self>) -> Self {
        let clock = cx.spawn(async move |this, cx| {
            loop {
                // Wakes just after the second changes, so the ring and the
                // code turn together.
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                let wait =
                    Duration::from_nanos(1_000_000_000 - u64::from(now.subsec_nanos()) + 5_000_000);
                cx.background_executor().timer(wait).await;
                if this.update(cx, |_, cx| cx.notify()).is_err() {
                    return;
                }
            }
        });
        Self {
            totp: Totp::parse(key).ok(),
            _clock: clock,
        }
    }

    pub fn is_readable(&self) -> bool {
        self.totp.is_some()
    }
}

impl Render for TotpCode {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let label = div().second_line(cx).child(tr!("totp"));
        let Some(totp) = &self.totp else {
            let problem = div()
                .body()
                .text_color(p(cx).danger_text)
                .child(tr!("code-unreadable"));
            return div().child(label).child(problem);
        };
        let now = unix_now();
        let code = div()
            .font_family(MONO)
            .font_features(tabular())
            .text_size(u(20.))
            .line_height(u(26.))
            .font_weight(FontWeight::MEDIUM)
            .child(grouped(&totp.code_at(now)));
        div()
            .flex()
            .items_center()
            .gap(u(8.))
            .child(div().flex_1().min_w_0().child(label).child(code))
            .child(ring(totp.seconds_left(now), totp.period, cx))
    }
}
