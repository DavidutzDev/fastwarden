//! What the tests share.

use std::{
    future::Future,
    pin::pin,
    sync::Arc,
    task::{Context, Poll, Wake},
    time::{Duration, Instant},
};

use fastwarden_core::*;

struct Unpark(std::thread::Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Not Tokio, because gpui is not either: the engine has to work anywhere.
pub fn wait<T>(work: impl Future<Output = T>) -> T {
    let mut work = pin!(work);
    let waker = Arc::new(Unpark(std::thread::current())).into();
    loop {
        if let Poll::Ready(value) = work.as_mut().poll(&mut Context::from_waker(&waker)) {
            return value;
        }
        std::thread::park();
    }
}

#[track_caller]
pub fn done(step: Result<LoginStep>) -> AccountId {
    match step {
        Ok(LoginStep::Done(id)) => id,
        other => panic!("{other:?}"),
    }
}

/// Waits for what another thread brings.
#[track_caller]
pub fn until(what: &str, mut check: impl FnMut() -> bool) {
    let start = Instant::now();
    while !check() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "waited in vain: {what}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}
