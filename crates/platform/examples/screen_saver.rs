//! A stand-in for a screen saver that reports on the session bus. It says that the
//! screen got locked, a second after its start, and ends.

use std::time::Duration;

use zbus::{connection, interface, object_server::SignalEmitter};

struct ScreenSaver;

#[interface(name = "org.freedesktop.ScreenSaver")]
impl ScreenSaver {
    #[zbus(signal)]
    async fn active_changed(emitter: &SignalEmitter<'_>, active: bool) -> zbus::Result<()>;
}

#[tokio::main]
async fn main() -> zbus::Result<()> {
    const PATH: &str = "/org/freedesktop/ScreenSaver";
    let connection = connection::Builder::session()
        .serve_at(PATH, ScreenSaver)
        .name("org.freedesktop.ScreenSaver")
        .build()
        .await?;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let emitter = SignalEmitter::new(&connection, PATH)?;
    ScreenSaver::active_changed(&emitter, true).await?;
    tokio::time::sleep(Duration::from_secs(1)).await;
    Ok(())
}
