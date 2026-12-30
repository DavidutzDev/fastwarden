//! A stand-in for a panel with a tray, to test tray icons in a session without
//! one. Prints the bus name of each item that registers, until it is stopped.

use zbus::{connection, interface, message::Header};

struct Watcher;

#[interface(name = "org.kde.StatusNotifierWatcher")]
impl Watcher {
    fn register_status_notifier_item(&self, service: String, #[zbus(header)] header: Header<'_>) {
        let sender = header.sender().map(ToString::to_string);
        println!("item {service} of {}", sender.unwrap_or_default());
    }

    fn register_status_notifier_host(&self, _service: String) {}

    #[zbus(property)]
    fn is_status_notifier_host_registered(&self) -> bool {
        true
    }
}

#[tokio::main]
async fn main() -> zbus::Result<()> {
    let _connection = connection::Builder::session()
        .serve_at("/StatusNotifierWatcher", Watcher)
        .name("org.kde.StatusNotifierWatcher")
        .build()
        .await?;
    std::future::pending().await
}
