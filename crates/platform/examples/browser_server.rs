//! Serves browsers with a made-up key, to try an extension without a vault:
//! `browser_server <home> <proxy> <extension id>...`
//!
//! It installs the manifests for Chromium and Firefox in `<home>`, a temporary
//! directory, and prints every question.

use std::path::Path;

use fastwarden_platform::browser::{
    BiometricsStatus, Browser, BrowserConfig, BrowserEvent, BrowserServer, Manifests,
};
use zeroize::Zeroizing;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_max_level(tracing_subscriber::filter::LevelFilter::DEBUG)
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [home, proxy, extensions @ ..] = args.as_slice() else {
        return Err("wrong arguments".into());
    };
    if !Path::new(home).starts_with(std::env::temp_dir()) {
        return Err("the home directory has to be a temporary one".into());
    }
    let manifests = Manifests::new(home, proxy);
    manifests.install(Browser::Chromium, true)?;
    manifests.install(Browser::Firefox, true)?;

    let mut config = BrowserConfig::new("2026.11.3")?;
    config.extra_extensions = extensions.to_vec();
    let (_server, mut events) = BrowserServer::start(config).await?;
    println!("ready");
    while let Some(event) = events.recv().await {
        println!("{event:?}");
        match event {
            BrowserEvent::Status { reply, .. } => drop(reply.send(BiometricsStatus::Available)),
            BrowserEvent::Unlock { reply, .. } => {
                drop(reply.send(Zeroizing::new((0..64).collect())))
            }
            BrowserEvent::Authenticate { reply, .. } => drop(reply.send(true)),
        }
    }
    Ok(())
}
