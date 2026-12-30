//! The program that a browser starts to reach Fastwarden.
//!
//! It passes messages between the browser, on its standard input and output, and
//! the socket of the app, and does not look into them. The app gets one message
//! ahead of them, with the arguments that name the extension.
//!
//! Without a running app it exits, and the extension tries again after 10 seconds.

use std::{
    env,
    fs::File,
    io::{self, Read, Write},
    net::Shutdown,
    os::{fd::AsFd, unix::net::UnixStream},
    path::PathBuf,
    process::ExitCode,
    sync::mpsc,
    thread,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Browsers show this in their own log.
            eprintln!("fastwarden-browser-proxy: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> io::Result<()> {
    let mut app = connect()?;
    let hello = hello(
        env::args_os()
            .skip(1)
            .map(|arg| arg.to_string_lossy().into_owned()),
    );
    app.write_all(
        &u32::try_from(hello.len())
            .map_err(io::Error::other)?
            .to_ne_bytes(),
    )?;
    app.write_all(hello.as_bytes())?;

    // As files, because the standard output of Rust holds back what has no newline.
    let mut input = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let mut output = File::from(io::stdout().as_fd().try_clone_to_owned()?);
    let mut from_app = app.try_clone()?;
    let mut to_app = app.try_clone()?;
    let (done, ended) = mpsc::channel();
    let input_done = done.clone();
    thread::spawn(move || {
        let _ = input_done.send(pass(&mut input, &mut to_app));
    });
    thread::spawn(move || {
        let _ = done.send(pass(&mut from_app, &mut output));
    });
    // The end of either side is the end of both.
    let result = ended.recv().map_err(io::Error::other)?;
    let _ = app.shutdown(Shutdown::Both);
    result
}

/// Unlike `io::copy`, which calls splice(2) here. That keeps the pipe locked while
/// it waits for the socket, so the browser could not read what is already in it.
fn pass(from: &mut impl Read, to: &mut impl Write) -> io::Result<()> {
    let mut buffer = [0; 16 * 1024];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(length) => to.write_all(&buffer[..length])?,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// In a Flatpak the socket is next to this program, elsewhere in the runtime
/// directory.
fn connect() -> io::Result<UnixStream> {
    let beside = env::current_exe().map(|exe| exe.with_file_name("fastwarden.sock"));
    if let Ok(app) = beside.and_then(UnixStream::connect) {
        return Ok(app);
    }
    let runtime = env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute());
    let runtime = runtime.ok_or_else(|| io::Error::other("XDG_RUNTIME_DIR is not set"))?;
    UnixStream::connect(runtime.join("fastwarden/browser.sock")).map_err(|error| {
        io::Error::new(error.kind(), format!("Fastwarden is not running ({error})"))
    })
}

fn hello(args: impl Iterator<Item = String>) -> String {
    let args: Vec<_> = args.map(|arg| quote(&arg)).collect();
    format!("{{\"fastwarden_proxy_args\":[{}]}}", args.join(","))
}

/// A JSON string.
fn quote(text: &str) -> String {
    let mut quoted = String::from("\"");
    for c in text.chars() {
        match c {
            '"' | '\\' => quoted.extend(['\\', c]),
            c if c.is_control() => quoted.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => quoted.push(c),
        }
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_json() {
        let args = ["chrome-extension://abc/", "a\"b\\c\n"].map(ToOwned::to_owned);
        assert_eq!(
            hello(args.into_iter()),
            r#"{"fastwarden_proxy_args":["chrome-extension://abc/","a\"b\\c\u000a"]}"#
        );
    }
}
