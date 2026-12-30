//! Who is at the other end of a Unix socket.

use std::{
    fs, io,
    os::fd::{AsFd, OwnedFd},
    path::PathBuf,
};

use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    process::{Pid, PidfdFlags, getuid, pidfd_open},
};

use crate::sys;

/// How far up the process tree to look. Deeper than any real terminal session.
const MAX_ANCESTORS: usize = 16;

/// One process, as `/proc` describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: i32,
    /// The kernel's short name. The process chooses it, so it proves nothing.
    pub name: String,
    /// The executable file. `None` when `/proc` does not let us read it.
    pub exe: Option<PathBuf>,
}

/// The process that connected to one of our sockets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientProcess {
    pub process: ProcessInfo,
    /// Its parent, the parent of that, and so on, without init.
    pub ancestors: Vec<ProcessInfo>,
}

/// The peer of a socket, to be described more than once: a process can connect
/// and then run another program.
#[derive(Debug)]
pub struct Peer {
    pid: Pid,
    /// Tells whether `pid` still means the same process.
    handle: OwnedFd,
}

impl Peer {
    /// Fails if the peer of `socket` runs as another user or is gone.
    pub fn of(socket: impl AsFd) -> io::Result<Self> {
        let peer = rustix::net::sockopt::socket_peercred(&socket)?;
        if peer.uid != getuid() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the client runs as another user",
            ));
        }
        // Without SO_PEERPIDFD there is a short time in which the pid can be reused.
        let handle =
            sys::peer_pidfd(&socket).or_else(|_| pidfd_open(peer.pid, PidfdFlags::empty()))?;
        Ok(Self {
            pid: peer.pid,
            handle,
        })
    }

    #[cfg(test)]
    pub fn of_child(child: &std::process::Child) -> Self {
        let pid = Pid::from_child(child);
        let handle = pidfd_open(pid, PidfdFlags::empty()).unwrap();
        Self { pid, handle }
    }

    /// What the process is right now. Fails once it has exited, even when
    /// another process still holds its end of the socket.
    pub fn read(&self) -> io::Result<ClientProcess> {
        let client = ClientProcess::read(self.pid)?;
        // The pid still names the peer only if the peer is still alive.
        let mut fds = [PollFd::new(&self.handle, PollFlags::IN)];
        if poll(
            &mut fds,
            Some(&Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            }),
        )? > 0
        {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the client has exited",
            ));
        }
        Ok(client)
    }
}

impl ClientProcess {
    /// Reads the peer of `socket`. Fails if it runs as another user or is gone.
    pub fn of_peer(socket: impl AsFd) -> io::Result<Self> {
        Peer::of(socket)?.read()
    }

    fn read(pid: Pid) -> io::Result<Self> {
        let (process, mut parent) = read_process(pid.as_raw_pid())?;
        let mut ancestors = Vec::new();
        while parent > 1 && ancestors.len() < MAX_ANCESTORS {
            let Ok((process, next)) = read_process(parent) else {
                break;
            };
            ancestors.push(process);
            parent = next;
        }
        Ok(Self { process, ancestors })
    }

    /// The executable that asks, for remembering an answer.
    pub fn exe(&self) -> Option<&PathBuf> {
        self.process.exe.as_ref()
    }
}

fn read_process(pid: i32) -> io::Result<(ProcessInfo, i32)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let (name, parent) = parse_stat(&stat)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unreadable /proc stat"))?;
    let exe = fs::read_link(format!("/proc/{pid}/exe")).ok();
    Ok((ProcessInfo { pid, name, exe }, parent))
}

/// The name and the parent pid. The name may hold spaces and parentheses.
fn parse_stat(stat: &str) -> Option<(String, i32)> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let name = stat.get(open + 1..close)?.to_owned();
    let parent = stat
        .get(close + 1..)?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    Some((name, parent))
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;

    use super::*;

    #[test]
    fn reads_names_with_parentheses() {
        assert_eq!(
            parse_stat("42 (a) b (c) S 7 1 1"),
            Some(("a) b (c".into(), 7))
        );
        assert_eq!(parse_stat("garbage"), None);
    }

    #[test]
    fn finds_this_process_behind_a_socket() {
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let client = ClientProcess::of_peer(&ours).unwrap();
        assert_eq!(client.process.pid, std::process::id().cast_signed());
        assert_eq!(client.exe(), std::env::current_exe().ok().as_ref());
        assert!(!client.ancestors.is_empty());
    }
}
