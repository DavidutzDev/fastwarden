//! Keeping keys out of core dumps, debuggers and swap.

use std::{fmt, ops::Deref};

use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};
use zeroize::{Zeroize, Zeroizing};

use crate::sys;

/// How other programs of the same user are kept from reading our memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    /// By the kernel's Yama module, which lets only our parent processes debug us.
    /// The desktop portals work.
    Yama,
    /// By marking the process as not dumpable, because Yama is off. The desktop
    /// portals refuse us then, also the file chooser: they open `/proc/<pid>/root`
    /// to find out who calls, which this forbids.
    NotDumpable,
}

/// Turns off core dumps, and makes sure that other programs of the same user cannot
/// read our memory with ptrace or `/proc/<pid>/mem`.
///
/// Call it first thing in `main`, before any key exists.
pub fn protect_process() -> std::io::Result<Protection> {
    forbid_core_dumps()?;
    let yama = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope");
    if yama.is_ok_and(|scope| scope.trim().parse::<u8>().is_ok_and(|scope| scope > 0)) {
        return Ok(Protection::Yama);
    }
    protect_process_fully()?;
    Ok(Protection::NotDumpable)
}

/// Like [`protect_process`], but always as [`Protection::NotDumpable`]. For users
/// who can do without the portals.
pub fn protect_process_fully() -> std::io::Result<()> {
    forbid_core_dumps()?;
    Ok(set_dumpable_behavior(DumpableBehavior::NotDumpable)?)
}

/// One byte, not zero. Both keep a core file from being written, but only one byte
/// also keeps the kernel from sending the memory to a crash handler: see "Piping
/// core dumps to a program" in core(5) and `do_coredump` in the kernel.
fn forbid_core_dumps() -> std::io::Result<()> {
    Ok(setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(1),
            maximum: Some(1),
        },
    )?)
}

/// Bytes that are kept out of swap where the memlock limit allows, and wiped on
/// drop. The buffer never grows, so no copy is left behind.
pub struct LockedBytes {
    /// Larger than the secret, so that the pages it lies on hold nothing else.
    /// The kernel locks whole pages and does not count: unlocking a page that
    /// another secret shares would expose that secret to swap.
    buffer: Zeroizing<Vec<u8>>,
    start: usize,
    len: usize,
    locked: bool,
}

impl LockedBytes {
    /// Copies `bytes`. The caller wipes the original.
    pub fn new(bytes: &[u8]) -> Self {
        let page = rustix::param::page_size();
        let span = bytes.len().next_multiple_of(page);
        let mut buffer = Zeroizing::new(vec![0; span + page]);
        let start = buffer.as_ptr().align_offset(page);
        // Locked before the secret is written.
        let locked = !bytes.is_empty() && sys::lock_memory(&buffer[start..start + span]).is_ok();
        buffer[start..start + bytes.len()].copy_from_slice(bytes);
        Self {
            buffer,
            start,
            len: bytes.len(),
            locked,
        }
    }

    /// False when the memlock limit was too low. The bytes still get wiped.
    pub fn is_locked(&self) -> bool {
        self.locked
    }
}

impl Deref for LockedBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buffer[self.start..self.start + self.len]
    }
}

impl Drop for LockedBytes {
    fn drop(&mut self) {
        // Wiped while it is still locked.
        self.buffer.as_mut_slice().zeroize();
        if self.locked {
            let span = self.len.next_multiple_of(rustix::param::page_size());
            sys::unlock_memory(&self.buffer[self.start..self.start + span]);
        }
    }
}

impl fmt::Debug for LockedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LockedBytes(***)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locked_kib() -> u64 {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status
            .lines()
            .find_map(|l| l.strip_prefix("VmLck:"))
            .unwrap();
        line.trim().trim_end_matches(" kB").parse().unwrap()
    }

    #[test]
    fn locks_whole_pages_and_gives_them_back() {
        let before = locked_kib();
        let secret = LockedBytes::new(&[7; 5000]);
        assert_eq!(*secret, [7; 5000]);
        assert!(secret.is_locked());
        assert_eq!(locked_kib(), before + 8);
        assert_eq!(format!("{secret:?}"), "LockedBytes(***)");
        drop(secret);
        assert_eq!(locked_kib(), before);
    }

    #[test]
    fn empty_is_fine() {
        assert!(LockedBytes::new(&[]).is_empty());
    }

    /// Runs in a child, because the setting cannot be undone for the test process.
    #[test]
    fn protected_process_cannot_be_read_by_its_own_user() {
        if let Some(full) = std::env::var_os("FASTWARDEN_TEST_PROTECT") {
            let protection = if full == "1" {
                protect_process_fully().map(|()| Protection::NotDumpable)
            } else {
                protect_process()
            };
            println!("protected by {:?}", protection.unwrap());
            std::io::stdin().read_line(&mut String::new()).unwrap();
            return;
        }
        use std::{
            io::{BufRead, BufReader},
            process::{Command, Stdio},
        };
        for full in ["0", "1"] {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "hardening::tests::protected_process_cannot_be_read_by_its_own_user",
                    "--nocapture",
                ])
                .env("FASTWARDEN_TEST_PROTECT", full)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut out = BufReader::new(child.stdout.take().unwrap())
                .lines()
                .map(Result::unwrap);
            let protection = out
                .find_map(|line| Some(line.split_once("protected by ")?.1.to_owned()))
                .unwrap();
            let pid = child.id();
            // From a sibling, because Yama trusts the parent, which is this process.
            let read = |file: &str| {
                let open = format!("exec 3</proc/{pid}/{file}");
                Command::new("sh")
                    .args(["-c", &open])
                    .stderr(Stdio::null())
                    .status()
                    .unwrap()
                    .success()
            };
            let (memory, root) = (read("mem"), read("root/etc"));
            let limits = std::fs::read_to_string(format!("/proc/{pid}/limits"));
            drop(child.stdin.take());
            child.wait().unwrap();
            assert!(!memory, "{protection}");
            assert_eq!(root, protection == "Yama", "{protection}");
            // The limits file stays readable and shows that no core is written.
            let limits = limits.unwrap();
            let core = limits
                .lines()
                .find(|l| l.starts_with("Max core file size"))
                .unwrap();
            assert_eq!(core.split_whitespace().nth(4), Some("1"));
        }
    }
}
