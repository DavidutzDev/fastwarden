//! Keeping keys out of core dumps and debuggers. Keeping them out of swap is up
//! to the systemd unit: the usual memlock limit is too low for the program itself.

use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};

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
    if let Err(error) = forbid_core_dumps() {
        // Somebody set the limit to zero, and it cannot go up again. A process that
        // is not dumpable goes to no crash handler either.
        tracing::warn!("the limit for core dumps stays as it is: {error}");
        set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
        return Ok(Protection::NotDumpable);
    }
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

#[cfg(test)]
mod tests {
    use super::*;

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
        for full in ["0", "1", "no core"] {
            // The last one starts with a limit of zero, as some service managers do.
            let mut command = Command::new("sh");
            let limit = if full == "no core" {
                "ulimit -c 0;"
            } else {
                ""
            };
            command
                .args(["-c", &format!("{limit} exec \"$0\" \"$@\"")])
                .arg(std::env::current_exe().unwrap());
            let mut child = command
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
            let expected = if full == "no core" { "0" } else { "1" };
            assert_eq!(core.split_whitespace().nth(4), Some(expected));
            assert!(full != "no core" || protection == "NotDumpable");
        }
    }
}
