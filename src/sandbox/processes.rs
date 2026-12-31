//! Finding a sandboxed command's processes in `/proc`, and stopping them.

use std::io;
use std::path::{Path, PathBuf};

/// The parent of `pid`, from `/proc/<pid>/stat`, or `None` if it is gone.
fn parent_of(pid: libc::pid_t) -> io::Result<Option<libc::pid_t>> {
    match std::fs::read(format!("/proc/{pid}/stat")) {
        Ok(stat) => parse_parent(&stat)
            .map(Some)
            .ok_or_else(|| io::Error::other(format!("/proc/{pid}/stat has no parent"))),
        Err(error) if is_gone(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Whether reading a process's `/proc` files failed because it exited.
pub(super) fn is_gone(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH)
}

/// The parent PID in a `/proc/<pid>/stat` record. The name in parentheses
/// may hold spaces, parentheses or bytes that are not UTF-8, so the fields
/// are read after its last `)`.
fn parse_parent(stat: &[u8]) -> Option<libc::pid_t> {
    let rest = &stat[stat.iter().rposition(|&byte| byte == b')')? + 1..];
    let field = rest
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|field| !field.is_empty())
        .nth(1)?;
    std::str::from_utf8(field).ok()?.parse().ok()
}

/// The children of `parent`, from the `children` file of each of its threads,
/// which needs no access to other processes. A process handed to fnox when
/// its parent exits can be the child of any of fnox's. The kernel may leave
/// out a child while another one exits, so [`stop_remaining`] does not
/// take an empty list as final. Any error other than a thread exiting while it is
/// read is returned. A kernel without those files has [`children_by_parent`]
/// answer instead.
pub(super) fn children(parent: libc::pid_t) -> io::Result<Vec<libc::pid_t>> {
    if !Path::new(&format!("/proc/{parent}/task/{parent}/children")).exists() {
        return children_by_parent(parent);
    }
    let mut children = Vec::new();
    for entry in std::fs::read_dir(format!("/proc/{parent}/task"))? {
        let list = match std::fs::read(entry?.path().join("children")) {
            Ok(list) => list,
            // The thread exited after it was listed.
            Err(error) if is_gone(&error) => continue,
            Err(error) => return Err(error),
        };
        children.extend(parse_pids(&list)?);
    }
    Ok(children)
}

/// The PIDs in a `children` file, separated by spaces.
fn parse_pids(list: &[u8]) -> io::Result<Vec<libc::pid_t>> {
    list.split(|byte| byte.is_ascii_whitespace())
        .filter(|field| !field.is_empty())
        .map(|field| {
            std::str::from_utf8(field)
                .ok()
                .and_then(|pid| pid.parse().ok())
                .ok_or_else(|| io::Error::other("a children file holds something other than PIDs"))
        })
        .collect()
}

/// The children of `parent`, found by checking the parent of every process in
/// `/proc`. One fnox may not read, such as another user's under
/// `hidepid=1`, can't be one, since the sandboxes keep fnox's user.
pub(super) fn children_by_parent(parent: libc::pid_t) -> io::Result<Vec<libc::pid_t>> {
    let mut children = Vec::new();
    for entry in std::fs::read_dir("/proc")? {
        let Some(pid) = entry?
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<libc::pid_t>().ok())
        else {
            continue;
        };
        match parent_of(pid) {
            Ok(Some(of)) if of == parent => children.push(pid),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {}
            Err(error) => return Err(error),
        }
    }
    Ok(children)
}

/// The terminals on fnox's standard input, output and error, which the
/// command inherits. It can use them through the descriptors anyway; the
/// grant lets it reopen them, as `/dev/stderr` does.
pub(super) fn stdio_terminals() -> Vec<PathBuf> {
    (0..3)
        // SAFETY: isatty only inspects the descriptor.
        .filter(|fd| unsafe { libc::isatty(*fd) } == 1)
        .filter_map(|fd| std::fs::read_link(format!("/proc/self/fd/{fd}")).ok())
        .filter(|path| path.starts_with("/dev/"))
        .collect()
}

/// Has processes whose parent exits handed to fnox rather than to init, so
/// that [`stop_remaining`] finds the ones a command leaves behind.
pub(super) fn adopt_orphans() -> io::Result<()> {
    // SAFETY: prctl takes only integer arguments.
    if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Kills what the command left behind. Its processes, which have one more
/// seccomp filter than fnox, are handed to fnox when their parent exits, so
/// each round kills the processes the last round's left fnox. Gives up after
/// [`STOP_TIMEOUT`] and returns how many are still there, or an error if
/// fnox could not look for them.
pub(super) fn stop_remaining() -> io::Result<usize> {
    // SAFETY: getpid takes no arguments.
    let me = unsafe { libc::getpid() };
    let own = seccomp_filters(me)?;
    let sandboxed = |pids: Vec<libc::pid_t>| -> io::Result<Vec<libc::pid_t>> {
        let mut stragglers = Vec::new();
        for pid in pids {
            match seccomp_filters(pid) {
                Ok(filters) if filters > own => stragglers.push(pid),
                Ok(_) => {}
                // A process that is gone by now has nothing left to stop.
                Err(error) if is_gone(&error) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(stragglers)
    };
    // `children` files can leave out a child while another one exits, so
    // an empty answer from them is checked against two walks of `/proc`,
    // which lists processes by PID whatever exits meanwhile. The second
    // walk finds a process handed to fnox during the first.
    let confirmed = || -> io::Result<Vec<libc::pid_t>> {
        for _ in 0..2 {
            let stragglers = sandboxed(children_by_parent(me)?)?;
            if !stragglers.is_empty() {
                return Ok(stragglers);
            }
        }
        Ok(Vec::new())
    };
    let scan = || -> io::Result<Vec<libc::pid_t>> {
        let stragglers = sandboxed(children(me)?)?;
        if stragglers.is_empty() {
            confirmed()
        } else {
            Ok(stragglers)
        }
    };
    let deadline = std::time::Instant::now() + STOP_TIMEOUT;
    loop {
        let stragglers = scan()?;
        if stragglers.is_empty() {
            return Ok(0);
        }
        let mut remaining = 0;
        for &pid in &stragglers {
            // SAFETY: both take integers; `pid` is fnox's own child, so it
            // cannot be reused until it is waited for here. WNOHANG keeps a
            // process stuck in the kernel from holding fnox past the deadline.
            let reaped = unsafe {
                libc::kill(pid, libc::SIGKILL);
                libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG)
            };
            if reaped == 0 {
                remaining += 1;
            }
        }
        if std::time::Instant::now() > deadline {
            // Every process found this round was killed; any found now are
            // ones that were just handed to fnox.
            return if remaining > 0 {
                Ok(remaining)
            } else {
                Ok(scan()?.len())
            };
        }
        if remaining > 0 {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

/// How long fnox keeps stopping processes the command left behind.
const STOP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The number of seccomp filters on `pid`. `/proc` files are read as bytes,
/// because the process name in them need not be UTF-8.
fn seccomp_filters(pid: libc::pid_t) -> io::Result<u32> {
    let status = std::fs::read(format!("/proc/{pid}/status"))?;
    status
        .split(|&byte| byte == b'\n')
        .find_map(|line| line.strip_prefix(b"Seccomp_filters:"))
        .and_then(|count| std::str::from_utf8(count).ok()?.trim().parse().ok())
        .ok_or_else(|| io::Error::other(format!("/proc/{pid}/status has no Seccomp_filters")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn children_files_hold_pids() {
        assert_eq!(parse_pids(b"12 345 6 ").unwrap(), [12, 345, 6]);
        assert_eq!(parse_pids(b"").unwrap(), Vec::<libc::pid_t>::new());
        assert!(parse_pids(b"12 x").is_err());
    }

    #[test]
    fn this_process_lists_its_children() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        // SAFETY: getpid takes no arguments.
        let me = unsafe { libc::getpid() };
        let pid = child.id() as libc::pid_t;
        assert!(children(me).unwrap().contains(&pid));
        assert!(children_by_parent(me).unwrap().contains(&pid));
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn the_parent_is_read_past_any_process_name() {
        assert_eq!(parse_parent(b"42 (sleep) S 7 42 42 0 -1"), Some(7));
        assert_eq!(parse_parent(b"42 (a) b (c) R 9 42 42 0"), Some(9));
        assert_eq!(parse_parent(b"42 (\xff\xfe) S 11 42 42 0"), Some(11));
        assert_eq!(parse_parent(b"42 sleep S 7"), None);
    }
}
