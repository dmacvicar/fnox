//! The `syd` sandbox: the installed `syd` program, with rules made from the
//! same policy as the other backends.
//!
//! [Syd](https://man.exherbo.org/syd.1.html) checks each system call of the
//! command against rules for paths and addresses, and needs no user
//! namespaces. Unlike Landlock it can deny a path inside an allowed one, so
//! the working directory is writable while `fnox.toml` and `.git/hooks` in it
//! stay out of reach. Unlike `bwrap` it shares the machine's filesystem and
//! loopback interface with the command, so what a namespace leaves out has to
//! be denied here:
//!
//! - **Files**: the hidden paths, `/tmp`, `/run` and most of `/dev`. The
//!   command gets a temporary directory of its own.
//! - **Network**: everything but the proxy's port, `sandbox_allow_loopback_ports`
//!   and, with `sandbox_allow_loopback`, ports the command listens on itself.
//!   Unix sockets are out of reach unless they are in a writable directory.
//!
//! In Syd the last rule that matches wins, so their order matters. fnox only
//! runs the program and does not link to Syd, which is GPL-3.0.

use crate::env;
use crate::error::{FnoxError, Result};
use crate::sandbox::SandboxPolicy;
use crate::sandbox::private_dir::PrivateDir;
use crate::sandbox::processes::{adopt_orphans, stdio_terminals};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

/// Everything that changes a file or directory.
const WRITE: &str = "wpath,cpath,tpath,spath,fattr,fown,dpath,mktemp,net/bind";

/// Everything that only looks at one.
const READ: &str = "rpath,lpath,stat";

/// Taking a directory away from its name. Syd checks a rename against the
/// directory's own path only, so without this the command could move the
/// parent of a protected file, edit the file there, and move it back.
const MOVE: &str = "delete,rename,rmdir";

/// Passing through a directory without listing it. `realpath` asks of each
/// one whether it is a link, and fails if it may not.
const PASS: &str = "walk,stat,chdir,readlink";

/// What the command may use in `/dev`, besides the terminals fnox was started
/// in and `sandbox_allow_devices`.
const DEVICES: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/dev/stdin",
    "/dev/stdout",
    "/dev/stderr",
];

/// Kernel objects that are not files, which language runtimes need.
const OBJECTS: &[&str] = &[
    "!pipe",
    "!fifo",
    "!eventpoll",
    "!eventfd",
    "!signalfd",
    "!timerfd",
    "!inotify",
    "!pidfd",
    "!secretmem",
    "!memfd:**",
    "!memfd-hugetlb:**",
    "!notification_pipe",
];

/// Files in a `.git` directory that make git run programs, or that send it
/// to another config that does.
const GIT_FILES: &[&str] = &[
    "hooks/***",
    "config",
    "config.worktree",
    "commondir",
    "worktrees/*/config.worktree",
    "worktrees/*/commondir",
    "worktrees/*/gitdir",
    "modules/**/hooks/***",
    "modules/**/config",
    "modules/**/config.worktree",
];

/// Syd's settings, before any rule for a path.
const SETTINGS: &[&str] = &[
    // Turns off everything that is not turned on below.
    "include_profile off",
    // An empty list of allowed operations refuses io_uring, which would get
    // around the rules for files and the network.
    "sandbox/uring:on",
    "allow/uring/op^",
    // Claude Code uses directory names that start with `-`.
    "trace/allow_unsafe_filename:1",
    // Node, Java and Python's ctypes generate code in memory.
    "trace/allow_unsafe_exec_memory:1",
    // Claude Code is not a position-independent executable.
    "trace/allow_unsafe_exec_nopie:1",
    // rustc and other programs find their libraries through $ORIGIN.
    "trace/allow_unsafe_exec_libc:1",
    // Syd would remove the proxy's address, CA and placeholder variables.
    "trace/allow_unsafe_env:1",
    // Everything but running programs, which no backend restricts.
    "sandbox/all-x:on",
    // Otherwise each denial would be printed over the command's output.
    "log/level:error",
];

/// A sandbox that has been checked to work on this machine.
pub struct Syd {
    dir: PrivateDir,
}

impl Syd {
    /// Runs a throwaway command with the rules the real one gets, so that a
    /// missing or unusable Syd, or a rule it rejects, is reported before any
    /// secret is resolved.
    pub fn prepare(policy: &SandboxPolicy) -> Result<Self> {
        check_writable(policy)?;
        let dir = PrivateDir::new()?;
        let syd = Self { dir };
        // The proxy has no port yet, and this command doesn't connect to it.
        let mut command = Command::new("syd");
        command
            .args(syd.args(policy, 1, &["true".to_string()])?)
            .stdin(Stdio::null());
        confine(&mut command);
        match command.output() {
            Ok(output) if output.status.success() => Ok(syd),
            Ok(output) => Err(FnoxError::Config(format!(
                "the syd sandbox could not start: {}. \
                 See https://fnox.jdx.dev/guide/proxy#sandbox",
                match String::from_utf8_lossy(&output.stderr).trim() {
                    "" => output.status.to_string(),
                    message => message.to_string(),
                }
            ))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Err(FnoxError::Config(
                "the syd sandbox needs `syd` on PATH; install Syd (https://man.exherbo.org), \
                 or use another `sandbox_backend`"
                    .to_string(),
            )),
            Err(error) => Err(FnoxError::Config(format!("failed to run syd: {error}"))),
        }
    }

    /// The command's own directory.
    pub fn dir(&self) -> &PrivateDir {
        &self.dir
    }

    /// The `syd` arguments that run `command` with access to the proxy at
    /// `proxy_port`. Writes the rules to a file, as there can be too many for
    /// a command line.
    pub fn args(
        &self,
        policy: &SandboxPolicy,
        proxy_port: u16,
        command: &[String],
    ) -> Result<Vec<OsString>> {
        let error = |error: io::Error| {
            FnoxError::Config(format!("failed to write the syd sandbox's rules: {error}"))
        };
        // Syd refuses a rules file that is reached through a link.
        let dir = std::fs::canonicalize(self.dir.path()).map_err(error)?;
        let file = dir.join("rules.syd-3");
        let rules = rules(policy, &dir, &stdio_terminals(), proxy_port)?;
        std::fs::write(&file, rules.join("\n") + "\n").map_err(error)?;
        let mut args = vec!["-P".into(), file.into_os_string(), "--".into()];
        args.extend(command.iter().map(OsString::from));
        Ok(args)
    }

    /// Prepares the process that becomes Syd.
    pub fn apply(&self, command: &mut Command) -> Result<()> {
        adopt_orphans().map_err(|error| {
            FnoxError::Config(format!(
                "the syd sandbox could not make fnox a subreaper: {error}"
            ))
        })?;
        confine(command);
        Ok(())
    }
}

/// Sets up what Syd inherits: none of the `SYD_*` variables, some of which
/// turn protections off, no descriptors but standard input, output and error,
/// and a session of its own.
fn confine(command: &mut Command) {
    for (name, _) in env::vars_os() {
        if name.as_encoded_bytes().starts_with(b"SYD_") {
            command.env_remove(name);
        }
    }
    // SAFETY: the closure only makes system calls, without allocating.
    unsafe {
        command.pre_exec(|| {
            // As in the other Linux sandboxes: without a terminal of its own
            // the command cannot push keystrokes into the one that started it.
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
            // Rules only apply to files opened inside the sandbox.
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// Refuses writable paths that would give the command other terminals, or a
/// repository whose hooks the rules would not find.
fn check_writable(policy: &SandboxPolicy) -> Result<()> {
    let terminals = Path::new("/dev/pts");
    for writable in &policy.writable {
        if terminals.starts_with(writable) || writable.starts_with(terminals) {
            return Err(FnoxError::Config(format!(
                "the syd sandbox cannot let the command write {}, which would expose other \
                 terminals; remove it from sandbox_allow_write, and list devices the command \
                 needs in sandbox_allow_devices",
                writable.display()
            )));
        }
        let Some(git) = git_dir(&writable.join(".git")) else {
            continue;
        };
        let named_git = git
            .components()
            .any(|part| part == Component::Normal(".git".as_ref()));
        if !named_git && policy.writable.iter().any(|root| git.starts_with(root)) {
            return Err(FnoxError::Config(format!(
                "the syd sandbox cannot protect the git hooks in {}, which is writable and not \
                 in a directory named .git; remove it from sandbox_allow_write",
                git.display()
            )));
        }
    }
    Ok(())
}

/// The directory that `.git` leads to: itself, the target of a link, or the
/// one that the `.git` file of a worktree or submodule names.
fn git_dir(dot_git: &Path) -> Option<PathBuf> {
    let path = std::fs::canonicalize(dot_git).ok()?;
    if path.is_dir() {
        return Some(path);
    }
    let file = std::fs::read_to_string(&path).ok()?;
    let target = file.strip_prefix("gitdir:")?.trim();
    std::fs::canonicalize(dot_git.parent()?.join(target)).ok()
}

/// The rules for `policy`, in order. `dir` is the command's own directory.
fn rules(
    policy: &SandboxPolicy,
    dir: &Path,
    terminals: &[PathBuf],
    proxy_port: u16,
) -> Result<Vec<String>> {
    let mut rules = Rules(SETTINGS.iter().map(|rule| rule.to_string()).collect());

    // Read everything, or what is listed, and write nothing.
    match &policy.readable {
        None => rules.allow("all-x", "/***"),
        Some(readable) => {
            rules.deny("all-x", "/***");
            for path in readable {
                rules.allow(READ, &tree(path)?);
                rules.pass_through_parents(path)?;
            }
            for (link, _) in &policy.links {
                rules.follow(link)?;
            }
            rules.allow(READ, "/proc/***");
        }
    }
    rules.deny(WRITE, "/***");
    rules.deny("net/connect", "/***");
    for path in ["/proc/self", "/proc/thread-self"] {
        rules.allow("wpath", &format!("{path}/***"));
    }
    for object in OBJECTS {
        rules.allow("all-x", object);
    }

    // Other programs' temporary files, sockets, terminals and devices.
    for path in ["/tmp", "/run", "/dev"] {
        rules.deny("all-x", &format!("{path}/***"));
        let real = std::fs::canonicalize(path).unwrap_or_else(|_| path.into());
        if real != Path::new(path) {
            rules.deny("all-x", &tree(&real)?);
        }
    }
    for path in &policy.writable {
        rules.allow("all-x", &tree(path)?);
        rules.pass_through_parents(path)?;
    }

    rules.allow(READ, "/dev");
    for device in DEVICES {
        rules.allow("all-x", device);
    }
    // A link to /proc/self/fd, for `<(command)` in bash.
    rules.follow(Path::new("/dev/fd"))?;
    for path in terminals {
        rules.allow("all-x", text(path)?);
        rules.pass_through_parents(path)?;
    }
    for device in &policy.devices {
        rules.allow("all-x", &tree(device)?);
        rules.device_parents(device)?;
    }
    for (link, _) in &policy.device_links {
        rules.follow(link)?;
        rules.device_parents(link)?;
    }

    for hidden in &policy.hide {
        rules.deny("all-x", &tree_to_deny(&hidden.path));
    }

    // In every repository, including ones made while the command runs.
    // Denying `.git` itself also keeps the command from creating one that is
    // a link or a file and leads elsewhere.
    rules.deny(WRITE, "/**/.git");
    for file in GIT_FILES {
        rules.deny(WRITE, &format!("/**/.git/{file}"));
    }
    for parent in ["modules", "modules/**", "worktrees", "worktrees/*"] {
        rules.deny(MOVE, &format!("/**/.git/{parent}"));
    }
    for path in &policy.read_only {
        rules.deny(WRITE, &tree_to_deny(path));
    }

    // The directories that lead to a protected path must stay in place.
    let protected = policy
        .hide
        .iter()
        .map(|hidden| hidden.path.as_path())
        .chain(policy.read_only.iter().map(PathBuf::as_path))
        .chain([dir]);
    let mut fixed: BTreeSet<&Path> = protected
        .flat_map(|path| path.ancestors().skip(1))
        .collect();
    fixed.extend(policy.writable.iter().map(PathBuf::as_path));
    for path in fixed {
        rules.deny(MOVE, &pattern(path));
    }

    // Unnamed sockets are the ones from socketpair, which work like a pipe.
    rules.allow("net/bind,net/connect", "!unnamed");
    if policy.loopback {
        // Lets the command connect to ports it listens on itself.
        rules.0.push("trace/allow_safe_bind:1".into());
        rules.allow("net/bind", "loopback!0-65535");
    }
    for port in policy.loopback_ports.iter().chain([&proxy_port]) {
        rules.allow("net/connect", &format!("tcp!127.0.0.1!{port}"));
    }

    // Last, as it is in the hidden /tmp and gone after the run.
    rules.deny(WRITE, &tree(dir)?);
    rules.allow(READ, &tree(dir)?);
    rules.pass_through_parents(dir)?;
    rules.allow("all-x", &tree(&dir.join("tmp"))?);

    // The command cannot change the rules.
    rules.0.push("lock:on".into());
    Ok(rules.0)
}

struct Rules(Vec<String>);

impl Rules {
    fn allow(&mut self, access: &str, target: &str) {
        self.0.push(format!("allow/{access}+{target}"));
    }

    fn deny(&mut self, access: &str, target: &str) {
        self.0.push(format!("deny/{access}+{target}"));
    }

    /// Lets the command reach `path` through directories that are closed.
    fn pass_through_parents(&mut self, path: &Path) -> Result<()> {
        for parent in path.ancestors().skip(1) {
            self.allow(PASS, text(parent)?);
        }
        Ok(())
    }

    /// Lets the command use `link`. Syd checks a path as it is written before
    /// it follows links. What the link leads to has rules of its own.
    fn follow(&mut self, link: &Path) -> Result<()> {
        self.allow(READ, text(link)?);
        self.allow("walk", &tree(link)?);
        self.pass_through_parents(link)
    }

    /// Libraries look for devices by listing the directory they are in, as
    /// libdrm does with /dev/dri.
    fn device_parents(&mut self, device: &Path) -> Result<()> {
        self.pass_through_parents(device)?;
        for parent in device.ancestors().skip(1) {
            if parent != Path::new("/dev") && parent.starts_with("/dev") {
                self.allow(READ, text(parent)?);
            }
        }
        Ok(())
    }
}

/// Whether `c` means something else in a rule than itself.
fn is_special(c: char) -> bool {
    "*?[]{}\\$".contains(c) || c.is_control()
}

/// `path` for a rule that allows something. One that cannot be written
/// exactly is an error, as the rule could open other paths.
fn text(path: &Path) -> Result<&str> {
    match path.to_str() {
        Some(text) if path.is_absolute() && !text.contains(is_special) && text.trim() == text => {
            Ok(text)
        }
        _ => Err(FnoxError::Config(format!(
            "the syd sandbox cannot make a rule for {}, because its name has one of \
             * ? [ ] {{ }} \\ $ or an unprintable character, or ends in a space",
            path.display()
        ))),
    }
}

/// `path` and everything in it, for a rule that allows something.
fn tree(path: &Path) -> Result<String> {
    Ok(format!("{}/***", text(path)?.trim_end_matches('/')))
}

/// `path` for a rule that denies something, with `?` for each byte that
/// [`text`] would refuse. It may match a little more than `path`.
fn pattern(path: &Path) -> String {
    match text(path) {
        Ok(text) => text.to_string(),
        Err(_) => path
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .map(|&byte| match char::from(byte) {
                c if c.is_ascii_graphic() && !is_special(c) => c,
                _ => '?',
            })
            .collect(),
    }
}

/// `path` and everything in it, for a rule that denies something.
fn tree_to_deny(path: &Path) -> String {
    format!("{}/***", pattern(path).trim_end_matches('/'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::HiddenPath;

    fn policy() -> SandboxPolicy {
        SandboxPolicy {
            cwd: "/work/project".into(),
            hide: vec![
                HiddenPath {
                    path: "/home/me/.ssh".into(),
                    is_dir: true,
                },
                HiddenPath {
                    path: "/work/project/sub/fnox.toml".into(),
                    is_dir: false,
                },
            ],
            writable: vec!["/work/project".into()],
            read_only: vec!["/work/project/.git/hooks".into()],
            readable: None,
            links: Vec::new(),
            loopback: false,
            loopback_ports: Vec::new(),
            keychain: false,
            devices: Vec::new(),
            device_links: Vec::new(),
        }
    }

    fn build(policy: &SandboxPolicy) -> Vec<String> {
        rules(policy, Path::new("/tmp/fnox-sandbox-x"), &[], 4321).unwrap()
    }

    fn position(rules: &[String], rule: &str) -> usize {
        rules
            .iter()
            .position(|other| other == rule)
            .unwrap_or_else(|| panic!("no rule `{rule}` in {rules:#?}"))
    }

    #[test]
    fn protections_come_after_the_writable_directories() {
        let rules = build(&policy());
        let open = position(&rules, "allow/all-x+/work/project/***");
        assert!(position(&rules, &format!("deny/{WRITE}+/***")) < open);
        for rule in [
            "deny/all-x+/work/project/sub/fnox.toml/***",
            &format!("deny/{WRITE}+/work/project/.git/hooks/***"),
            &format!("deny/{WRITE}+/**/.git"),
            &format!("deny/{WRITE}+/**/.git/config"),
            // Neither may be moved to edit what is in it.
            &format!("deny/{MOVE}+/work/project"),
            &format!("deny/{MOVE}+/work/project/sub"),
        ] {
            assert!(open < position(&rules, rule), "{rule}");
        }
        assert_eq!(rules.last().unwrap(), "lock:on");
    }

    #[test]
    fn the_machines_temporary_files_are_hidden_but_the_commands_own_are_not() {
        let rules = build(&policy());
        let closed = position(&rules, "deny/all-x+/tmp/***");
        assert!(closed < position(&rules, "allow/all-x+/tmp/fnox-sandbox-x/tmp/***"));
        // A project in /tmp stays usable, and a denied /tmp hides it.
        let mut in_tmp = policy();
        in_tmp.writable = vec!["/tmp/project".into()];
        let rules = build(&in_tmp);
        assert!(closed < position(&rules, "allow/all-x+/tmp/project/***"));
        in_tmp.hide = vec![HiddenPath {
            path: "/tmp".into(),
            is_dir: true,
        }];
        let rules = build(&in_tmp);
        let last = rules.iter().rposition(|rule| rule == "deny/all-x+/tmp/***");
        assert!(position(&rules, "allow/all-x+/tmp/project/***") < last.unwrap());
    }

    #[test]
    fn only_the_proxy_and_listed_ports_can_be_reached() {
        let connects = |rules: &[String]| -> Vec<String> {
            let ports = rules.iter().filter(|rule| rule.contains('!'));
            ports
                .filter(|rule| rule.contains("127.0.0.1") || rule.contains("loopback"))
                .cloned()
                .collect()
        };
        let mut policy = policy();
        assert_eq!(
            connects(&build(&policy)),
            ["allow/net/connect+tcp!127.0.0.1!4321"]
        );
        policy.loopback = true;
        policy.loopback_ports = vec![11434];
        assert_eq!(
            connects(&build(&policy)),
            [
                "allow/net/bind+loopback!0-65535",
                "allow/net/connect+tcp!127.0.0.1!11434",
                "allow/net/connect+tcp!127.0.0.1!4321",
            ]
        );
    }

    #[test]
    fn readable_paths_replace_reading_everything() {
        let mut policy = policy();
        policy.readable = Some(vec!["/usr".into(), "/work/project".into()]);
        policy.links = vec![("/bin".into(), "usr/bin".into())];
        policy.devices = vec!["/dev/dri/renderD128".into()];
        let rules = build(&policy);
        assert!(!rules.contains(&"allow/all-x+/***".to_string()));
        let closed = position(&rules, "deny/all-x+/***");
        for rule in [
            &format!("allow/{READ}+/usr/***"),
            &format!("allow/{READ}+/bin"),
            "allow/walk+/bin/***",
            "allow/all-x+/dev/dri/renderD128/***",
            &format!("allow/{READ}+/dev/dri"),
        ] {
            assert!(closed < position(&rules, rule), "{rule}");
        }
    }

    #[test]
    fn a_name_that_means_something_in_a_rule_is_not_allowed_but_can_be_hidden() {
        let mut policy = policy();
        policy.hide[0].path = "/home/me/[a]*b".into();
        position(&build(&policy), "deny/all-x+/home/me/?a??b/***");
        for name in ["/work/[id]", "/work/$HOME", "/work/a\nb", "/work/a "] {
            policy.writable = vec![name.into()];
            let error = rules(&policy, Path::new("/tmp/x"), &[], 1).unwrap_err();
            assert!(error.to_string().contains("cannot make a rule"), "{name}");
        }
    }

    #[test]
    fn refuses_writable_terminals_and_git_directories_it_cannot_recognize() {
        for path in ["/dev", "/dev/pts", "/"] {
            let mut policy = policy();
            policy.writable = vec![path.into()];
            assert!(check_writable(&policy).is_err(), "{path}");
        }

        let root = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(root.path()).unwrap();
        let (project, bare) = (root.join("project"), root.join("bare"));
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&bare).unwrap();
        std::fs::write(project.join(".git"), "gitdir: ../bare\n").unwrap();
        let mut policy = policy();
        policy.writable = vec![project.clone()];
        assert!(check_writable(&policy).is_ok());
        policy.writable.push(bare);
        assert!(check_writable(&policy).is_err());
        // An ordinary repository, and a submodule of one.
        std::fs::remove_file(project.join(".git")).unwrap();
        std::fs::create_dir_all(project.join(".git/modules/sub")).unwrap();
        std::fs::create_dir(project.join("sub")).unwrap();
        std::fs::write(project.join("sub/.git"), "gitdir: ../.git/modules/sub").unwrap();
        policy.writable = vec![project.clone(), project.join("sub")];
        assert!(check_writable(&policy).is_ok());
    }
}
