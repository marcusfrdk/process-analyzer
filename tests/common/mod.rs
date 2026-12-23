#![allow(dead_code, reason = "each test file uses a different part")]

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

use rustix::fs::{CWD, FileType, Mode, OFlags};
use rustix::process::{Pid, Signal};
use serde_json::Value;

pub const PROGRAM: &str = env!("CARGO_BIN_EXE_pa");

pub fn wait_for<T>(what: &str, check: impl FnMut() -> Option<T>) -> T {
    wait_within(Duration::from_secs(20), what, check)
}

fn wait_within<T>(limit: Duration, what: &str, mut check: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(found) = check() {
            return found;
        }
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub fn signal(process: &Child, signal: Signal) {
    rustix::process::kill_process(Pid::from_child(process), signal).unwrap();
}

/// Under sudo, the user who called it.
pub fn user() -> Option<(u32, u32)> {
    let id = |name| std::env::var(name).ok()?.parse().ok();
    let user = id("SUDO_UID").zip(id("SUDO_GID"));
    let is_root = rustix::process::getuid().is_root();
    is_root.then(|| user.expect("SUDO_UID and SUDO_GID, as set by sudo"))
}

pub fn give_to_user(path: &Path) {
    if let Some((uid, gid)) = user() {
        chown(path, Some(uid), Some(gid)).unwrap();
    }
}

pub struct Home(pub PathBuf);

impl Home {
    /// In memory, because saving to a slow disk can take longer than a test
    /// waits for samples.
    pub fn new(name: &str) -> Home {
        Home::inside(Path::new("/dev/shm"), name)
    }

    /// What is written into memory does not count as written.
    pub fn on_disk(name: &str) -> Home {
        Home::inside(Path::new(env!("CARGO_TARGET_TMPDIR")), name)
    }

    fn inside(folder: &Path, name: &str) -> Home {
        let path = folder.join(format!("pa-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        give_to_user(&path);
        Home(path)
    }

    /// Under sudo, the home comes from /etc/passwd. A private mount replaces it
    /// for this one process, so that the real home stays untouched.
    pub fn program(&self) -> PathBuf {
        let Some((uid, gid)) = user() else {
            return PROGRAM.into();
        };
        let folder = self.0.with_extension("program");
        let script = folder.join("pa");
        if !script.exists() {
            fs::create_dir(&folder).unwrap();
            let accounts = self.accounts();
            let account = format!("user:x:{uid}:{gid}::{}:/bin/sh\n", self.0.display());
            fs::write(&accounts, account).unwrap();
            let text = format!(
                "#!/bin/sh\nexec unshare --mount sh -c \
                 'mount --bind \"$0\" /etc/passwd && exec \"$@\"' '{}' '{PROGRAM}' \"$@\"\n",
                accounts.display()
            );
            let unnamed = folder.join("unnamed");
            fs::write(&unnamed, text).unwrap();
            fs::set_permissions(&unnamed, fs::Permissions::from_mode(0o755)).unwrap();
            copy_program(&unnamed, &script);
        }
        script
    }

    pub fn accounts(&self) -> PathBuf {
        self.0.with_extension("program").join("passwd")
    }

    pub fn reports(&self) -> PathBuf {
        self.0.join(".local/share/process-analyzer/reports")
    }

    pub fn files(&self) -> Vec<String> {
        let Ok(files) = fs::read_dir(self.reports()) else {
            return Vec::new();
        };
        let mut names: Vec<_> = files
            .map(|file| file.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    pub fn report_path(&self) -> Option<PathBuf> {
        let files = self.files();
        let mut reports = files.iter().filter(|name| name.ends_with(".json"));
        let first = reports.next()?;
        assert_eq!(reports.next(), None, "more than one report");
        Some(self.reports().join(first))
    }

    pub fn report(&self) -> Value {
        read_json(&self.report_path().expect("a report"))
    }

    pub fn command(&self) -> Command {
        let mut command = Command::new(self.program());
        self.prepare(&mut command);
        command
    }

    pub fn prepare(&self, command: &mut Command) {
        command
            .env("HOME", &self.0)
            .env("TZ", "UTC")
            // Set for every test, because the tool must ignore it.
            .env("XDG_DATA_HOME", self.0.join("elsewhere"))
            .stdin(Stdio::null());
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.command().args(args).output().unwrap()
    }

    pub fn start(&self, pid: u32, args: &[&str]) -> Recording {
        let recording = self.start_unchecked(pid, args, |_| {});
        self.await_report();
        recording
    }

    pub fn await_report(&self) {
        wait_for("the first checkpoint", || self.report_path());
    }

    pub fn start_unchecked(
        &self,
        pid: u32,
        args: &[&str],
        change: impl FnOnce(&mut Command),
    ) -> Recording {
        let mut command = self.command();
        command.arg(pid.to_string()).args(args);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        change(&mut command);
        Recording::new(&mut command)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        if !self.0.exists() {
            return;
        }
        // Some tests take permissions away.
        let _ = Command::new("chmod")
            .args(["-R", "u+rwX"])
            .arg(&self.0)
            .status();
        let _ = fs::remove_dir_all(&self.0);
        let _ = fs::remove_dir_all(self.0.with_extension("program"));
    }
}

/// Uses both processes, as under sudo, but without being root.
///
/// Like sudo, this closes what a terminal or a CI runner left open, because the
/// writer refuses to start with it.
pub fn rehearse(command: &mut Command) {
    let close = "for fd in /proc/self/fd/*; do \
                     fd=${fd##*/}; [ $fd -le 2 ] || exec {fd}>&-; \
                 done; exec \"$@\"";
    let mut closed = Command::new("bash");
    closed.args(["-c", close, "bash"]);
    closed.arg(command.get_program()).args(command.get_args());
    closed.envs(
        command
            .get_envs()
            .filter_map(|(name, value)| Some((name, value?))),
    );
    closed.stdout(Stdio::piped()).stderr(Stdio::piped());
    *command = closed;
    command
        .env("PROCESS_ANALYZER_TEST_SPLIT", "1")
        .env("SUDO_UID", rustix::process::getuid().as_raw().to_string())
        .env("SUDO_GID", rustix::process::getgid().as_raw().to_string())
        .process_group(0);
}

pub fn is_running(pid: u32, start_ticks: u64) -> bool {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"));
    stat.is_ok_and(|stat| !stat.contains(") Z ") && started(&stat) == start_ticks)
}

pub fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

pub struct Recording(Option<Child>);

impl Recording {
    pub fn new(command: &mut Command) -> Recording {
        Recording(Some(command.spawn().unwrap()))
    }

    pub fn child(&self) -> &Child {
        self.0.as_ref().unwrap()
    }

    pub fn id(&self) -> u32 {
        self.child().id()
    }

    pub fn signal(&self, which: Signal) {
        signal(self.child(), which);
    }

    pub fn end(self) -> Ended {
        self.end_within(Duration::from_secs(20))
    }

    pub fn end_within(mut self, limit: Duration) -> Ended {
        let child = self.0.as_mut().unwrap();
        // Little enough output to fit into the pipes.
        let what = "the end of the recording";
        let status = wait_within(limit, what, || child.try_wait().unwrap());
        let read = |pipe: Option<&mut dyn Read>| {
            let mut text = String::new();
            if let Some(pipe) = pipe {
                pipe.read_to_string(&mut text).unwrap();
            }
            text
        };
        let out = read(child.stdout.as_mut().map(|pipe| pipe as &mut dyn Read));
        let err = read(child.stderr.as_mut().map(|pipe| pipe as &mut dyn Read));
        self.0 = None;
        Ended { status, out, err }
    }

    pub fn stop(self) -> Ended {
        self.signal(Signal::INT);
        self.end()
    }
}

impl Drop for Recording {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            if std::thread::panicking()
                && let Ok(Some(status)) = child.try_wait()
                && let Some(mut err) = child.stderr.take()
            {
                let mut text = String::new();
                let _ = err.read_to_string(&mut text);
                eprintln!("the tool had already ended ({status}): {text}");
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[derive(Debug)]
pub struct Ended {
    pub status: ExitStatus,
    pub out: String,
    pub err: String,
}

impl Ended {
    pub fn code(&self) -> i32 {
        self.status.code().unwrap_or(-1)
    }

    pub fn expect(self, code: i32) -> Self {
        assert_eq!(self.code(), code, "{self:#?}");
        self
    }
}

pub fn ended(output: Output) -> Ended {
    Ended {
        status: output.status,
        out: String::from_utf8(output.stdout).unwrap(),
        err: String::from_utf8(output.stderr).unwrap(),
    }
}

pub struct Target(pub Child);

impl Target {
    pub fn new(command: &mut Command) -> Target {
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut target = Target(command.spawn().unwrap());
        target.await_line();
        target
    }

    pub fn shell(script: &str) -> Target {
        Target::new(Command::new("sh").args(["-c", script]))
    }

    pub fn python(script: &str) -> Target {
        Target::new(Command::new("python3").args(["-c", script]))
    }

    pub fn idle() -> Target {
        Target::shell("echo ready; read x")
    }

    pub fn id(&self) -> u32 {
        self.0.id()
    }

    pub fn go_on(&mut self) {
        self.0.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
    }

    pub fn await_line(&mut self) {
        let mut byte = [0];
        let out = self.0.stdout.as_mut().unwrap();
        while byte != *b"\n" {
            out.read_exact(&mut byte).expect("the target goes on");
        }
    }

    pub fn kill(&mut self) {
        self.0.kill().unwrap();
    }

    pub fn collect(&mut self) -> ExitStatus {
        self.0.wait().unwrap()
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A process, its child that only root can read, and a child of that one.
pub fn half_readable() -> Target {
    // The system does the same for programs with special rights.
    Target::python(
        "import ctypes, os, subprocess, sys
if os.fork() == 0:
    ctypes.CDLL(None).prctl(4, 0)
    subprocess.Popen(['cat']); print('ready', flush=True)
    sys.stdin.read()
    os._exit(0)
sys.stdin.read()",
    )
}

/// A folder with a made-up card and a stand-in for NVIDIA's library.
pub struct Cards<'a>(&'a Home);

impl Cards<'_> {
    pub fn new(home: &Home) -> Cards<'_> {
        fs::write(home.0.join("nvidia0"), "").unwrap();
        let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/nvml.c");
        let mut compiler = Command::new("cc");
        compiler.args(["-shared", "-fPIC", "-Wall", "-Werror", source, "-o"]);
        let library = home.0.join("libnvidia-ml.so.1");
        assert!(compiler.arg(library).status().unwrap().success());
        Cards(home)
    }

    pub fn user(&self) -> Target {
        let card = self.0.0.join("nvidia0");
        Target::shell(&format!("exec 5<'{}'; echo ready; read x", card.display()))
    }

    pub fn behave(&self, how: &str, target: u32) -> impl FnOnce(&mut Command) {
        let (folder, how) = (self.0.0.clone(), how.to_string());
        move |command| {
            command
                .env("PROCESS_ANALYZER_TEST_GPU", &folder)
                .env("FAKE_WAITING", folder.join("waiting"))
                .env("FAKE_PID", target.to_string())
                .env("FAKE_CHILD", folder.join("child"))
                .env("FAKE_GPU", how);
        }
    }
}

pub fn children(parent: u32) -> Vec<u32> {
    let folders = fs::read_dir("/proc").unwrap().flatten();
    let pids = folders.filter_map(|folder| folder.file_name().to_str()?.parse().ok());
    let is_child = |pid: &u32| {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        let rest = stat.rsplit(") ").next().unwrap_or_default();
        rest.split(' ').nth(1) == Some(&parent.to_string())
    };
    pids.filter(is_child).collect()
}

/// The process that `parent` started to read the card, and when it started.
pub fn gpu_reader(parent: u32) -> (u32, u64) {
    let is_reader = |pid: &u32| {
        let line = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        line.starts_with(b"pa-gpu\0")
    };
    let reader = wait_for("the GPU reader", || {
        children(parent).into_iter().find(is_reader)
    });
    (reader, start_ticks(reader))
}

pub fn status(pid: u32, field: &str) -> Vec<String> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let mut lines = status.lines();
    let values = lines.find_map(|line| line.strip_prefix(field)?.strip_prefix(':'));
    let values = values.expect(field).split_whitespace();
    values.map(String::from).collect()
}

/// Only this process may load the library, and only without any privilege.
pub fn check_gpu_reader(reader: u32, others: &[u32], uid: u32) {
    let has_library = |pid: u32| {
        let maps = fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
        maps.contains("libnvidia-ml")
    };
    wait_for("the library", || has_library(reader).then_some(()));
    for other in others {
        assert!(!has_library(*other), "{other}");
    }
    assert_eq!(status(reader, "Uid"), vec![uid.to_string(); 4]);
    for field in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
        assert_eq!(status(reader, field), ["0000000000000000"], "{field}");
    }
    assert_eq!(status(reader, "NoNewPrivs"), ["1"]);
}

pub struct Hold(PathBuf);

pub const FIRST_SAMPLE: &str = "PROCESS_ANALYZER_HOLD_FIRST_SAMPLE";
pub const FINAL_SAVE: &str = "PROCESS_ANALYZER_HOLD_FINAL_SAVE";

impl Hold {
    pub fn new(home: &Home) -> Hold {
        let path = home.0.join("hold");
        rustix::fs::mknodat(CWD, &path, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0).unwrap();
        give_to_user(&path);
        Hold(path)
    }

    pub fn at<'a>(&'a self, point: &'a str) -> impl FnOnce(&mut Command) + 'a {
        move |command| {
            command.env(point, &self.0);
        }
    }

    pub fn reached(&self) -> File {
        wait_for("the analyzer reaches the hold", || {
            // This only succeeds while somebody has the other end open.
            let flags = OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
            rustix::fs::open(&self.0, flags, Mode::empty())
                .ok()
                .map(File::from)
        })
    }
}

/// Another process copies it, because a test that starts a program at the same
/// moment would inherit a file that is open for writing here, and the kernel
/// refuses to run such a file.
pub fn copy_program(from: &Path, to: &Path) {
    assert!(
        Command::new("cp")
            .args([from, to])
            .status()
            .unwrap()
            .success()
    );
}

pub fn terminal() -> (File, String) {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let window = openpt(flags).unwrap();
    grantpt(&window).unwrap();
    unlockpt(&window).unwrap();
    let path = ptsname(&window, Vec::new()).unwrap().into_string().unwrap();
    (window.into(), path)
}

pub fn open_terminal(path: &str) -> File {
    use std::os::unix::fs::OpenOptionsExt;
    let flags = rustix::fs::OFlags::NOCTTY.bits().cast_signed();
    File::options()
        .read(true)
        .write(true)
        .custom_flags(flags)
        .open(path)
        .unwrap()
}

pub fn start_ticks(pid: u32) -> u64 {
    started(&fs::read_to_string(format!("/proc/{pid}/stat")).unwrap())
}

fn started(stat: &str) -> u64 {
    let rest = &stat[stat.rfind(')').unwrap() + 2..];
    rest.split(' ').nth(19).unwrap().parse().unwrap()
}

pub fn recent(report: &Value, metric: &str) -> Vec<Value> {
    let samples = report["recent"].as_array().unwrap();
    samples
        .iter()
        .map(|sample| sample[metric].clone())
        .collect()
}
