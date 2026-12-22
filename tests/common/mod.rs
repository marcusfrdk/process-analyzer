//! Helpers for tests that run the real program.
#![allow(dead_code, reason = "each test file uses a different part")]

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

use rustix::fs::{CWD, FileType, Mode, OFlags};
use rustix::process::{Pid, Signal};
use serde_json::Value;

pub const PROGRAM: &str = env!("CARGO_BIN_EXE_process-analyzer");

/// Waits for something that should happen soon, and fails if it does not.
pub fn wait_for<T>(what: &str, mut check: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(20);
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

/// A private folder that also serves as the home folder.
pub struct Home(pub PathBuf);

impl Home {
    pub fn new(name: &str) -> Home {
        let path =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Home(path)
    }

    pub fn reports(&self) -> PathBuf {
        self.0.join(".local/share/process-analyzer/reports")
    }

    /// All files in the history folder, including temporary ones.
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

    /// The only published report, or None if there is none yet.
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
        let mut command = Command::new(PROGRAM);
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

    /// Records in the background and returns once the first checkpoint exists.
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
        Recording(Some(command.spawn().unwrap()))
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
    }
}

pub fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

/// A running analyzer, which is killed if the test fails.
pub struct Recording(Option<Child>);

impl Recording {
    pub fn child(&self) -> &Child {
        self.0.as_ref().unwrap()
    }

    pub fn id(&self) -> u32 {
        self.child().id()
    }

    pub fn signal(&self, which: Signal) {
        signal(self.child(), which);
    }

    /// Waits for the end, but not forever.
    pub fn end(mut self) -> Ended {
        let child = self.0.as_mut().unwrap();
        // Little enough output to fit into the pipes.
        let status = wait_for("the end of the recording", || child.try_wait().unwrap());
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

    /// Checks the exit status, and shows all output if it is wrong.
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

/// A process to observe. It is killed and collected at the end of the test.
pub struct Target(pub Child);

impl Target {
    /// Runs a program that prints a line once it is ready.
    pub fn new(command: &mut Command) -> Target {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut byte = [0];
        let out = child.stdout.as_mut().unwrap();
        while byte != *b"\n" {
            out.read_exact(&mut byte).expect("the target starts");
        }
        Target(child)
    }

    /// Runs a shell script, which has to print a line once it is ready.
    pub fn shell(script: &str) -> Target {
        Target::new(Command::new("sh").args(["-c", script]))
    }

    pub fn python(script: &str) -> Target {
        Target::new(Command::new("python3").args(["-c", script]))
    }

    /// A process that does nothing.
    pub fn idle() -> Target {
        Target::shell("echo ready; read x")
    }

    pub fn id(&self) -> u32 {
        self.0.id()
    }

    /// Lets a script that waits with `read x` continue.
    pub fn go_on(&mut self) {
        self.0.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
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

/// Stops the analyzer at a known point. See `hold` in `record.rs`.
pub struct Hold(PathBuf);

pub const FIRST_SAMPLE: &str = "PROCESS_ANALYZER_HOLD_FIRST_SAMPLE";
pub const FINAL_SAVE: &str = "PROCESS_ANALYZER_HOLD_FINAL_SAVE";

impl Hold {
    pub fn new(home: &Home) -> Hold {
        let path = home.0.join("hold");
        rustix::fs::mknodat(CWD, &path, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0).unwrap();
        Hold(path)
    }

    pub fn at<'a>(&'a self, point: &'a str) -> impl FnOnce(&mut Command) + 'a {
        move |command| {
            command.env(point, &self.0);
        }
    }

    /// Returns once the analyzer waits there. Dropping the result releases it.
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

/// Copies a program that will be run. Another process does it, because a test
/// that starts a program at the same moment would inherit a file that is open
/// for writing here, and the kernel refuses to run such a file.
pub fn copy_program(from: &Path, to: &Path) {
    assert!(
        Command::new("cp")
            .args([from, to])
            .status()
            .unwrap()
            .success()
    );
}

pub fn start_ticks(pid: u32) -> u64 {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let rest = &stat[stat.rfind(')').unwrap() + 2..];
    rest.split(' ').nth(19).unwrap().parse().unwrap()
}

/// All values that a metric had in the unmerged samples.
pub fn recent(report: &Value, metric: &str) -> Vec<Value> {
    let samples = report["recent"].as_array().unwrap();
    samples
        .iter()
        .map(|sample| sample[metric].clone())
        .collect()
}
