//! Both processes, as under sudo, but run by an ordinary user.

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use common::*;
use rustix::process::{Pid, Signal};
use serde_json::Value;

const FAST: [&str; 2] = ["--interval", "100ms"];
const MARGIN: Duration = Duration::from_secs(4);

struct Split {
    home: Home,
    output: PathBuf,
    recording: Recording,
}

/// Both processes of one recording.
struct Pair {
    collector: u32,
    writer: u32,
    writer_start: u64,
}

impl Split {
    fn start(name: &str, target: u32, change: impl FnOnce(&Home, &mut Command)) -> Split {
        let home = Home::new(name);
        let output = home.0.join("report.json");
        let path = output.to_str().unwrap().to_string();
        let args = [&FAST[..], &["--output", &path]].concat();
        let recording = home.start_unchecked(target, &args, |command| {
            rehearse(command);
            change(&home, command);
        });
        Split {
            home,
            output,
            recording,
        }
    }

    fn ready(self) -> Split {
        wait_for("the first checkpoint", || {
            self.output.exists().then_some(())
        });
        self
    }

    fn report(&self) -> Value {
        read_json(&self.output)
    }

    fn pair(&self) -> Pair {
        let analyzer = &self.report()["analyzer"];
        Pair {
            collector: self.recording.id(),
            writer: analyzer["pid"].as_u64().unwrap() as u32,
            writer_start: analyzer["start_ticks"].as_u64().unwrap(),
        }
    }

    /// As a terminal does, to both processes at once.
    fn ctrl_c(&self) {
        let group = Pid::from_child(self.recording.child());
        rustix::process::kill_process_group(group, Signal::INT).unwrap();
    }
}

impl Pair {
    fn signal_writer(&self, signal: Signal) {
        let pid = Pid::from_raw(self.writer as i32).unwrap();
        rustix::process::kill_process(pid, signal).unwrap();
    }

    fn writer_is_running(&self) -> bool {
        is_running(self.writer, self.writer_start)
    }
}

fn fake_writer(script: &str) -> impl FnOnce(&Home, &mut Command) {
    let script = format!("#!/bin/sh\n{script}\n");
    move |home, command| {
        let path = home.0.join("writer");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        command.env("PROCESS_ANALYZER_TEST_WRITER", path);
    }
}

fn some_samples() {
    std::thread::sleep(Duration::from_millis(450));
}

#[test]
fn both_processes_share_the_work() {
    let target = Target::idle();
    let split = Split::start("shared", target.id(), |_, _| {}).ready();
    let pair = split.pair();
    for ignored in [Signal::INT, Signal::TERM, Signal::HUP] {
        pair.signal_writer(ignored);
    }
    some_samples();
    assert_ne!(pair.collector, pair.writer);
    assert!(pair.writer_is_running());
    split.ctrl_c();
    let path = split.output.clone();
    let ended = split.recording.end().expect(0);
    assert_eq!(ended.err, format!("Saved {}\n", path.display()));
    assert!(ended.out.starts_with("sh "), "{}", ended.out);
    assert!(!pair.writer_is_running());

    let report = read_json(&path);
    assert_eq!(report["stop"]["reason"], "interrupt");
    assert_eq!(report["state"], "complete");
    assert_eq!(report["samples"]["dropped"], 0);
    assert!(report["samples"]["taken"].as_u64().unwrap() >= 3);

    let analyzer = &report["analyzer"];
    let sum = |field: &str| {
        let part = |name: &str| analyzer[name][field].as_f64().unwrap();
        part("collector") + part("writer")
    };
    for field in ["cpu_ms", "peak_memory_bytes", "report_bytes_written"] {
        let difference = analyzer[field].as_f64().unwrap() - sum(field);
        assert!(difference.abs() < 0.01, "{analyzer}");
    }
    assert_eq!(analyzer["collector"]["report_bytes_written"], 0);
    assert!(analyzer["collector"]["cpu_ms"].as_f64().unwrap() > 0.0);
    let label = analyzer["peak_memory_is"].as_str().unwrap();
    assert!(label.contains("sum of two separate peaks") && label.contains("upper limit"));
}

#[test]
fn a_target_that_exits_ends_both() {
    let mut target = Target::idle();
    let split = Split::start("target-exits", target.id(), |_, _| {}).ready();
    target.kill();
    target.collect();
    let (path, pair) = (split.output.clone(), split.pair());
    split.recording.end().expect(0);
    assert_eq!(read_json(&path)["stop"]["reason"], "target_exited");
    assert!(!pair.writer_is_running());
}

#[test]
fn nothing_is_left_without_a_first_sample() {
    let mut target = Target::idle();
    let id = target.id();
    let pipe = Home::new("too-late-pipe");
    let hold = Hold::new(&pipe);
    let split = Split::start("too-late", id, |_, command| {
        hold.at(FIRST_SAMPLE)(command);
    });
    let held = hold.reached();
    target.kill();
    target.collect();
    drop(held);
    let ended = split.recording.end().expect(3);
    assert!(ended.err.contains("exited before the first sample"));
    assert_eq!(ended.err.lines().count(), 1, "{ended:?}");
    let left = fs::read_dir(&split.home.0).unwrap().count();
    assert_eq!(left, 0);
}

#[test]
fn an_inherited_descriptor_is_refused() {
    let target = Target::idle();
    let home = Home::new("descriptor");
    let mut command = Command::new("sh");
    home.prepare(&mut command);
    rehearse(&mut command);
    let script = format!("exec 7</dev/null; exec {PROGRAM} {}", target.id());
    let refused = ended(command.args(["-c", &script]).output().unwrap()).expect(1);
    assert_eq!(refused.err, "The report writer inherited descriptor 7.\n");
    assert!(!home.0.join(".local").exists());
}

#[test]
fn a_writer_that_cannot_save_says_why() {
    let target = Target::idle();
    let home = Home::new("cannot-save");
    let mut command = home.command();
    rehearse(&mut command);
    command.args([&target.id().to_string(), "--output", "/proc/report.json"]);
    let refused = ended(command.output().unwrap()).expect(1);
    assert!(refused.err.contains("Choose an existing, writable folder."));
    assert_eq!(refused.err.lines().count(), 1, "{refused:?}");
}

#[test]
fn only_a_correct_writer_is_accepted() {
    let target = Target::idle();
    let unexpected = "The report writer ended unexpectedly. Try: pa report last\n";
    let no_start = "The report writer could not start.\n";
    for (name, script, status, message) in [
        ("wrong", "printf wrong >&0; exec sleep 60", 1, no_start),
        ("long", "printf ready! >&0; exec sleep 60", 1, no_start),
        ("silent-end", "exit 0", 1, no_start),
        ("killed", "kill -KILL $$", 1, no_start),
        ("refuses", "exit 1", 1, ""),
        (
            "more",
            "printf ready >&0; sleep .3; printf ready >&0; exec sleep 60",
            1,
            unexpected,
        ),
        (
            "leaves",
            "printf ready >&0; sleep .3; exit 0",
            1,
            unexpected,
        ),
        ("fails", "printf ready >&0; sleep .3; exit 7", 1, unexpected),
        ("explains", "printf ready >&0; sleep .3; exit 1", 1, ""),
        (
            "closes",
            "printf ready >&0; sleep .3; exec 0<&-; exec sleep 60",
            1,
            unexpected,
        ),
    ] {
        let split = Split::start(&format!("fake-{name}"), target.id(), fake_writer(script));
        let begin = Instant::now();
        let ended = split.recording.end().expect(status);
        assert_eq!(ended.err, message, "{name}");
        assert!(begin.elapsed() < MARGIN, "{name}");
    }
}

#[test]
fn the_status_of_the_writer_counts() {
    let target = Target::idle();
    // It waits for Ctrl+C, and then for the closing message.
    let script = |status: u8| {
        format!(
            "exec python3 -c 'import signal, socket, sys\n\
             signal.signal(signal.SIGINT, signal.SIG_IGN)\n\
             s = socket.socket(fileno=0)\n\
             s.recv(1 << 18); s.send(b\"ready\")\n\
             while b\"End\" not in s.recv(1 << 18)[:9]: pass\n\
             sys.exit({status})'"
        )
    };
    for (writer, expected) in [(0, 0), (1, 1), (3, 3), (7, 1)] {
        let name = format!("status-{writer}");
        let split = Split::start(&name, target.id(), fake_writer(&script(writer)));
        std::thread::sleep(Duration::from_millis(700));
        split.ctrl_c();
        split.recording.end().expect(expected);
    }
}

#[test]
fn a_writer_that_never_starts_is_given_up() {
    let target = Target::idle();
    let begin = Instant::now();
    let script = "echo $$ > \"$HOME/pid\"; exec sleep 60";
    let split = Split::start("never-ready", target.id(), fake_writer(script));
    let ended = split.recording.end().expect(1);
    assert_eq!(ended.err, "The report writer did not start in time.\n");
    let passed = begin.elapsed();
    assert!(passed >= Duration::from_secs(10) && passed < Duration::from_secs(10) + MARGIN);
    let pid = fs::read_to_string(split.home.0.join("pid")).unwrap();
    assert!(!PathBuf::from(format!("/proc/{}", pid.trim())).exists());
}

/// Its samples are large, so that they fill the queue soon.
fn long_path_target(home: &Home) -> Target {
    let mut folder = home.0.clone();
    while folder.as_os_str().len() < 3700 {
        folder.push("x".repeat(200));
    }
    fs::create_dir_all(&folder).unwrap();
    let program = folder.join("sh");
    let shell = fs::canonicalize("/bin/sh").unwrap();
    copy_program(&shell, &program);
    Target::new(Command::new(program).args(["-c", "echo ready; read x"]))
}

#[test]
fn a_paused_writer_loses_samples_but_not_the_recording() {
    let home = Home::new("long-path");
    let target = long_path_target(&home);
    let mut pause = Duration::from_secs(5);
    loop {
        let split = Split::start("paused", target.id(), |_, _| {}).ready();
        let pair = split.pair();
        pair.signal_writer(Signal::STOP);
        std::thread::sleep(pause);
        pair.signal_writer(Signal::CONT);
        some_samples();
        split.ctrl_c();
        let path = split.output.clone();
        let ended = split.recording.end().expect(0);
        let report = read_json(&path);
        let count = |name: &str| report["samples"][name].as_u64().unwrap();
        let received = report["recent"].as_array().unwrap().len() as u64;
        assert_eq!(count("taken"), received + count("dropped"));
        let due = report["duration_ms"].as_u64().unwrap() / 100 + 1;
        assert_eq!(count("taken") + count("skipped"), due);
        if count("dropped") > 0 {
            assert!(ended.out.contains(" dropped\n"), "{}", ended.out);
            assert!(report["samples"]["dropped_at_end"].is_u64());
            return;
        }
        assert!(pause < Duration::from_secs(60), "the queue is never full");
        pause *= 2;
    }
}

#[test]
fn a_writer_that_never_finishes_is_ended() {
    let home = Home::new("long-path-end");
    let target = long_path_target(&home);
    // One gets the closing message and never finishes. For the other one, the
    // queue is most likely full already.
    std::thread::scope(|scope| {
        for (name, pause) in [("unfinished", 0), ("full-queue", 5)] {
            let target = target.id();
            scope.spawn(move || {
                let split = Split::start(name, target, |_, _| {}).ready();
                let pair = split.pair();
                pair.signal_writer(Signal::STOP);
                std::thread::sleep(Duration::from_secs(pause));
                let checkpoint = fs::read(&split.output).unwrap();
                let begin = Instant::now();
                split.ctrl_c();
                std::thread::sleep(Duration::from_secs(15));
                let path = split.output.clone();
                let ended = split
                    .recording
                    .end_within(Duration::from_secs(30))
                    .expect(1);
                let passed = begin.elapsed();
                let limit = Duration::from_secs(30);
                assert!(passed >= limit && passed < limit + MARGIN, "{passed:?}");
                assert_eq!(
                    ended.err,
                    "The report was not finished in time. Try: pa report last\n"
                );
                assert!(!pair.writer_is_running());
                assert_eq!(fs::read(&path).unwrap(), checkpoint);
            });
        }
    });
}

#[test]
fn a_killed_collector_leaves_an_incomplete_report() {
    let target = Target::idle();
    let split = Split::start("killed-collector", target.id(), |_, _| {}).ready();
    some_samples();
    let pair = split.pair();
    split.recording.signal(Signal::KILL);
    let path = split.output.clone();
    let ended = split.recording.end();
    assert!((ended.out + &ended.err).is_empty());
    wait_for("the writer ends", || {
        (!pair.writer_is_running()).then_some(())
    });
    let report = read_json(&path);
    assert_eq!(report["state"], "incomplete");
    assert_eq!(report["stop"]["reason"], "connection_lost");
    assert_eq!(report["samples"]["dropped_at_end"], "unknown");
    let recent = report["recent"].as_array().unwrap();
    let numbers: Vec<_> = recent
        .iter()
        .map(|one| one["seq"].as_u64().unwrap())
        .collect();
    assert!(numbers.len() >= 3);
    assert!(numbers.iter().copied().eq(1..=numbers.len() as u64));
}

#[test]
fn a_collector_killed_after_the_end_changes_nothing() {
    let target = Target::idle();
    let pipe = Home::new("killed-late-pipe");
    let hold = Hold::new(&pipe);
    let home = Home::new("killed-late");
    let recording = home.start_unchecked(target.id(), &FAST, |command| {
        rehearse(command);
        hold.at(FINAL_SAVE)(command);
    });
    home.await_report();
    let group = Pid::from_child(recording.child());
    rustix::process::kill_process_group(group, Signal::INT).unwrap();
    let held = hold.reached();
    recording.signal(Signal::KILL);
    std::thread::sleep(Duration::from_millis(100));
    let list = common::ended(home.run(&["report", "list"])).expect(0);
    assert!(list.out.contains(" recording\n"), "{}", list.out);
    drop(held);
    let ended = recording.end();
    wait_for("the final save", || {
        (home.report()["state"] == "complete").then_some(())
    });
    assert_eq!(home.report()["stop"]["reason"], "interrupt");
    assert!((ended.out + &ended.err).is_empty());
}

#[test]
fn a_second_ctrl_c_ends_both_at_once() {
    let pipe = Home::new("forced-pipe");
    let hold = Hold::new(&pipe);
    let check = |split: Split, pair: Pair, checkpoint: Vec<u8>| {
        let begin = Instant::now();
        split.ctrl_c();
        let path = split.output.clone();
        let ended = split.recording.end().expect(1);
        assert!(begin.elapsed() < MARGIN);
        assert!((ended.out + &ended.err).is_empty());
        assert!(!pair.writer_is_running());
        assert_eq!(fs::read(&path).unwrap(), checkpoint);
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(fs::read(&path).unwrap(), checkpoint);
    };

    // The collector still waits for the cause of the exit.
    let mut target = Target::idle();
    let split = Split::start("forced-before", target.id(), |_, _| {}).ready();
    let (pair, checkpoint) = (split.pair(), fs::read(&split.output).unwrap());
    target.kill();
    std::thread::sleep(Duration::from_millis(200));
    split.ctrl_c();
    std::thread::sleep(Duration::from_millis(100));
    check(split, pair, checkpoint);

    let target = Target::idle();
    let split = Split::start("forced-saving", target.id(), |_, command| {
        hold.at(FINAL_SAVE)(command);
    })
    .ready();
    let (pair, checkpoint) = (split.pair(), fs::read(&split.output).unwrap());
    split.ctrl_c();
    let held = hold.reached();
    check(split, pair, checkpoint);
    drop(held);

    let split = Split::start("forced-paused", target.id(), |_, _| {}).ready();
    let (pair, checkpoint) = (split.pair(), fs::read(&split.output).unwrap());
    pair.signal_writer(Signal::STOP);
    split.ctrl_c();
    std::thread::sleep(Duration::from_millis(100));
    check(split, pair, checkpoint);
}
