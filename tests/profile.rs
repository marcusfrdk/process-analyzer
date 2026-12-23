//! `--profile` with a stand-in for perf, because the real one needs root. The
//! `real_perf` tests in `elevated.rs` use that one.

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use common::*;
use rustix::process::{Pid, Signal};
use serde_json::Value;

const FAST: [&str; 3] = ["--interval", "100ms", "--profile"];

/// Like perf, both parts go on until their input ends.
const COLLECT: &str = "while [ \"$1\" != -- ]; do shift; done; shift; \"$@\" >&2";
const SAY: &str = r"printf '  126 \n\t1 burn (/bin/demo)\n\t2 _start (/bin/demo)\n\n'
    printf '  126 PERF_RECORD_LOST lost 1\n'; cat >&2";

struct Profiled {
    home: Home,
    recording: Recording,
}

impl Profiled {
    fn start(name: &str, target: u32, collect: &str, say: &str, args: &[&str]) -> Profiled {
        let home = Home::new(name);
        let perf = home.0.join("perf");
        // Its environment is empty, so it needs a full path for its notes.
        let script = format!(
            "#!/bin/sh\nhome='{}'\ncase $1 in\nversion) exit 0 ;;\n\
             record) echo $$ >> $home/pids; echo \"$@\" >> $home/calls\n{collect} ;;\n\
             script) echo $$ >> $home/pids\n{say} ;;\nesac\n",
            home.0.display()
        );
        fs::write(home.0.join("unnamed"), script).unwrap();
        fs::set_permissions(home.0.join("unnamed"), fs::Permissions::from_mode(0o755)).unwrap();
        copy_program(&home.0.join("unnamed"), &perf);
        let recording = home.start_unchecked(target, &[&FAST[..], args].concat(), |command| {
            rehearse(command);
            command.env("PROCESS_ANALYZER_TEST_PERF", perf);
        });
        Profiled { home, recording }
    }

    fn lines(&self, file: &str) -> Vec<String> {
        let text = fs::read_to_string(self.home.0.join(file)).unwrap_or_default();
        text.lines().map(String::from).collect()
    }

    /// The process IDs and start times of both parts.
    fn perf(&self) -> Vec<(u32, u64)> {
        let pids = wait_for("perf", || {
            let pids = self.lines("pids");
            (pids.len() >= 2).then_some(pids)
        });
        let pids = pids.iter().map(|pid| pid.parse().unwrap());
        pids.map(|pid| (pid, start_ticks(pid))).collect()
    }

    fn ctrl_c(&self) {
        let group = Pid::from_child(self.recording.child());
        rustix::process::kill_process_group(group, Signal::INT).unwrap();
    }

    fn end(self) -> (Ended, Value) {
        let ended = self.recording.end().expect(0);
        (ended, self.home.report()["profile"].clone())
    }
}

fn check_all_gone(processes: &[(u32, u64)]) {
    for (pid, start) in processes {
        wait_for("the end of perf", || {
            (!is_running(*pid, *start)).then_some(())
        });
    }
}

fn some_samples() {
    std::thread::sleep(Duration::from_millis(450));
}

#[test]
fn functions_reach_the_report() {
    let target = Target::idle();
    let profiled = Profiled::start("functions", target.id(), COLLECT, SAY, &[]);
    let perf = profiled.perf();
    some_samples();
    profiled.ctrl_c();
    let calls = profiled.lines("calls").join("\n");
    assert!(
        calls.contains(&format!(" --pid {} ", target.id())),
        "{calls}"
    );
    let (ended, profile) = profiled.end();
    assert!(ended.err.starts_with("Saved "), "{}", ended.err);
    assert_eq!(profile["problem"], Value::Null);
    assert_eq!(
        (&profile["stacks"], &profile["lost"]),
        (&1.into(), &1.into())
    );
    assert_eq!(profile["functions"][0]["name"], "_start");
    assert!(ended.out.contains("\n  burn (demo) "), "{}", ended.out);
    assert!(
        ended.out.contains("\n  1 stack at 99 per second"),
        "{}",
        ended.out
    );
    check_all_gone(&perf);
}

#[test]
fn a_process_that_ends_at_the_wrong_moment_is_left_out_the_next_time() {
    let target = Target::shell("sleep 30 & echo ready; read x");
    let child = children(target.id()).pop().unwrap().to_string();
    let collect = format!(
        "if [ $(wc -l < $home/calls) = 1 ]; then kill {child}\n\
         echo \"Couldn't create thread/CPU maps: No such process\" >&2; exit 255; fi\n{COLLECT}"
    );
    let profiled = Profiled::start("retry", target.id(), &collect, SAY, &[]);
    wait_for("another try", || {
        (profiled.lines("calls").len() >= 2).then_some(())
    });
    some_samples();
    let calls = profiled.lines("calls");
    profiled.ctrl_c();
    let (ended, profile) = profiled.end();
    assert_eq!(calls.len(), 2, "{calls:?}");
    let has_child: Vec<bool> = calls.iter().map(|call| call.contains(&child)).collect();
    assert_eq!(has_child, [true, false], "{calls:?}");
    assert_eq!(profile["problem"], Value::Null, "{}", ended.err);
}

#[test]
fn a_child_that_perf_does_not_know_is_added() {
    let mut target = Target::shell("echo ready; read x; sleep 30 & echo ready; read x");
    let collect = format!("until [ -e $home/started ]; do sleep 0.02; done\n{COLLECT}");
    let profiled = Profiled::start("late", target.id(), &collect, SAY, &[]);
    profiled.perf();
    target.go_on();
    target.await_line();
    fs::write(profiled.home.0.join("started"), "").unwrap();
    wait_for("another run", || {
        (profiled.lines("calls").len() >= 2).then_some(())
    });
    some_samples();
    let calls = profiled.lines("calls");
    let child = children(target.id()).pop().unwrap();
    let both = format!(" --pid {},{child} ", target.id());
    assert!(calls[1].contains(&both), "{calls:?}");
    profiled.ctrl_c();
    let (ended, profile) = profiled.end();
    assert_eq!(profile["problem"], Value::Null, "{}", ended.err);
    assert_eq!(profile["stacks"], 2);
}

#[test]
fn a_failure_is_said_once_and_noted() {
    let target = Target::idle();
    let collect = "printf 'Error:\\nNo space for \\033[31mthis.\\nMore\\n' >&2; exit 1";
    let profiled = Profiled::start("failure", target.id(), collect, SAY, &["--duration", "1s"]);
    let (ended, profile) = profiled.end();
    let line = "Profiling stopped. perf: No space for \\u{1b}[31mthis.\nSaved ";
    assert!(ended.err.starts_with(line), "{}", ended.err);
    assert!(
        ended.out.contains("\n  Profiling stopped early\n"),
        "{}",
        ended.out
    );
    let problem = profile["problem"].as_str().unwrap();
    assert!(problem.starts_with("perf: No space for "), "{problem}");
}

#[test]
fn a_target_that_exits_is_no_failure() {
    let mut target = Target::idle();
    // perf ends itself with this signal once there is nothing left.
    let collect = format!(
        "while kill -0 {}; do sleep 0.02; done; kill $$",
        target.id()
    );
    let profiled = Profiled::start("exit", target.id(), &collect, SAY, &[]);
    let perf = profiled.perf();
    some_samples();
    target.go_on();
    target.collect();
    let (ended, profile) = profiled.end();
    assert!(
        ended.out.contains("\n  Exited with code 0\n"),
        "{}",
        ended.out
    );
    assert_eq!(profile["problem"], Value::Null);
    check_all_gone(&perf);
}

#[test]
fn nothing_is_left_running() {
    let target = Target::idle();
    let forced = Profiled::start("forced", target.id(), "exec sleep 60", "exec sleep 60", &[]);
    let killed = Profiled::start("killed", target.id(), COLLECT, SAY, &[]);
    let (first, second) = (forced.perf(), killed.perf());
    some_samples();
    killed.recording.signal(Signal::KILL);
    check_all_gone(&second);

    forced.ctrl_c();
    some_samples();
    forced.ctrl_c();
    forced.recording.end();
    check_all_gone(&first);
}

#[test]
fn a_perf_that_does_not_end_is_ended() {
    let target = Target::idle();
    let hang = "exec sleep 60";
    let profiled = Profiled::start("hang", target.id(), hang, SAY, &["--duration", "300ms"]);
    let perf = profiled.perf();
    let (ended, profile) = profiled.end();
    assert_eq!(profile["problem"], "perf did not finish in time");
    assert!(
        ended.out.contains("\n  Profiling stopped early\n"),
        "{}",
        ended.out
    );
    check_all_gone(&perf);
}

#[test]
fn profiling_needs_root_and_perf() {
    let home = Home::new("needs");
    let target = Target::idle();
    let pid = target.id().to_string();
    let refused = ended(home.run(&[&pid, "--profile"])).expect(3);
    assert_eq!(refused.err, "--profile requires root. Use sudo.\n");
    let mut command = home.command();
    command.args([&pid, "--profile"]);
    rehearse(&mut command);
    let missing: PathBuf = home.0.join("missing");
    let missing = command.env("PROCESS_ANALYZER_TEST_PERF", missing);
    let refused = ended(missing.output().unwrap()).expect(1);
    let line = "--profile needs perf, which is not installed for this kernel.\n";
    assert_eq!(refused.err, line);
    assert!(home.files().is_empty());
}

#[test]
fn tracing_needs_root() {
    let home = Home::new("trace-needs");
    let target = Target::idle();
    let pid = target.id().to_string();
    let refused = ended(home.run(&[&pid, "--trace"])).expect(3);
    assert_eq!(refused.err, "--trace requires root. Use sudo.\n");
    let mut command = home.command();
    command.args([&pid, "--trace"]);
    rehearse(&mut command);
    let refused = ended(command.output().unwrap()).expect(1);
    let line = "--trace needs kernel tracing, which is not available here.\n";
    assert_eq!(refused.err, line);
    assert!(home.files().is_empty());
}
